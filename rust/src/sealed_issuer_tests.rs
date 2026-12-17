//! Issuer refusals for both sealed plaintext forms, with the same keys Go's
//! sealed tests pin: RFC 8032 section 7.1 test 1 for Ed25519, and ML-DSA-87
//! from the seed 0x01 repeated. Each Go issuer refusal has a twin here.

use super::{
    HDR_RECEIPT_HASH, LABEL_PAD, LABEL_PRESENTATION, PLAINTEXT_MAX, derive_kem_key_pair, open_encrypt0,
    open_sealed_disclosure, pad_len, unpadded_lens,
};
use crate::cbor::{Cbor, decode, encode};
use crate::cose::{ED25519_SPKI_PREFIX, kid_of, parse_sign1, sig_structure};
use crate::dispute::{DisclosureFacts, verify_disclosure_with_pair};
use crate::hybrid_records::{
    blinded_header_problem, blinded_profile_detail, ed_signature_ok, pq_signature_ok,
};
use crate::public_value::spki_der;
use crate::sealed::Opened;
use ed25519_dalek::SigningKey as EdKey;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::MlKem1024P384;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem as KemTrait, OpModeS, Serializable, single_shot_seal_with_rng};
use ml_dsa::{MlDsa87, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384};
use std::convert::Infallible;
use std::path::Path;
use std::sync::OnceLock;

const ED_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PAIR: &str = "cedulon-pair";
const KBT: &str = "application/kb+cwt";

struct CounterRng {
    state: u64,
}

impl TryRng for CounterRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for byte in dst.iter_mut() {
            self.state = self.state.wrapping_mul(0x6C62_272E_07BB_0142).wrapping_add(1);
            *byte = (self.state >> 33) as u8;
        }
        Ok(())
    }
}

impl TryCryptoRng for CounterRng {}

fn load_file() -> &'static Value {
    static FILE: OnceLock<Value> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("vectors")
            .join("sealed-v2.json");
        serde_json::from_str(&std::fs::read_to_string(path).expect("sealed-v2")).expect("sealed-v2 JSON")
    })
}

fn bstr(octets: &[u8]) -> Vec<u8> {
    encode(&Cbor::Bytes(octets.to_vec())).expect("a byte string")
}

fn cbor_head(major: u8, arg: u64) -> Vec<u8> {
    let m = major << 5;
    if arg < 24 {
        vec![m | arg as u8]
    } else if arg < 1 << 8 {
        vec![m | 24, arg as u8]
    } else if arg < 1 << 16 {
        let mut out = vec![m | 25, 0, 0];
        out[1..].copy_from_slice(&(arg as u16).to_be_bytes());
        out
    } else if arg < 1 << 32 {
        let mut out = vec![m | 26, 0, 0, 0, 0];
        out[1..].copy_from_slice(&(arg as u32).to_be_bytes());
        out
    } else {
        let mut out = vec![m | 27, 0, 0, 0, 0, 0, 0, 0, 0];
        out[1..].copy_from_slice(&arg.to_be_bytes());
        out
    }
}

fn encode_cbor(value: &Cbor) -> Vec<u8> {
    match value {
        Cbor::Map(pairs) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = pairs
                .iter()
                .map(|(key, val)| (encode_cbor(key), encode_cbor(val)))
                .collect();
            encoded.sort_by(|left, right| left.0.cmp(&right.0));
            let mut out = cbor_head(5, encoded.len() as u64);
            for (key, val) in encoded {
                out.extend(key);
                out.extend(val);
            }
            out
        }
        Cbor::Array(items) => {
            let mut out = cbor_head(4, items.len() as u64);
            for item in items {
                out.extend(encode_cbor(item));
            }
            out
        }
        other => encode(other).expect("a profile value"),
    }
}

fn sign1_octets(protected: &[u8], payload: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = vec![0x84];
    out.extend(bstr(protected));
    out.push(0xa0);
    out.extend(bstr(payload));
    out.extend(bstr(signature));
    out
}

fn set_header(pairs: &mut Vec<(Cbor, Cbor)>, key: Cbor, value: Cbor) {
    if let Some(slot) = pairs.iter_mut().find(|(found, _)| *found == key) {
        slot.1 = value;
    } else {
        pairs.push((key, value));
    }
}

fn drop_header(pairs: &mut Vec<(Cbor, Cbor)>, key: &Cbor) {
    pairs.retain(|(found, _)| found != key);
}

fn edited_header(protected: &[u8], edit: impl FnOnce(&mut Vec<(Cbor, Cbor)>)) -> Vec<u8> {
    let Cbor::Map(mut pairs) = decode(protected).expect("protected header") else {
        panic!("protected header");
    };
    edit(&mut pairs);
    let bytes = encode_cbor(&Cbor::Map(pairs));
    decode(&bytes).expect("edited header is deterministic");
    bytes
}

fn padded_parts(parts: &[&[u8]]) -> Vec<u8> {
    assert!(matches!(parts.len(), 2 | 3));
    let mut out = vec![0xa2];
    out.extend(encode(&Cbor::Int(LABEL_PRESENTATION)).expect("a label"));
    out.push(0x80 | parts.len() as u8);
    for part in parts {
        out.extend(bstr(part));
    }
    out.extend(encode(&Cbor::Int(LABEL_PAD)).expect("a label"));
    let lengths: Vec<usize> = parts.iter().map(|part| part.len()).collect();
    let pad = pad_len(unpadded_lens(&lengths)).expect("a pad");
    out.extend(bstr(&vec![0u8; pad]));
    assert!(out.len().is_multiple_of(1024));
    assert!(out.len() <= PLAINTEXT_MAX);
    out
}

fn presented_parts(raw: &[u8]) -> Vec<Vec<u8>> {
    let value = decode(raw).expect("plaintext");
    let Cbor::Array(list) = value.get_int(LABEL_PRESENTATION).expect("presentation") else {
        panic!("presentation");
    };
    list.iter()
        .map(|item| {
            let Cbor::Bytes(octets) = item else {
                panic!("part");
            };
            octets.clone()
        })
        .collect()
}

fn pq_key(seed: u8) -> SigningKey<MlDsa87> {
    SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from([seed; 32]))
}

fn pq_der(sample: &[u8], raw: &[u8]) -> Vec<u8> {
    assert_eq!(sample.len(), 2614);
    let mut der = sample[..22].to_vec();
    der.extend_from_slice(raw);
    der
}

fn issuer_pq_key(issuer_pq: &[u8]) -> SigningKey<MlDsa87> {
    let key = pq_key(1);
    assert!(
        issuer_pq.ends_with(key.as_ref().encode().as_slice()),
        "the seed is not the ML-DSA-87 key the test pins"
    );
    key
}

fn pinned_ed25519(pinned: &[u8]) -> EdKey {
    let seed: [u8; 32] = hex::decode(ED_SEED).unwrap().try_into().unwrap();
    let key = EdKey::from_bytes(&seed);
    assert!(
        pinned.ends_with(key.as_ref().to_bytes().as_slice()),
        "the seed is not the pinned Ed25519 key"
    );
    key
}

fn other_ed25519(pinned: &[u8]) -> EdKey {
    let key = EdKey::from_bytes(&[3u8; 32]);
    assert!(
        !pinned.ends_with(key.as_ref().to_bytes().as_slice()),
        "the other key is the pinned key"
    );
    key
}

fn ed_der(raw: &[u8]) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(raw);
    der
}

fn pq_sign(key: &SigningKey<MlDsa87>, protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let sig = ml_dsa::Signer::sign(key, &sig_structure(protected, payload));
    let bytes = sig.encode();
    assert_eq!(bytes.len(), 4627);
    bytes.as_slice().to_vec()
}

fn ed_sign(key: &EdKey, protected: &[u8], payload: &[u8]) -> [u8; 64] {
    ed25519_dalek::Signer::sign(key, &sig_structure(protected, payload)).to_bytes()
}

fn detached_half(key: &SigningKey<MlDsa87>, protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let sig = pq_sign(key, protected, payload);
    let mut out = vec![0x84];
    out.extend(bstr(protected));
    out.extend_from_slice(&[0xa0, 0xf6]);
    out.extend(bstr(&sig));
    out
}

fn count_nonoverlapping(haystack: &[u8], needle: &[u8]) -> usize {
    let mut count = 0;
    let mut index = 0;
    while index + needle.len() <= haystack.len() {
        if &haystack[index..index + needle.len()] == needle {
            count += 1;
            index += needle.len();
        } else {
            index += 1;
        }
    }
    count
}

fn file_private_key(file: &Value) -> Vec<u8> {
    let recipient = &file["recipient"];
    let ikm = Sha256::digest(recipient["seedLabel"].as_str().unwrap().as_bytes());
    assert_eq!(hex::encode(ikm), recipient["ikm"].as_str().unwrap());
    let (sk, pk) = derive_kem_key_pair(ikm.as_slice());
    assert_eq!(hex::encode(&sk), recipient["privateKey"].as_str().unwrap());
    assert_eq!(hex::encode(&pk), recipient["publicKey"].as_str().unwrap());
    sk
}

fn facts_of(file: &Value, group: &Value) -> DisclosureFacts {
    let pins = json!({
        "issuerRootPem": [file["keys"]["issuer"]["ed25519Spki"]],
        "payeeRootPem": [],
        "arbiterPem": [],
    });
    verify_disclosure_with_pair(
        &group["disclosure"],
        &group["opening"],
        &file["policy"],
        &pins,
        &group["heldReceiptHashes"],
    )
    .unwrap_or_else(|code| panic!("{}: {code}", group["id"]))
}

fn resealed_header(
    file: &Value,
    object: &Value,
    plaintext: &[u8],
    record_hash: &[u8],
    edit: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Value {
    let ed_seed: [u8; 32] = hex::decode(ED_SEED).unwrap().try_into().unwrap();
    let ed_key = EdKey::from_bytes(&ed_seed);
    let pq_key = pq_key(1);
    let issuer = &file["keys"]["issuer"];
    let ed_der = spki_der(issuer["ed25519Spki"].as_str().unwrap()).unwrap();
    let pq_der = spki_der(issuer["mlDsa87Spki"].as_str().unwrap()).unwrap();
    assert!(
        ed_der.ends_with(ed_key.as_ref().to_bytes().as_slice())
            && pq_der.ends_with(pq_key.as_ref().encode().as_slice()),
        "the seeds do not give the issuer's pair"
    );

    let classic_octets = hex::decode(object["receipt"]["coseHex"].as_str().unwrap()).unwrap();
    let classic = parse_sign1(&classic_octets).expect("classic half");
    assert_eq!(
        sign1_octets(&classic.protected, &classic.payload, &classic.signature),
        classic_octets,
        "the classic half is not a COSE_Sign1 with an empty unprotected header"
    );
    let pq_octets = hex::decode(object["pqCoseHex"].as_str().unwrap()).unwrap();
    let pq = parse_sign1(&pq_octets).expect("pq half");
    assert_eq!(
        sign1_octets(&pq.protected, &pq.payload, &pq.signature),
        pq_octets,
        "the ML-DSA-87 half is not a COSE_Sign1 with an empty unprotected header"
    );
    let parsed = super::parse_encrypt0(&classic.payload).expect("encrypt0");
    let protected_header = edit(&parsed.protected);

    let pk_bytes = hex::decode(file["recipient"]["publicKey"].as_str().unwrap()).unwrap();
    let pk = <MlKem1024P384 as KemTrait>::PublicKey::from_bytes(&pk_bytes).expect("recipient public key");
    let aad = encode(&Cbor::Array(vec![
        Cbor::Text("Encrypt0".into()),
        Cbor::Bytes(protected_header.clone()),
        Cbor::Bytes(record_hash.to_vec()),
    ]))
    .expect("aad");
    let mut rng = CounterRng { state: 1 };
    let (ek, ciphertext) = single_shot_seal_with_rng::<AesGcm256, HkdfSha384, MlKem1024P384>(
        &OpModeS::Base,
        &pk,
        &[],
        plaintext,
        &aad,
        &mut rng,
    )
    .expect("seal");
    let ek = ek.to_bytes();
    assert_eq!(ek.len(), super::EK_LEN);
    let mut encrypt0 = vec![0x83];
    encrypt0.extend(bstr(&protected_header));
    encrypt0.push(0xa1);
    encrypt0.extend(encode(&Cbor::Int(super::HDR_EK)).unwrap());
    encrypt0.extend(bstr(ek.as_slice()));
    encrypt0.extend(bstr(&ciphertext));

    let classic_sig = ed_sign(&ed_key, &classic.protected, &encrypt0);
    let new_classic = sign1_octets(&classic.protected, &encrypt0, &classic_sig);
    let old_digest = Sha384::digest(&classic_octets);
    let new_digest = Sha384::digest(&new_classic);
    assert_eq!(
        count_nonoverlapping(&pq.protected, old_digest.as_slice()),
        1,
        "the ML-DSA-87 header does not name the classic half once"
    );
    let mut pq_protected = pq.protected.clone();
    let at = pq_protected
        .windows(old_digest.len())
        .position(|window| window == old_digest.as_slice())
        .expect("pair digest");
    pq_protected[at..at + old_digest.len()].copy_from_slice(new_digest.as_slice());
    let pq_sig = pq_sign(&pq_key, &pq_protected, &encrypt0);
    let mut out = object.clone();
    out["receipt"] = json!({"coseHex": hex::encode(new_classic)});
    out["pqCoseHex"] = json!(hex::encode(sign1_octets(&pq_protected, &encrypt0, &pq_sig)));
    out
}

fn record_hash(group: &Value) -> Vec<u8> {
    hex::decode(group["record"]["disclosureRecordHash"].as_str().unwrap()).unwrap()
}

fn open_group(file: &Value, group: &Value, sealed: Value) -> Opened {
    let facts = facts_of(file, group);
    let sk = file_private_key(file);
    open_sealed_disclosure(&facts, group["kemStatementHash"].as_str().unwrap(), &sk, &sealed)
}

fn want_refusal(got: &Opened, code: &str) {
    assert!(
        !got.ok && got.code.as_deref() == Some(code) && got.plaintexts.is_empty(),
        "ok {} code {:?} plaintexts {}, want {code}",
        got.ok,
        got.code,
        got.plaintexts.len()
    );
}

struct CompactFx {
    file: &'static Value,
    group_at: usize,
    object: Value,
    presentation: Vec<u8>,
    detached: Vec<u8>,
    holder: Vec<u8>,
    issued: Vec<u8>,
    protected: Vec<u8>,
    payload: Vec<u8>,
    issuer_ed: Vec<u8>,
    issuer_pq: Vec<u8>,
    key: SigningKey<MlDsa87>,
    other_issued: Vec<u8>,
}

impl CompactFx {
    fn group(&self) -> &Value {
        &self.file["groups"][self.group_at]
    }
}

fn load_compact() -> CompactFx {
    let file = load_file();
    let mut presentation = None;
    let mut detached = None;
    let mut holder = None;
    let mut group_at = 0;
    let mut object = None;
    let mut other_issued = None;
    for (index, group) in file["groups"].as_array().unwrap().iter().enumerate() {
        for case in group["cases"].as_array().unwrap() {
            if case["expected"]["verdict"] != "opened" {
                continue;
            }
            let raw = hex::decode(case["expected"]["plaintexts"][0].as_str().unwrap()).unwrap();
            let parts = presented_parts(&raw);
            if parts.len() == 3 && presentation.is_none() {
                assert_eq!(
                    padded_parts(&[&parts[0], &parts[1], &parts[2]]),
                    raw,
                    "padded triple does not rebuild the compact plaintext"
                );
                let top = decode(&parts[1]).expect("detached");
                let Cbor::Array(arr) = &top else {
                    panic!("detached")
                };
                assert!(matches!(arr[2], Cbor::Null), "issuer half payload is not null");
                group_at = index;
                object = Some(case["sealed"][0].clone());
                presentation = Some(parts[0].clone());
                detached = Some(parts[1].clone());
                holder = Some(parts[2].clone());
            }
            if parts.len() == 2 && other_issued.is_none() {
                other_issued = Some(super::issued_octets(&parts[0]).expect("other issued"));
            }
        }
    }
    let presentation = presentation.expect("compact triple");
    let other_issued = other_issued.expect("the other issued receipt");
    let group = &file["groups"][group_at];
    let facts = facts_of(file, group);
    let issued = super::issued_octets(&presentation).expect("issued");
    let top = decode(detached.as_ref().unwrap()).unwrap();
    let Cbor::Array(arr) = top else { panic!("detached") };
    let Cbor::Bytes(protected) = arr[0].clone() else {
        panic!("protected");
    };
    let payload = parse_sign1(&issued).expect("issued").payload;
    let issuer_pq = facts.pair().ml_dsa87_spki.clone();
    CompactFx {
        file,
        group_at,
        object: object.unwrap(),
        presentation,
        detached: detached.unwrap(),
        holder: holder.unwrap(),
        issued,
        protected,
        payload,
        issuer_ed: facts.pair().ed25519_spki.clone(),
        key: issuer_pq_key(&issuer_pq),
        issuer_pq,
        other_issued,
    }
}

fn open_edited_half(fx: &CompactFx, protected: &[u8], payload: &[u8]) -> Opened {
    let detached = detached_half(&fx.key, protected, payload);
    let plain = padded_parts(&[&fx.presentation, &detached, &fx.holder]);
    let object = resealed_header(fx.file, &fx.object, &plain, &record_hash(fx.group()), |header| {
        header.to_vec()
    });
    open_group(fx.file, fx.group(), Value::Array(vec![object]))
}

fn pair_bound(protected: &[u8], classic: &[u8]) -> Vec<u8> {
    let digest = Sha384::digest(classic);
    edited_header(protected, |pairs| {
        let key = Cbor::Text(PAIR.into());
        let Cbor::Array(mut arr) = pairs
            .iter()
            .find(|(found, _)| *found == key)
            .expect("pair")
            .1
            .clone()
        else {
            panic!("pair");
        };
        arr[2] = Cbor::Bytes(digest.to_vec());
        set_header(pairs, key, Cbor::Array(arr));
    })
}

fn outcome_aborted(payload: &[u8]) -> Vec<u8> {
    // Claim -70012 is a 7-byte text. "aborted" is the same length, so the
    // rewrite stays inside the original definite-length text and leaves the
    // simple values around it untouched.
    let marker = [0x3a, 0x00, 0x01, 0x11, 0x7b, 0x67];
    let at = payload
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("outcome");
    let start = at + marker.len();
    assert_eq!(&payload[start..start + 7], b"settled", "outcome");
    let mut out = payload.to_vec();
    out[start..start + 7].copy_from_slice(b"aborted");
    assert_ne!(out, payload, "the issued payload did not change");
    out
}

fn rebound(fx: &CompactFx, issued: &[u8], payload: &[u8]) -> Vec<u8> {
    let protected = pair_bound(&fx.protected, issued);
    let detached = detached_half(&fx.key, &protected, payload);
    let Cbor::Array(arr) = decode(&detached).unwrap() else {
        panic!("detached");
    };
    let Cbor::Bytes(sig) = &arr[3] else {
        panic!("signature")
    };
    assert_eq!(
        blinded_header_problem(issued, &protected, payload).expect("header"),
        "",
        "header setup"
    );
    assert!(
        pq_signature_ok(&fx.issuer_pq, &protected, payload, sig),
        "the ML-DSA-87 signature does not verify"
    );
    let issued_msg = parse_sign1(issued).unwrap();
    assert!(
        !ed_signature_ok(
            &fx.issuer_ed,
            &issued_msg.protected,
            &issued_msg.payload,
            &issued_msg.signature
        ),
        "the classic signature verifies under the pinned key"
    );
    detached
}

struct TwoFx {
    file: &'static Value,
    group_at: usize,
    object: Value,
    sealed: Value,
    presentation: Vec<u8>,
    pq: Vec<u8>,
    issued: Vec<u8>,
    issuer_ed: Vec<u8>,
    issuer_pq: Vec<u8>,
    key: SigningKey<MlDsa87>,
}

impl TwoFx {
    fn group(&self) -> &Value {
        &self.file["groups"][self.group_at]
    }
}

fn load_two() -> TwoFx {
    let file = load_file();
    let mut found = None;
    for (index, group) in file["groups"].as_array().unwrap().iter().enumerate() {
        for case in group["cases"].as_array().unwrap() {
            if case["expected"]["verdict"] != "opened" {
                continue;
            }
            let raw = hex::decode(case["expected"]["plaintexts"][0].as_str().unwrap()).unwrap();
            let parts = presented_parts(&raw);
            if parts.len() != 2 || found.is_some() {
                continue;
            }
            assert_eq!(
                padded_parts(&[&parts[0], &parts[1]]),
                raw,
                "padded plaintext does not rebuild the two-element plaintext"
            );
            found = Some((index, case["sealed"].clone(), parts));
        }
    }
    let (group_at, sealed, parts) = found.expect("two-element plaintext");
    let group = &file["groups"][group_at];
    let facts = facts_of(file, group);
    let issued = super::issued_octets(&parts[0]).expect("issued");
    let payload = parse_sign1(&issued).expect("issued").payload;
    let pq_msg = parse_sign1(&parts[1]).expect("pq half");
    assert_eq!(
        pq_msg.payload, payload,
        "the PQ half payload is not the issued payload"
    );
    let issuer_pq = facts.pair().ml_dsa87_spki.clone();
    let key = issuer_pq_key(&issuer_pq);
    assert!(
        pq_signature_ok(&issuer_pq, &pq_msg.protected, &pq_msg.payload, &pq_msg.signature),
        "the pinned key does not verify the PQ half"
    );
    TwoFx {
        file,
        group_at,
        object: sealed[0].clone(),
        sealed,
        presentation: parts[0].clone(),
        pq: parts[1].clone(),
        issued,
        issuer_ed: facts.pair().ed25519_spki.clone(),
        issuer_pq,
        key,
    }
}

fn replace_issued(presentation: &[u8], issued: &[u8]) -> Vec<u8> {
    let msg = parse_sign1(issued).expect("issued");
    let Cbor::Array(arr) = decode(presentation).expect("presentation") else {
        panic!("presentation");
    };
    assert_eq!(arr.len(), 4);
    let Cbor::Bytes(protected) = &arr[0] else {
        panic!("presentation")
    };
    let Cbor::Bytes(payload) = &arr[2] else {
        panic!("presentation")
    };
    let Cbor::Bytes(signature) = &arr[3] else {
        panic!("presentation")
    };
    let header_bytes = edited_header(protected, |pairs| {
        let key = Cbor::Int(13);
        let Cbor::Array(parts) = pairs
            .iter()
            .find(|(found, _)| *found == key)
            .expect("kcwt")
            .1
            .clone()
        else {
            panic!("kcwt");
        };
        assert_eq!(parts.len(), 4);
        let mut next = parts;
        next[0] = Cbor::Bytes(msg.protected.clone());
        next[1] = Cbor::Map(Vec::new());
        next[2] = Cbor::Bytes(msg.payload.clone());
        next[3] = Cbor::Bytes(msg.signature.clone());
        set_header(pairs, key, Cbor::Array(next));
    });
    let mut out = vec![0x84];
    out.extend(bstr(&header_bytes));
    out.extend(encode_cbor(&arr[1]));
    out.extend(bstr(payload));
    out.extend(bstr(signature));
    let got = super::issued_octets(&out).expect("replaced presentation");
    assert_eq!(
        got, issued,
        "replaced presentation does not carry the issued SD-CWT"
    );
    out
}

fn open_two(fx: &TwoFx, presentation: &[u8], pq: &[u8], issued: &[u8]) -> Result<(), &'static str> {
    let got = super::issued_octets(presentation).expect("presentation");
    assert_eq!(got, issued, "presentation issued octets");
    let sum = Sha256::digest(issued);
    let record = record_hash(fx.group());
    let plain = padded_parts(&[presentation, pq]);
    let object = resealed_header(fx.file, &fx.object, &plain, &record, |protected| {
        edited_header(protected, |pairs| {
            set_header(pairs, Cbor::Int(HDR_RECEIPT_HASH), Cbor::Bytes(sum.to_vec()));
        })
    });
    let facts = facts_of(fx.file, fx.group());
    let payload = super::envelope_payload(&object, &facts).expect("envelope");
    let parsed = super::parse_encrypt0(&payload).expect("encrypt0");
    let sk = file_private_key(fx.file);
    open_encrypt0(
        &sk,
        &parsed,
        &record,
        &facts.pair().ed25519_spki,
        &facts.pair().ml_dsa87_spki,
    )
    .map(|_| ())
}

fn resign_two(fx: &TwoFx, issued: &[u8], payload: &[u8]) -> Vec<u8> {
    let msg = parse_sign1(&fx.pq).unwrap();
    let protected = pair_bound(&msg.protected, issued);
    let sig = pq_sign(&fx.key, &protected, payload);
    assert!(
        pq_signature_ok(&fx.issuer_pq, &protected, payload, &sig),
        "the ML-DSA-87 signature does not verify"
    );
    let issued_msg = parse_sign1(issued).unwrap();
    assert!(
        !ed_signature_ok(
            &fx.issuer_ed,
            &issued_msg.protected,
            &issued_msg.payload,
            &issued_msg.signature
        ),
        "the classic signature verifies under the pinned key"
    );
    sign1_octets(&protected, payload, &sig)
}

fn issued_rebound(
    fx: &TwoFx,
    edit: impl FnOnce(&mut Vec<(Cbor, Cbor)>),
    detail: &str,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let msg = parse_sign1(&fx.issued).unwrap();
    let protected = edited_header(&msg.protected, edit);
    let key = pinned_ed25519(&fx.issuer_ed);
    let sig = ed_sign(&key, &protected, &msg.payload);
    assert!(
        ed_signature_ok(&fx.issuer_ed, &protected, &msg.payload, &sig),
        "the pinned key does not verify the issued signature"
    );
    let issued = sign1_octets(&protected, &msg.payload, &sig);
    assert_ne!(issued, fx.issued, "the issued SD-CWT did not change");
    let pq_msg = parse_sign1(&fx.pq).unwrap();
    let pq_protected = pair_bound(&pq_msg.protected, &issued);
    let pq_sig = pq_sign(&fx.key, &pq_protected, &msg.payload);
    assert!(
        pq_signature_ok(&fx.issuer_pq, &pq_protected, &msg.payload, &pq_sig),
        "the ML-DSA-87 signature does not verify"
    );
    let pq = sign1_octets(&pq_protected, &msg.payload, &pq_sig);
    assert_eq!(
        blinded_profile_detail(&issued, &pq).expect("profile"),
        detail,
        "profile setup"
    );
    let presentation = replace_issued(&fx.presentation, &issued);
    (presentation, pq, issued)
}

fn assert_err(result: Result<(), &'static str>, code: &str) {
    assert_eq!(result, Err(code), "want {code}");
}

/// The restored issuer half is signed by the ML-DSA-87 key this test pins.
/// A header or pair fault is the issuance path's code: `pq-suite-mismatch`
/// from the profile, and `issuer-key-mismatch` when the kid is another key's.
#[test]
fn restored_issuer_half_header() {
    let fx = load_compact();
    assert_ne!(
        fx.issued, fx.other_issued,
        "the other receipt is the compact receipt"
    );

    let got = open_edited_half(&fx, &fx.protected, &fx.payload);
    assert!(got.ok && got.code.is_none(), "signed header: {:?} ", got.code);

    let protected = edited_header(&fx.protected, |header| {
        set_header(header, Cbor::Int(1), Cbor::Int(-49))
    });
    want_refusal(
        &open_edited_half(&fx, &protected, &fx.payload),
        "pq-suite-mismatch",
    );

    let protected = edited_header(&fx.protected, |header| {
        set_header(header, Cbor::Int(3), Cbor::Text(KBT.into()))
    });
    want_refusal(
        &open_edited_half(&fx, &protected, &fx.payload),
        "pq-suite-mismatch",
    );

    let other = pq_key(2);
    let der = pq_der(&fx.issuer_pq, other.as_ref().encode().as_slice());
    let kid = kid_of(&der);
    assert_ne!(kid, kid_of(&fx.issuer_pq), "the other key has the pinned kid");
    let protected = edited_header(&fx.protected, |header| {
        set_header(header, Cbor::Int(4), Cbor::Bytes(kid))
    });
    want_refusal(
        &open_edited_half(&fx, &protected, &fx.payload),
        "issuer-key-mismatch",
    );

    let protected = edited_header(&fx.protected, |header| {
        set_header(header, Cbor::Int(7), Cbor::Int(1))
    });
    want_refusal(
        &open_edited_half(&fx, &protected, &fx.payload),
        "pq-suite-mismatch",
    );

    let digest = Sha384::digest(&fx.other_issued);
    let protected = edited_header(&fx.protected, |header| {
        let key = Cbor::Text(PAIR.into());
        let Cbor::Array(mut arr) = header
            .iter()
            .find(|(found, _)| *found == key)
            .expect("pair")
            .1
            .clone()
        else {
            panic!("pair");
        };
        arr[2] = Cbor::Bytes(digest.to_vec());
        set_header(header, key, Cbor::Array(arr));
    });
    want_refusal(
        &open_edited_half(&fx, &protected, &fx.payload),
        "pq-suite-mismatch",
    );

    // The signature covers the changed payload and still verifies. The pair
    // label still names the original issued receipt, so the pair check
    // refuses it.
    let payload = outcome_aborted(&fx.payload);
    let issued_msg = parse_sign1(&fx.issued).unwrap();
    let issued = sign1_octets(&issued_msg.protected, &payload, &issued_msg.signature);
    let detached = detached_half(&fx.key, &fx.protected, &payload);
    assert_err(
        super::verify_compact_triple(
            &fx.presentation,
            &detached,
            &fx.holder,
            &issued,
            &fx.issuer_ed,
            &fx.issuer_pq,
        ),
        "pq-suite-mismatch",
    );
}

/// The issued SD-CWT's Ed25519 signature is checked under the pinned key in
/// both plaintext forms. A bad classic half is `classic-signature-bad`.
#[test]
fn sealed_issued_classic() {
    let fx = load_compact();
    assert_eq!(
        super::verify_compact_triple(
            &fx.presentation,
            &fx.detached,
            &fx.holder,
            &fx.issued,
            &fx.issuer_ed,
            &fx.issuer_pq,
        ),
        Ok(())
    );
    let got = open_edited_half(&fx, &fx.protected, &fx.payload);
    assert!(got.ok && got.code.is_none(), "compact valid: {:?}", got.code);

    let issued_msg = parse_sign1(&fx.issued).unwrap();
    let payload = outcome_aborted(&issued_msg.payload);
    let issued = sign1_octets(&issued_msg.protected, &payload, &issued_msg.signature);
    let detached = rebound(&fx, &issued, &payload);
    assert_err(
        super::verify_compact_triple(
            &fx.presentation,
            &detached,
            &fx.holder,
            &issued,
            &fx.issuer_ed,
            &fx.issuer_pq,
        ),
        "classic-signature-bad",
    );

    let other = other_ed25519(&fx.issuer_ed);
    let sig = ed_sign(&other, &issued_msg.protected, &issued_msg.payload);
    let der = ed_der(&other.as_ref().to_bytes());
    assert!(
        ed_signature_ok(&der, &issued_msg.protected, &issued_msg.payload, &sig),
        "the other key's signature does not verify"
    );
    let issued = sign1_octets(&issued_msg.protected, &issued_msg.payload, &sig);
    let detached = rebound(&fx, &issued, &issued_msg.payload);
    assert_err(
        super::verify_compact_triple(
            &fx.presentation,
            &detached,
            &fx.holder,
            &issued,
            &fx.issuer_ed,
            &fx.issuer_pq,
        ),
        "classic-signature-bad",
    );

    let two = load_two();
    let got = open_group(two.file, two.group(), two.sealed.clone());
    assert!(got.ok && got.code.is_none(), "two-element valid: {:?}", got.code);
    assert_eq!(open_two(&two, &two.presentation, &two.pq, &two.issued), Ok(()));

    let issued_msg = parse_sign1(&two.issued).unwrap();
    let payload = outcome_aborted(&issued_msg.payload);
    let issued = sign1_octets(&issued_msg.protected, &payload, &issued_msg.signature);
    let pq = resign_two(&two, &issued, &payload);
    let presentation = replace_issued(&two.presentation, &issued);
    assert_err(
        open_two(&two, &presentation, &pq, &issued),
        "classic-signature-bad",
    );

    let other = other_ed25519(&two.issuer_ed);
    let sig = ed_sign(&other, &issued_msg.protected, &issued_msg.payload);
    let issued = sign1_octets(&issued_msg.protected, &issued_msg.payload, &sig);
    let pq = resign_two(&two, &issued, &issued_msg.payload);
    let presentation = replace_issued(&two.presentation, &issued);
    assert_err(
        open_two(&two, &presentation, &pq, &issued),
        "classic-signature-bad",
    );
}

/// The two-element form runs the issuer checks the compact path runs.
#[test]
fn two_element_issuer_half() {
    let two = load_two();
    let other = load_compact().issued;
    assert_ne!(other, two.issued, "the other receipt is the two-element receipt");

    let got = open_group(two.file, two.group(), two.sealed.clone());
    assert!(got.ok && got.code.is_none(), "valid: {:?}", got.code);
    assert_eq!(open_two(&two, &two.presentation, &two.pq, &two.issued), Ok(()));

    let msg = parse_sign1(&two.pq).unwrap();
    let protected = edited_header(&msg.protected, |header| {
        set_header(header, Cbor::Int(1), Cbor::Int(-49))
    });
    let sig = pq_sign(&two.key, &protected, &msg.payload);
    assert!(
        pq_signature_ok(&two.issuer_pq, &protected, &msg.payload, &sig),
        "the ML-DSA-87 signature does not verify"
    );
    let pq = sign1_octets(&protected, &msg.payload, &sig);
    assert_eq!(blinded_profile_detail(&two.issued, &pq).unwrap(), "pq-alg");
    assert_err(
        open_two(&two, &two.presentation, &pq, &two.issued),
        "pq-suite-mismatch",
    );

    let digest = Sha384::digest(&other);
    let protected = edited_header(&msg.protected, |header| {
        let key = Cbor::Text(PAIR.into());
        let Cbor::Array(mut arr) = header
            .iter()
            .find(|(found, _)| *found == key)
            .expect("pair")
            .1
            .clone()
        else {
            panic!("pair");
        };
        arr[2] = Cbor::Bytes(digest.to_vec());
        set_header(header, key, Cbor::Array(arr));
    });
    let sig = pq_sign(&two.key, &protected, &msg.payload);
    assert!(pq_signature_ok(&two.issuer_pq, &protected, &msg.payload, &sig));
    let pq = sign1_octets(&protected, &msg.payload, &sig);
    assert_eq!(blinded_profile_detail(&two.issued, &pq).unwrap(), "pair-digest");
    assert_err(
        open_two(&two, &two.presentation, &pq, &two.issued),
        "pq-suite-mismatch",
    );

    let other_key = pq_key(2);
    let sig = pq_sign(&other_key, &msg.protected, &msg.payload);
    assert_eq!(sig.len(), msg.signature.len());
    assert!(
        !pq_signature_ok(&two.issuer_pq, &msg.protected, &msg.payload, &sig),
        "the other signature is not a full signature the pinned key rejects"
    );
    let pq = sign1_octets(&msg.protected, &msg.payload, &sig);
    assert_eq!(blinded_profile_detail(&two.issued, &pq).unwrap(), "");
    assert_err(
        open_two(&two, &two.presentation, &pq, &two.issued),
        "pq-signature-bad",
    );

    let (presentation, pq, issued) = issued_rebound(
        &two,
        |header| set_header(header, Cbor::Int(1), Cbor::Int(-8)),
        "classic-alg",
    );
    assert_err(open_two(&two, &presentation, &pq, &issued), "pq-suite-mismatch");

    let (presentation, pq, issued) = issued_rebound(
        &two,
        |header| {
            set_header(header, Cbor::Int(3), Cbor::Text(KBT.into()));
            drop_header(header, &Cbor::Int(16));
            drop_header(header, &Cbor::Int(170));
        },
        "content-type",
    );
    assert_err(open_two(&two, &presentation, &pq, &issued), "pq-suite-mismatch");
}
