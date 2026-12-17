//! Sealed disclosures: the draft-ietf-hpke-pq-05 Appendix A.6 known-answer
//! test, then the eight sealed cases of vectors/sealed-v1.json.
//!
//! The recipient, the disclosure record hash, the ordered receipt hashes and
//! the signing pair come only from a successful verification of the record.

use cedulon_verify::cbor::{Cbor, decode};
use cedulon_verify::cose::parse_sign1;
use cedulon_verify::dispute::{DisclosureFacts, verify_disclosure_with_pair};
use cedulon_verify::public_value::spki_der;
use cedulon_verify::sealed::{derive_kem_key_pair, open_sealed_disclosure};
use hpke::aead::{AeadCtxR, AesGcm256};
use hpke::kdf::HkdfSha384;
use hpke::kem::MlKem1024P384;
use hpke::{Deserializable, Kem, OpModeR, setup_receiver, single_shot_open};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::OnceLock;

type PrivateKey = <MlKem1024P384 as Kem>::PrivateKey;
type EncappedKey = <MlKem1024P384 as Kem>::EncappedKey;

const DERIVATION: &str = "ikm is the SHA-256 of the UTF-8 seed label; (privateKey, publicKey) = DeriveKeyPair(ikm) of MLKEM1024-P384, serialized";

fn load() -> &'static Value {
    static FILE: OnceLock<Value> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("vectors")
            .join("sealed-v1.json");
        serde_json::from_str(&std::fs::read_to_string(path).expect("sealed vectors")).expect("sealed JSON")
    })
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex text")).expect("lowercase hex")
}

fn number(value: &Value) -> u64 {
    value.as_u64().expect("an unsigned number")
}

fn receiver(
    sk: &PrivateKey,
    enc: &EncappedKey,
    info: &[u8],
) -> AeadCtxR<AesGcm256, HkdfSha384, MlKem1024P384> {
    setup_receiver::<AesGcm256, HkdfSha384, MlKem1024P384>(&OpModeR::Base, sk, enc, info).expect("SetupR")
}

fn open_alone(sk: &PrivateKey, enc: &EncappedKey, info: &[u8], entry: &Value, aad: &[u8]) -> Option<String> {
    single_shot_open::<AesGcm256, HkdfSha384, MlKem1024P384>(
        &OpModeR::Base,
        sk,
        enc,
        info,
        &bytes(&entry["ct"]),
        aad,
    )
    .ok()
    .map(hex::encode)
}

/// draft-ietf-hpke-pq-05 A.6 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM), base mode.
#[test]
fn a6_known_answer() {
    let kat = &load()["kat"];
    let setup = &kat["setup"];
    assert_eq!(number(&setup["mode"]), 0);
    assert_eq!(number(&setup["kem_id"]), u64::from(MlKem1024P384::KEM_ID));
    assert_eq!(number(&setup["kdf_id"]), 2);
    assert_eq!(number(&setup["aead_id"]), 2);

    let (sk_bytes, pk_bytes) = derive_kem_key_pair(&bytes(&setup["ikmR"]));
    assert_eq!(
        hex::encode(&sk_bytes),
        setup["skRm"].as_str().unwrap(),
        "A.6 skRm"
    );
    assert_eq!(
        hex::encode(&pk_bytes),
        setup["pkRm"].as_str().unwrap(),
        "A.6 pkRm"
    );
    let sk = PrivateKey::from_bytes(&sk_bytes).expect("skRm deserializes");
    let enc = EncappedKey::from_bytes(&bytes(&setup["enc"])).expect("enc deserializes");
    let info = bytes(&setup["info"]);
    let shared = MlKem1024P384::decap(&sk, None, &enc).expect("Decap");
    assert_eq!(
        hex::encode(shared.0),
        setup["shared_secret"].as_str().unwrap(),
        "A.6 shared_secret"
    );

    let encryptions = kat["encryptions"].as_array().expect("encryptions");
    assert_eq!(encryptions.len(), 10);
    for (i, entry) in encryptions.iter().enumerate() {
        assert_eq!(
            number(&entry["sequence number"]),
            i as u64,
            "A.6 entries are in sequence"
        );
    }
    let zero = &encryptions[0];
    let one = &encryptions[1];

    let mut in_order = receiver(&sk, &enc, &info);
    let first = in_order
        .open(&bytes(&zero["ct"]), &bytes(&zero["aad"]))
        .map(hex::encode)
        .ok();
    assert_eq!(
        first.as_deref(),
        zero["pt"].as_str(),
        "A.6 entry 0 opens in sequence"
    );

    // On its own, in a fresh context at sequence number zero: entry zero
    // opens; entry one, sealed at sequence number one, does not.
    let alone = open_alone(&sk, &enc, &info, zero, &bytes(&zero["aad"]));
    assert_eq!(
        alone.as_deref(),
        zero["pt"].as_str(),
        "A.6 entry 0 opens on its own"
    );
    let alone = open_alone(&sk, &enc, &info, one, &bytes(&one["aad"]));
    assert_eq!(alone, None, "A.6 entry 1 does not open on its own");

    for (i, entry) in encryptions.iter().enumerate().skip(1) {
        let pt = in_order
            .open(&bytes(&entry["ct"]), &bytes(&entry["aad"]))
            .map(hex::encode)
            .ok();
        assert_eq!(
            pt.as_deref(),
            entry["pt"].as_str(),
            "A.6 entry {i} opens in sequence"
        );
    }

    let exports = kat["exports"].as_array().expect("exports");
    assert_eq!(exports.len(), 5);
    let mut matched = 0;
    for entry in exports {
        let mut out = vec![0u8; number(&entry["L"]) as usize];
        in_order
            .export(&bytes(&entry["exporter_context"]), &mut out)
            .expect("Export");
        assert_eq!(
            hex::encode(&out),
            entry["exported_value"].as_str().unwrap(),
            "A.6 export"
        );
        matched += 1;
    }
    assert_eq!(matched, 5, "five exported values, byte for byte");
}

/// The record's facts, from verifying the record under the issuer's pin and the policy.
fn verified_record(f: &Value) -> DisclosureFacts {
    let pins = json!({
        "issuerRootPem": [f["keys"]["issuer"]["ed25519Spki"]],
        "payeeRootPem": [],
        "arbiterPem": [],
    });
    let facts = verify_disclosure_with_pair(
        &f["disclosure"],
        &f["opening"],
        &f["policy"],
        &pins,
        &f["heldReceiptHashes"],
    )
    .expect("the disclosure record verifies");
    let record = &f["record"];
    assert_eq!(facts.recipient(), record["recipient"].as_str().unwrap());
    assert_eq!(
        facts.disclosure_record_hash(),
        record["disclosureRecordHash"].as_str().unwrap()
    );
    let listed: Vec<&str> = record["receiptHashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap())
        .collect();
    assert_eq!(facts.receipt_hashes(), listed);
    let rows: Vec<(String, Vec<String>)> = record["claims"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let names = row["claims"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap().to_string());
            (row["receiptHash"].as_str().unwrap().to_string(), names.collect())
        })
        .collect();
    assert_eq!(facts.claims(), rows);
    assert_eq!(
        facts.pair().ed25519_spki,
        spki_der(record["pair"]["ed25519Spki"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        facts.pair().ml_dsa87_spki,
        spki_der(record["pair"]["mlDsa87Spki"].as_str().unwrap()).unwrap()
    );
    facts
}

/// The recipient private key, following the file's own derivation.
fn derived_recipient(f: &Value) -> (Vec<u8>, Vec<u8>) {
    let recipient = &f["recipient"];
    // The file states its derivation first and may add a note after it.
    assert!(
        recipient["derivation"]
            .as_str()
            .is_some_and(|d| d.starts_with(DERIVATION))
    );
    let ikm = Sha256::digest(recipient["seedLabel"].as_str().unwrap().as_bytes());
    assert_eq!(hex::encode(ikm), recipient["ikm"].as_str().unwrap());
    let (sk, pk) = derive_kem_key_pair(&ikm);
    assert_eq!(
        hex::encode(&sk),
        recipient["privateKey"].as_str().unwrap(),
        "recipient private key"
    );
    assert_eq!(
        hex::encode(&pk),
        recipient["publicKey"].as_str().unwrap(),
        "recipient public key"
    );
    (sk, pk)
}

/// The recipient's KEM key pair, following the file's own derivation.
fn recipient_key(f: &Value) -> Vec<u8> {
    let (sk, pk) = derived_recipient(f);
    // The KEM key statement names this public key (label -71023).
    let statement =
        parse_sign1(&bytes(&f["recipient"]["kemStatement"]["receipt"]["coseHex"])).expect("statement");
    let payload = decode(&statement.payload).expect("statement payload");
    assert_eq!(payload.get_int(-71023), Some(&Cbor::Bytes(pk)));
    sk
}

/// The KEM key statement hash: the SHA-256 of the statement's classic half.
fn statement_hash(f: &Value) -> String {
    let recipient = &f["recipient"];
    let computed = hex::encode(Sha256::digest(bytes(
        &recipient["kemStatement"]["receipt"]["coseHex"],
    )));
    assert_eq!(computed, recipient["kemStatementHash"].as_str().unwrap());
    computed
}

#[test]
fn sealed_cases() {
    let f = load();
    let facts = verified_record(f);
    let sk = recipient_key(f);
    let statement = statement_hash(f);
    let cases = f["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 8);
    let mut failures = Vec::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let expected = &c["expected"];
        let got = open_sealed_disclosure(&facts, &statement, &sk, &c["sealed"]);
        match expected["verdict"].as_str().unwrap() {
            "opened" => {
                assert_eq!(id, "positive");
                assert_eq!(facts.receipt_hashes().len(), 2, "{id}: two receipts");
                assert_eq!(
                    c["sealed"].as_array().unwrap().len(),
                    2,
                    "{id}: two sealed objects"
                );
                let receipts: Vec<&str> = expected["receipts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r["receiptHash"].as_str().unwrap())
                    .collect();
                assert_eq!(
                    receipts,
                    facts.receipt_hashes(),
                    "{id}: receipts in the record's order"
                );
                let want: Vec<&str> = expected["plaintexts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p.as_str().unwrap())
                    .collect();
                let plaintexts: Vec<String> = got.plaintexts.iter().map(hex::encode).collect();
                if !got.ok || got.code.is_some() || plaintexts != want {
                    failures.push(format!(
                        "{id}: {:?} at {:?}, {} plaintexts",
                        got.code,
                        got.index,
                        plaintexts.len()
                    ));
                }
            }
            "refused" => {
                let code = expected["code"].as_str().unwrap();
                if got.ok
                    || got.code.as_deref() != Some(code)
                    || got.index != Some(1)
                    || !got.plaintexts.is_empty()
                {
                    failures.push(format!(
                        "{id}: want {code} at 1, got {:?} at {:?}",
                        got.code, got.index
                    ));
                }
            }
            other => panic!("{id}: verdict {other}"),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Objects may come in any order; each is matched to the receipt its protected
/// `receiptHash` names, and the plaintexts follow the record's order.
#[test]
fn sealed_objects_in_reverse_order() {
    let f = load();
    let facts = verified_record(f);
    let sk = recipient_key(f);
    let statement = statement_hash(f);
    let positive = &f["cases"][0];
    assert_eq!(positive["id"], "positive");
    let sealed = positive["sealed"].as_array().unwrap();
    let reversed = Value::Array(sealed.iter().rev().cloned().collect());
    let got = open_sealed_disclosure(&facts, &statement, &sk, &reversed);
    let want: Vec<&str> = positive["expected"]["plaintexts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    let plaintexts: Vec<String> = got.plaintexts.iter().map(hex::encode).collect();
    assert!(got.ok, "{:?} at {:?}", got.code, got.index);
    assert_eq!(plaintexts, want, "plaintexts in the record's order");
}

/// One object per listed receipt: a receipt named twice, a listed receipt
/// without its object, or one object too many is `disclosure-receipt-set`.
#[test]
fn sealed_object_set() {
    let f = load();
    let facts = verified_record(f);
    let sk = recipient_key(f);
    let statement = statement_hash(f);
    let sealed = f["cases"][0]["sealed"].as_array().unwrap();
    let (first, second) = (sealed[0].clone(), sealed[1].clone());
    for (name, objects, index) in [
        ("one object twice", vec![first.clone(), first.clone()], Some(0)),
        ("one receipt missing", vec![second.clone()], None),
        (
            "one object too many",
            vec![first, second.clone(), second],
            Some(1),
        ),
        ("no object", vec![], None),
    ] {
        let got = open_sealed_disclosure(&facts, &statement, &sk, &Value::Array(objects));
        assert!(
            !got.ok && got.code.as_deref() == Some("disclosure-receipt-set") && got.index == index,
            "{name}: {:?} at {:?}",
            got.code,
            got.index
        );
        assert!(got.plaintexts.is_empty(), "{name}: no plaintexts");
    }
}

fn load_v2() -> &'static Value {
    static FILE: OnceLock<Value> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("vectors")
            .join("sealed-v2.json");
        serde_json::from_str(&std::fs::read_to_string(path).expect("sealed-v2 vectors"))
            .expect("sealed-v2 JSON")
    })
}

/// One sealed-v2 group, verified under the file's issuer pin and policy.
fn verified_group(file: &Value, group: &Value) -> DisclosureFacts {
    let pins = json!({
        "issuerRootPem": [file["keys"]["issuer"]["ed25519Spki"]],
        "payeeRootPem": [],
        "arbiterPem": [],
    });
    let facts = verify_disclosure_with_pair(
        &group["disclosure"],
        &group["opening"],
        &file["policy"],
        &pins,
        &group["heldReceiptHashes"],
    )
    .unwrap_or_else(|code| panic!("{}: {code}", group["id"]));
    let record = &group["record"];
    assert_eq!(facts.recipient(), record["recipient"].as_str().unwrap());
    assert_eq!(
        facts.disclosure_record_hash(),
        record["disclosureRecordHash"].as_str().unwrap()
    );
    let listed: Vec<&str> = record["receiptHashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap())
        .collect();
    assert_eq!(facts.receipt_hashes(), listed);
    assert_eq!(
        facts.pair().ed25519_spki,
        spki_der(record["pair"]["ed25519Spki"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        facts.pair().ml_dsa87_spki,
        spki_der(record["pair"]["mlDsa87Spki"].as_str().unwrap()).unwrap()
    );
    facts
}

/// The group's KEM statement hash, checked against the statement's classic half.
fn group_statement(group: &Value) -> String {
    let statement = &group["kemStatement"];
    let computed = hex::encode(Sha256::digest(bytes(&statement["receipt"]["coseHex"])));
    assert_eq!(computed, group["kemStatementHash"].as_str().unwrap());
    let parsed = parse_sign1(&bytes(&statement["receipt"]["coseHex"])).expect("statement");
    let payload = decode(&parsed.payload).expect("statement payload");
    assert_eq!(
        payload.get_int(-71023),
        Some(&Cbor::Bytes(
            hex::decode(load_v2()["recipient"]["publicKey"].as_str().unwrap()).unwrap()
        ))
    );
    computed
}

/// `vectors/sealed-v2.json`: the holder group's compact triple opens, and the
/// classic group's two-element plaintext opens. Receipt hashes and plaintext
/// octets are the vector's.
#[test]
fn sealed_v2_cases() {
    let file = load_v2();
    let (sk, _) = derived_recipient(file);
    let groups = file["groups"].as_array().expect("groups");
    assert_eq!(groups.len(), 2);
    let mut seen = 0;
    for group in groups {
        let facts = verified_group(file, group);
        let statement = group_statement(group);
        let cases = group["cases"].as_array().expect("cases");
        for case in cases {
            let id = case["id"].as_str().unwrap();
            seen += 1;
            let expected = &case["expected"];
            let got = open_sealed_disclosure(&facts, &statement, &sk, &case["sealed"]);
            match expected["verdict"].as_str().unwrap() {
                "opened" => {
                    let receipts: Vec<&str> = expected["receipts"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| r["receiptHash"].as_str().unwrap())
                        .collect();
                    let want: Vec<&str> = expected["plaintexts"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| p.as_str().unwrap())
                        .collect();
                    let plaintexts: Vec<String> = got.plaintexts.iter().map(hex::encode).collect();
                    assert!(
                        got.ok && got.code.is_none() && got.index.is_none(),
                        "{id}: {:?} at {:?}",
                        got.code,
                        got.index
                    );
                    assert_eq!(facts.receipt_hashes(), receipts, "{id}: receipt hashes");
                    assert_eq!(plaintexts, want, "{id}: plaintexts");
                    let value = decode(&got.plaintexts[0]).expect("plaintext");
                    let Cbor::Array(parts) = value.get_int(-71011).expect("presentation") else {
                        panic!("{id}: presentation");
                    };
                    let parts_len = if id == "compact" { 3 } else { 2 };
                    assert_eq!(parts.len(), parts_len, "{id}: plaintext shape");
                }
                "refused" => {
                    let code = expected["code"].as_str().unwrap();
                    assert!(
                        !got.ok
                            && got.code.as_deref() == Some(code)
                            && got.index == Some(0)
                            && got.plaintexts.is_empty(),
                        "{id}: {:?} at {:?}, want {code}",
                        got.code,
                        got.index
                    );
                }
                other => panic!("{id}: verdict {other}"),
            }
        }
    }
    assert_eq!(seen, 6);
}

/// An outer envelope with a member other than `hybrid`, `receipt` and
/// `pqCoseHex` is `disclosure-envelope-unsigned`.
#[test]
fn sealed_envelope_extra_member() {
    let f = load();
    let facts = verified_record(f);
    let sk = recipient_key(f);
    let statement = statement_hash(f);
    let sealed = f["cases"][0]["sealed"].as_array().unwrap();
    for name in ["extra", "coseHex", "checkpoint"] {
        let mut first = sealed[0].clone();
        first
            .as_object_mut()
            .unwrap()
            .insert(name.to_string(), json!("unknown"));
        let objects = Value::Array(vec![first, sealed[1].clone()]);
        let got = open_sealed_disclosure(&facts, &statement, &sk, &objects);
        assert!(
            !got.ok && got.code.as_deref() == Some("disclosure-envelope-unsigned") && got.index == Some(0),
            "{name}: {:?} at {:?}",
            got.code,
            got.index
        );
        assert!(got.plaintexts.is_empty(), "{name}: no plaintexts");
    }
}
