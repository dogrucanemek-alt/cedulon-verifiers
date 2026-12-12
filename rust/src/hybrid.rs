//! Hybrid (Ed25519 + ML-DSA-87) receipt evidence, as draft-dogru-cedulon-pq-hybrid-01 profiles it.

use crate::cbor::{Cbor, encode};
use crate::claims::{decode_receipt_claims, is_hash, same_claims};
use crate::cose::{
    CTY_RECEIPT, ED25519_SPKI_PREFIX, crit_ok, ed25519_ok, hex_bytes, kid_of, parse_sign1, sig_structure,
    spki_der,
};
use ed25519_dalek::VerifyingKey as Ed25519Key;
use ml_dsa::{EncodedSignature, MlDsa87, Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha384};
use spki::SubjectPublicKeyInfoRef;
use spki::der::Decode;
use std::collections::HashMap;

const PAIR_LABEL: &str = "cedulon-pair";
const HEX_MAX: usize = 131072;
const MLDSA87_SIGNATURE_SIZE: usize = 4627;
const PAIRS_MAX: usize = 32;

/// One configured key pair of a role, as SPKI PEM.
pub struct HybridPair {
    pub ed25519_spki: String,
    pub ml_dsa87_spki: String,
}

/// The evidence verdict; a refusal carries a code and a detail naming it.
#[derive(Debug, PartialEq)]
pub struct HybridResult {
    pub ok: bool,
    pub code: &'static str,
    pub detail: String,
}

fn fail(code: &'static str, detail: &str) -> HybridResult {
    HybridResult {
        ok: false,
        code,
        detail: detail.into(),
    }
}

/// The canonical ML-DSA-87 SPKI is these 22 octets and the 2592-octet key: 2614 octets in all.
const MLDSA87_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    0x03, 0x82, 0x0a, 0x21, 0x00,
];

/// Whether alg is an integer, the content type text, kid a byte string, and crit valid.
fn header_types_ok(h: &Cbor) -> bool {
    matches!(h.get_int(1), Some(Cbor::Int(_)))
        && matches!(h.get_int(3), Some(Cbor::Text(_)))
        && matches!(h.get_int(4), Some(Cbor::Bytes(_)))
        && crit_ok(h)
}

/// A configured pair's Ed25519 and ML-DSA-87 SPKI DER.
type Pin = (Vec<u8>, Vec<u8>);

/// The configured list, checked as a whole before any evidence is read (pq-hybrid-01, Policy):
/// 1 to 32 entries, each value a public value carrying the canonical SPKI of its algorithm, and no
/// two different DERs of one algorithm sharing a kid. No key is imported here. Details the draft
/// does not name are this verifier's own.
fn check_pins(pairs: &[HybridPair]) -> Result<Vec<Pin>, HybridResult> {
    if pairs.is_empty() || pairs.len() > PAIRS_MAX {
        return Err(fail("hybrid-pin-invalid", "pin-count"));
    }
    let mut kids: [HashMap<Vec<u8>, Vec<u8>>; 2] = [HashMap::new(), HashMap::new()];
    let mut pins = Vec::with_capacity(pairs.len());
    for p in pairs {
        let (Some(ed), Some(pq)) = (spki_der(&p.ed25519_spki), spki_der(&p.ml_dsa87_spki)) else {
            return Err(fail("hybrid-pin-invalid", "pin-encoding"));
        };
        if ed.len() != 44
            || ed[..12] != ED25519_SPKI_PREFIX
            || pq.len() != 2614
            || pq[..22] != MLDSA87_SPKI_PREFIX
        {
            return Err(fail("hybrid-pin-invalid", "pin-der"));
        }
        for (seen, der) in kids.iter_mut().zip([&ed, &pq]) {
            if seen.entry(kid_of(der)).or_insert_with(|| der.clone()) != der {
                return Err(fail("hybrid-pin-invalid", "kid-ambiguous"));
            }
        }
        pins.push((ed, pq));
    }
    Ok(pins)
}

/// Verifies hybrid receipt evidence against a pair list given as JSON. Each entry must be an
/// object with exactly the text members `ed25519Spki` and `mlDsa87Spki`.
pub fn verify_hybrid_receipt_json(evidence: &Value, pairs: &Value) -> HybridResult {
    let list = match pairs {
        Value::Null => return fail("hybrid-pin-invalid", "pair-missing"),
        Value::Array(list) => list,
        _ => return fail("hybrid-pin-invalid", "pin-count"),
    };
    let mut typed = Vec::with_capacity(list.len());
    for entry in list {
        let fields = match entry {
            Value::Object(m) if m.len() == 2 => (m.get("ed25519Spki"), m.get("mlDsa87Spki")),
            _ => return fail("hybrid-pin-invalid", "pin-shape"),
        };
        let (Some(Value::String(ed)), Some(Value::String(pq))) = fields else {
            return fail("hybrid-pin-invalid", "pin-shape");
        };
        typed.push(HybridPair {
            ed25519_spki: ed.clone(),
            ml_dsa87_spki: pq.clone(),
        });
    }
    verify_hybrid_receipt(evidence, &typed)
}

/// Whether every protected label is one of the allowed integers or texts.
/// A key of any other type is not a profile label.
pub fn labels_within(h: &Cbor, ints: &[i64], texts: &[&str]) -> bool {
    match h {
        Cbor::Map(pairs) => pairs.iter().all(|(k, _)| match k {
            Cbor::Int(i) => ints.contains(i),
            Cbor::Text(t) => texts.contains(&t.as_str()),
            _ => false,
        }),
        _ => false,
    }
}

/// Verifies hybrid receipt evidence (a JSON object) against the configured receipt pairs.
pub fn verify_hybrid_receipt(evidence: &Value, pairs: &[HybridPair]) -> HybridResult {
    let pins = match check_pins(pairs) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let ev = match evidence {
        Value::Object(ev) => ev,
        _ => return fail("pq-suite-mismatch", "wrapper-members"),
    };
    // 1. Wrapper shape.
    let version = match ev.get("hybrid") {
        Some(v) => v,
        None => {
            if ["claims", "coseHex", "encoding", "signature", "publicKeyPem"]
                .iter()
                .any(|k| ev.contains_key(*k))
            {
                return fail("pq-signature-missing", "legacy-object");
            }
            return fail("pq-suite-mismatch", "wrapper-members");
        }
    };
    match version {
        Value::Number(n) if crate::public_value::same_number(&n.to_string(), 1) => {}
        _ => return fail("pq-suite-mismatch", "wrapper-version"),
    }
    if !ev.contains_key("receipt") && ev.contains_key("checkpoint") {
        return fail("pq-suite-mismatch", "wrapper-role");
    }
    if ev
        .keys()
        .any(|k| k != "hybrid" && k != "receipt" && k != "pqCoseHex")
    {
        return fail("pq-suite-mismatch", "wrapper-members");
    }
    let inner = match ev.get("receipt") {
        Some(Value::Object(inner)) => inner,
        _ => return fail("pq-suite-mismatch", "wrapper-members"),
    };
    let pq_hex = match ev.get("pqCoseHex") {
        None => return fail("pq-signature-missing", "pq-absent"),
        Some(Value::String(s)) if s.is_empty() => return fail("pq-signature-missing", "pq-absent"),
        Some(Value::String(s)) => s,
        Some(_) => return fail("pq-signature-bad", "pq-hex-type"),
    };
    // 2. PQ hex length.
    if pq_hex.len() > HEX_MAX {
        return fail("pq-signature-bad", "pq-hex-too-long");
    }
    // 3. Classic hex and decode.
    let classic_hex = match inner.get("coseHex") {
        Some(Value::String(s)) if !s.is_empty() => s,
        _ => return fail("pq-suite-mismatch", "classic-hex-absent"),
    };
    if classic_hex.len() > HEX_MAX {
        return fail("pq-suite-mismatch", "classic-hex-too-long");
    }
    let classic_bytes = match hex_bytes(inner.get("coseHex")) {
        Ok(b) => b,
        Err(r) => return fail("pq-suite-mismatch", r),
    };
    let c = match parse_sign1(&classic_bytes) {
        Ok(m) => m,
        Err(r) => return fail("pq-suite-mismatch", r),
    };
    // Header field types and crit are checked in the decode (pq-hybrid-01, Evidence checks 3 and 4).
    if !header_types_ok(&c.header) {
        return fail("pq-suite-mismatch", "cose-protected-header");
    }
    // 4. PQ hex and decode.
    let pq_bytes = match hex_bytes(ev.get("pqCoseHex")) {
        Ok(b) => b,
        Err(r) => return fail("pq-signature-bad", r),
    };
    let q = match parse_sign1(&pq_bytes) {
        Ok(m) => m,
        Err(r) => return fail("pq-signature-bad", r),
    };
    if !header_types_ok(&q.header) {
        return fail("pq-signature-bad", "cose-protected-header");
    }
    // 5. Profile.
    if !labels_within(&c.header, &[1, 2, 3, 4], &[])
        || !labels_within(&q.header, &[1, 2, 3, 4], &[PAIR_LABEL])
    {
        return fail("pq-suite-mismatch", "labels");
    }
    if c.header.get_int(1) != Some(&Cbor::Int(-19)) {
        return fail("pq-suite-mismatch", "alg");
    }
    if matches!(q.header.get_int(1), Some(Cbor::Int(-48 | -49))) {
        return fail("pq-suite-mismatch", "pq-alg");
    }
    if q.header.get_int(1) != Some(&Cbor::Int(-50)) {
        return fail("pq-suite-mismatch", "alg");
    }
    let cty = Cbor::Text(CTY_RECEIPT.into());
    if c.header.get_int(3) != Some(&cty) || q.header.get_int(3) != Some(&cty) {
        return fail("pq-suite-mismatch", "content-type");
    }
    let (ck, qk) = match (c.header.get_int(4), q.header.get_int(4)) {
        (Some(Cbor::Bytes(ck)), Some(Cbor::Bytes(qk))) => (ck.clone(), qk.clone()),
        _ => return fail("pq-suite-mismatch", "kid"),
    };
    if c.payload != q.payload {
        return fail("pq-suite-mismatch", "payload");
    }
    let want = encode(&Cbor::Array(vec![
        Cbor::Int(1),
        Cbor::Array(vec![Cbor::Int(-19), Cbor::Int(-50)]),
        Cbor::Bytes(Sha384::digest(&classic_bytes).to_vec()),
    ]));
    match q.header.get(&Cbor::Text(PAIR_LABEL.into())) {
        Some(pair) if encode(pair).is_some() && encode(pair) == want => {}
        _ => return fail("pq-suite-mismatch", "pair"),
    }
    // 6. Presented claims.
    if inner.get("encoding") != Some(&Value::String("cose".into())) {
        return fail("pq-suite-mismatch", "encoding");
    }
    if !matches!(inner.get("claims"), Some(Value::Object(_))) {
        return fail("pq-suite-mismatch", "claims");
    }
    let claims = match decode_receipt_claims(&c.payload) {
        Ok(cl) => cl,
        Err(_) => return fail("pq-suite-mismatch", "claims"),
    };
    let hashes_ok = claims.iter().all(|(n, v)| match (n.as_str(), v) {
        ("policyHash", Cbor::Text(s)) => is_hash(s),
        ("manifestHash" | "prevReceiptHash", Cbor::Text(s)) => is_hash(s),
        _ => true,
    });
    if !hashes_ok || !same_claims(inner.get("claims"), &claims) {
        return fail("pq-suite-mismatch", "claims");
    }
    // 7. A configured pair holding both kids.
    let (ed_der, pq_der) = match pins.iter().find(|(e, m)| kid_of(e) == ck && kid_of(m) == qk) {
        Some(p) => p,
        None => return fail("issuer-key-mismatch", "kid"),
    };
    // 8. Lengths, PQ first.
    if q.signature.len() != MLDSA87_SIGNATURE_SIZE {
        return fail("pq-signature-bad", "pq-signature-length");
    }
    if c.signature.len() != 64 {
        return fail("classic-signature-bad", "classic-signature-length");
    }
    // 9. Ed25519, then ML-DSA-87 with an empty context. A key the platform cannot import is a
    // failed verification of that half.
    let ed_ok = <[u8; 32]>::try_from(&ed_der[12..])
        .ok()
        .and_then(|raw| Ed25519Key::from_bytes(&raw).ok())
        .is_some_and(|key| ed25519_ok(&key, &c));
    if !ed_ok {
        return fail("classic-signature-bad", "classic-verify");
    }
    let pq_pub = SubjectPublicKeyInfoRef::from_der(pq_der)
        .ok()
        .and_then(|spki| VerifyingKey::<MlDsa87>::try_from(spki).ok());
    let pq_ok = pq_pub.is_some_and(|key| {
        EncodedSignature::<MlDsa87>::try_from(q.signature.as_slice())
            .ok()
            .and_then(|enc| Signature::<MlDsa87>::decode(&enc))
            .is_some_and(|sig| key.verify_with_context(&sig_structure(&q.protected, &q.payload), &[], &sig))
    });
    if !pq_ok {
        return fail("pq-signature-bad", "pq-verify");
    }
    HybridResult {
        ok: true,
        code: "",
        detail: String::new(),
    }
}
