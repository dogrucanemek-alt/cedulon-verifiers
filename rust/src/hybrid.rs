//! Hybrid (Ed25519 + ML-DSA-87) receipt evidence, as draft-dogru-cedulon-pq-hybrid-01 profiles it.

use crate::cbor::{Cbor, encode};
use crate::claims::{decode_receipt_claims, is_hash, same_claims};
use crate::cose::{
    CTY_RECEIPT, crit_ok, ed25519_key, ed25519_ok, hex_bytes, kid_of, parse_sign1, sig_structure, spki_der,
};
use ml_dsa::{EncodedSignature, MlDsa87, Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha384};
use spki::SubjectPublicKeyInfoRef;
use spki::der::Decode;

const PAIR_LABEL: &str = "cedulon-pair";
const HEX_MAX: usize = 131072;
const MLDSA87_SIGNATURE_SIZE: usize = 4627;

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

fn mldsa_key(text: &str) -> Option<(VerifyingKey<MlDsa87>, Vec<u8>)> {
    let der = spki_der(text)?;
    if der.len() != 2614 || der[..22] != MLDSA87_SPKI_PREFIX {
        return None;
    }
    let spki = SubjectPublicKeyInfoRef::from_der(&der).ok()?;
    let key = VerifyingKey::<MlDsa87>::try_from(spki).ok()?;
    Some((key, der))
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
    // 4. PQ hex and decode.
    let pq_bytes = match hex_bytes(ev.get("pqCoseHex")) {
        Ok(b) => b,
        Err(r) => return fail("pq-signature-bad", r),
    };
    let q = match parse_sign1(&pq_bytes) {
        Ok(m) => m,
        Err(r) => return fail("pq-signature-bad", r),
    };
    // 5. Profile.
    if !labels_within(&c.header, &[1, 2, 3, 4], &[])
        || !labels_within(&q.header, &[1, 2, 3, 4], &[PAIR_LABEL])
    {
        return fail("pq-suite-mismatch", "labels");
    }
    if !crit_ok(&c.header) || !crit_ok(&q.header) {
        return fail("pq-suite-mismatch", "crit");
    }
    if c.header.get_int(1) != Some(&Cbor::Int(-19)) || q.header.get_int(1) != Some(&Cbor::Int(-50)) {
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
    let mut keys = None;
    for p in pairs {
        if let (Some((e, e_der)), Some((m, m_der))) =
            (ed25519_key(&p.ed25519_spki), mldsa_key(&p.ml_dsa87_spki))
            && kid_of(&e_der) == ck
            && kid_of(&m_der) == qk
        {
            keys = Some((e, m));
            break;
        }
    }
    let (ed_pub, pq_pub) = match keys {
        Some(k) => k,
        None => return fail("issuer-key-mismatch", "kid"),
    };
    // 8. Lengths, PQ first.
    if q.signature.len() != MLDSA87_SIGNATURE_SIZE {
        return fail("pq-signature-bad", "pq-signature-length");
    }
    if c.signature.len() != 64 {
        return fail("classic-signature-bad", "classic-signature-length");
    }
    // 9. Ed25519, then ML-DSA-87 with an empty context.
    if !ed25519_ok(&ed_pub, &c) {
        return fail("classic-signature-bad", "classic-verify");
    }
    let pq_ok = EncodedSignature::<MlDsa87>::try_from(q.signature.as_slice())
        .ok()
        .and_then(|enc| Signature::<MlDsa87>::decode(&enc))
        .is_some_and(|sig| pq_pub.verify_with_context(&sig_structure(&q.protected, &q.payload), &[], &sig));
    if !pq_ok {
        return fail("pq-signature-bad", "pq-verify");
    }
    HybridResult {
        ok: true,
        code: "",
        detail: String::new(),
    }
}
