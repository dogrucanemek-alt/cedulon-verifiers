//! An erasure record: which claims of which receipts an issuer destroyed, and when.
//!
//! The record is a hybrid COSE_Sign1 in the receipt slot. Its content type is
//! `application/cedulon-erasure-record`. The carried public key and the outer
//! signature text are not the trust decision: the classic half must verify under
//! a pinned issuer root, `signer` must be that root's SPKI thumbprint, and the
//! ML-DSA-87 half must match a configured pair.
//!
//! Check order: shape, classic COSE, signed and presented claims, classic pin,
//! SPKI thumbprint, then the hybrid pair and the PQ half. A refusal is a code.

use crate::cbor::{Cbor, decode, encode};
use crate::claims::is_hash;
use crate::cose::{
    ED25519_SPKI_PREFIX, Sign1, crit_ok, hex_text, kid_of, parse_sign1, sig_structure, spki_der, verify_sign1,
};
use crate::public_value::same_number;
use base64ct::{Base64, Encoding};
use ml_dsa::{EncodedSignature, MlDsa87, Signature, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384};
use spki::SubjectPublicKeyInfoRef;
use spki::der::Decode;
use std::collections::{HashMap, HashSet};

const CTY: &str = "application/cedulon-erasure-record";
const PAIR: &str = "cedulon-pair";
pub(crate) const HEX_MAX: usize = 131072;
const MAX_ROWS: usize = 256;
const MAX_NAMES: usize = 32;
const PQ_SIG_LEN: usize = 4627;
const MAX_SAFE: i64 = (1 << 53) - 1;

/// The canonical ML-DSA-87 SPKI is these 22 octets and the 2592-octet key.
const MLDSA87_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    0x03, 0x82, 0x0a, 0x21, 0x00,
];

const ERASABLE: &[&str] = &["amount", "currency", "payee", "payer", "x402PaymentRef"];

#[derive(Clone, PartialEq, Eq)]
struct Erased {
    hashes: Vec<String>,
    rows: Vec<(String, Vec<String>)>,
    at: i64,
    basis: String,
    signer: String,
}

/// Verifies an erasure record under the pinned issuer roots and hybrid policy.
///
/// `issuer_pins` is one PEM string or a list of them. `hybrid_policy` is the policy
/// object (`mode`, `issuerId`, `receiptPairs`, `checkpointPairs`). `Ok(())` accepts.
/// A refusal is `Err` of its code.
pub fn verify(record: &Value, issuer_pins: &Value, hybrid_policy: &Value) -> Result<(), String> {
    verify_inner(record, issuer_pins, hybrid_policy).map_err(str::to_string)
}

fn verify_inner(record: &Value, issuer_pins: &Value, hybrid_policy: &Value) -> Result<(), &'static str> {
    let (receipt, pq_hex) = snapshot(record).ok_or("erasure-shape")?;
    let pins = copy_pins(issuer_pins).ok_or("erasure-shape")?;
    let (opened, classic_bytes) = read_classic(receipt.get("coseHex").ok_or("erasure-shape")?)?;
    let decoded = from_payload(&opened.payload)?;
    let presented = normalize(receipt.get("claims").ok_or("erasure-shape")?, true).ok_or("erasure-shape")?;
    if !same_erasure(&presented, &decoded) {
        return Err("erasure-shape");
    }
    let signer = pins
        .iter()
        .find(|pem| classic_ok(&opened, pem))
        .ok_or("unpinned-signer")?;
    let der = spki_der(signer).ok_or("erasure-shape")?;
    let thumb = hex::encode(Sha256::digest(&der));
    if thumb != decoded.signer {
        return Err("signer-mismatch");
    }
    let pairs = policy(hybrid_policy).ok_or("hybrid-policy-invalid")?;
    pq_half(&classic_bytes, &opened, &pq_hex, &pairs)
}

fn snapshot(record: &Value) -> Option<(&Map<String, Value>, String)> {
    let obj = record.as_object()?;
    if obj
        .keys()
        .any(|k| k != "hybrid" && k != "receipt" && k != "pqCoseHex")
    {
        return None;
    }
    let version = obj.get("hybrid")?;
    let Value::Number(n) = version else { return None };
    if !same_number(&n.to_string(), 1) || !obj.contains_key("receipt") {
        return None;
    }
    if let Some(pq) = obj.get("pqCoseHex")
        && !pq.is_string()
    {
        return None;
    }
    let pq = obj
        .get("pqCoseHex")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let receipt = obj.get("receipt")?.as_object()?;
    if !exact(
        receipt,
        &["claims", "coseHex", "publicKeyPem", "encoding", "signature"],
    ) {
        return None;
    }
    if !receipt.get("claims")?.is_object() {
        return None;
    }
    for name in ["coseHex", "publicKeyPem", "signature"] {
        if !receipt.get(name)?.is_string() {
            return None;
        }
    }
    if receipt.get("encoding")?.as_str() != Some("cose") {
        return None;
    }
    Some((receipt, pq))
}

fn exact(obj: &Map<String, Value>, keys: &[&str]) -> bool {
    obj.len() == keys.len() && keys.iter().all(|k| obj.contains_key(*k))
}

fn copy_pins(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(s) => Some(vec![s.clone()]),
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => None,
    }
}

fn uint_json(value: &Value) -> Option<i64> {
    let Value::Number(n) = value else { return None };
    let f: f64 = n.to_string().parse().ok()?;
    if !f.is_finite() || f != f.trunc() || !(0.0..=MAX_SAFE as f64).contains(&f) {
        return None;
    }
    Some(f as i64)
}

fn strings_of(value: &Value, low: usize, high: usize) -> Option<Vec<String>> {
    let list = value.as_array()?;
    if list.len() < low || list.len() > high {
        return None;
    }
    list.iter()
        .map(|item| item.as_str().map(str::to_string))
        .collect()
}

fn sorted_copy(raw: &[String]) -> Vec<String> {
    let mut out = raw.to_vec();
    out.sort();
    out
}

fn has_dup(sorted: &[String]) -> bool {
    sorted.windows(2).any(|pair| pair[0] == pair[1])
}

fn hash_list(value: &Value, ordered: bool) -> Option<Vec<String>> {
    let raw = strings_of(value, 1, MAX_ROWS)?;
    if raw.iter().any(|item| !is_hash(item)) {
        return None;
    }
    bound_list(raw, ordered)
}

fn name_list(value: &Value, ordered: bool) -> Option<Vec<String>> {
    let raw = strings_of(value, 1, MAX_NAMES)?;
    if raw.iter().any(|item| !ERASABLE.contains(&item.as_str())) {
        return None;
    }
    bound_list(raw, ordered)
}

fn bound_list(raw: Vec<String>, ordered: bool) -> Option<Vec<String>> {
    let sorted = sorted_copy(&raw);
    if has_dup(&sorted) || (ordered && raw != sorted) {
        return None;
    }
    Some(if ordered { raw } else { sorted })
}

fn claim_rows(value: &Value, hashes: &[String], ordered: bool) -> Option<Vec<(String, Vec<String>)>> {
    let list = value.as_array()?;
    if list.len() != hashes.len() {
        return None;
    }
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let row = item.as_object()?;
        if !exact(row, &["receiptHash", "claims"]) {
            return None;
        }
        let digest = row.get("receiptHash")?.as_str()?.to_string();
        if !is_hash(&digest) {
            return None;
        }
        let names = name_list(row.get("claims")?, ordered)?;
        out.push((digest, names));
    }
    finish_rows(out, hashes, ordered)
}

fn finish_rows(
    out: Vec<(String, Vec<String>)>,
    hashes: &[String],
    ordered: bool,
) -> Option<Vec<(String, Vec<String>)>> {
    let mut sorted = out.clone();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    if sorted.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return None;
    }
    if ordered && out != sorted {
        return None;
    }
    let seen: HashSet<&str> = sorted.iter().map(|row| row.0.as_str()).collect();
    if hashes.iter().any(|digest| !seen.contains(digest.as_str())) {
        return None;
    }
    Some(if ordered { out } else { sorted })
}

fn normalize(value: &Value, ordered: bool) -> Option<Erased> {
    let obj = value.as_object()?;
    if !exact(obj, &["receiptHashes", "claims", "erasedAtMs", "basis", "signer"]) {
        return None;
    }
    let hashes = hash_list(obj.get("receiptHashes")?, ordered)?;
    let rows = claim_rows(obj.get("claims")?, &hashes, ordered)?;
    let at = uint_json(obj.get("erasedAtMs")?)?;
    let basis = obj.get("basis")?.as_str()?.to_string();
    let signer = obj.get("signer")?.as_str()?.to_string();
    if !basis_ok(&basis) || !is_hash(&signer) {
        return None;
    }
    Some(Erased {
        hashes,
        rows,
        at,
        basis,
        signer,
    })
}

fn basis_ok(value: &str) -> bool {
    value == "retention-ended" || value == "subject-request"
}

fn same_erasure(left: &Erased, right: &Erased) -> bool {
    left == right
}

fn text_list(value: &Cbor) -> Option<Vec<String>> {
    let Cbor::Array(items) = value else { return None };
    items
        .iter()
        .map(|item| match item {
            Cbor::Text(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

fn row_values(value: &Cbor) -> Option<Vec<Value>> {
    let Cbor::Array(items) = value else { return None };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Cbor::Array(pair) = item else { return None };
        if pair.len() != 2 {
            return None;
        }
        let Cbor::Text(digest) = &pair[0] else { return None };
        let names = text_list(&pair[1])?;
        out.push(serde_json::json!({"receiptHash": digest, "claims": names}));
    }
    Some(out)
}

fn exact_labels(pairs: &[(Cbor, Cbor)]) -> bool {
    const LABELS: [i64; 5] = [-70901, -70902, -70903, -70904, -70905];
    if pairs.len() != 5 {
        return false;
    }
    let mut seen = [false; 5];
    for (key, _) in pairs {
        let Cbor::Int(n) = key else { return false };
        let Some(i) = LABELS.iter().position(|label| label == n) else {
            return false;
        };
        if seen[i] {
            return false;
        }
        seen[i] = true;
    }
    true
}

fn from_payload(payload: &[u8]) -> Result<Erased, &'static str> {
    let decoded = match decode(payload) {
        Ok(value) => value,
        Err("cbor-too-large") => return Err("cbor-too-large"),
        Err(_) => return Err("erasure-shape"),
    };
    let Cbor::Map(pairs) = &decoded else {
        return Err("erasure-shape");
    };
    if !exact_labels(pairs) {
        return Err("erasure-shape");
    }
    let hashes = text_list(decoded.get_int(-70901).ok_or("erasure-shape")?).ok_or("erasure-shape")?;
    let rows = row_values(decoded.get_int(-70902).ok_or("erasure-shape")?).ok_or("erasure-shape")?;
    let at = match decoded.get_int(-70903) {
        Some(Cbor::Int(n)) => *n,
        _ => return Err("erasure-shape"),
    };
    let basis = match decoded.get_int(-70904) {
        Some(Cbor::Text(s)) => s.clone(),
        _ => return Err("erasure-shape"),
    };
    let signer = match decoded.get_int(-70905) {
        Some(Cbor::Text(s)) => s.clone(),
        _ => return Err("erasure-shape"),
    };
    let presented = serde_json::json!({
        "receiptHashes": hashes,
        "claims": rows,
        "erasedAtMs": at,
        "basis": basis,
        "signer": signer,
    });
    normalize(&presented, true).ok_or("erasure-shape")
}

fn header_types_ok(header: &Cbor) -> bool {
    matches!(header.get_int(1), Some(Cbor::Int(_)))
        && matches!(header.get_int(3), Some(Cbor::Text(_)))
        && matches!(header.get_int(4), Some(Cbor::Bytes(_)))
        && crit_ok(header)
}

fn open_sign1(octets: &[u8]) -> Result<Sign1, &'static str> {
    let msg = parse_sign1(octets)?;
    if !header_types_ok(&msg.header) {
        return Err("cose-protected-header");
    }
    Ok(msg)
}

pub(crate) struct Classic {
    pub msg: Sign1,
    pub octets: Vec<u8>,
}

/// One hex half of an erasure or dispute record, read as the reference reads
/// it: its length in UTF-16 code units against the bound (`hex-too-long`),
/// then the odd check and the digits.
pub(crate) fn hex_half(text: &str) -> Result<Vec<u8>, &'static str> {
    if text.encode_utf16().count() > HEX_MAX {
        return Err("hex-too-long");
    }
    hex_text(text, true)
}

pub(crate) fn read_classic_for(
    cose_hex: &Value,
    content_type: Option<&str>,
    shape: &'static str,
    named: bool,
) -> Result<Classic, &'static str> {
    let Some(text) = cose_hex.as_str() else {
        return Err(shape);
    };
    let octets = match hex_half(text) {
        Ok(bytes) => bytes,
        Err("hex-too-long") => return Err("cbor-too-large"),
        Err(name) => {
            return Err(if named || name == "cbor-too-large" {
                name
            } else {
                shape
            });
        }
    };
    let opened = match open_sign1(&octets) {
        Ok(msg) => msg,
        Err(name) => {
            return Err(if named || name == "cbor-too-large" {
                name
            } else {
                shape
            });
        }
    };
    if let Some(cty) = content_type
        && !is_text(&opened.header, 3, cty)
    {
        return Err(shape);
    }
    Ok(Classic { msg: opened, octets })
}

/// The classic half of an erasure record. Its hex length counts UTF-16 code units, as the reference does.
fn read_classic(cose_hex: &Value) -> Result<(Sign1, Vec<u8>), &'static str> {
    let opened = read_classic_for(cose_hex, Some(CTY), "erasure-shape", false)?;
    Ok((opened.msg, opened.octets))
}

fn is_int(header: &Cbor, label: i64, want: i64) -> bool {
    matches!(header.get_int(label), Some(Cbor::Int(n)) if *n == want)
}

fn is_text(header: &Cbor, label: i64, want: &str) -> bool {
    matches!(header.get_int(label), Some(Cbor::Text(s)) if s == want)
}

pub(crate) fn classic_ok_for(msg: &Sign1, pem: &str, content_type: &str) -> bool {
    is_int(&msg.header, 1, -19) && verify_sign1(msg, pem, content_type)
}

fn classic_ok(msg: &Sign1, pem: &str) -> bool {
    classic_ok_for(msg, pem, CTY)
}

pub(crate) fn classic_der_ok(msg: &Sign1, der: &[u8], content_type: &str) -> bool {
    let body = Base64::encode_string(der);
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
    classic_ok_for(msg, &pem, content_type)
}

fn issuer_ok(value: &Value) -> bool {
    // UTF-16 code units, the same length and per-unit check as the reference.
    let Some(text) = value.as_str() else {
        return false;
    };
    let units: Vec<u16> = text.encode_utf16().collect();
    (1..=256).contains(&units.len()) && units.iter().all(|unit| *unit >= 0x20 && *unit != 0x7f)
}

fn canonical_ed(der: &[u8]) -> bool {
    der.len() == 44 && der[..12] == ED25519_SPKI_PREFIX
}

fn canonical_pq(der: &[u8]) -> bool {
    der.len() == 2614 && der[..22] == MLDSA87_SPKI_PREFIX
}

fn remember(seen: &mut HashMap<[u8; 8], Vec<u8>>, der: &[u8]) -> bool {
    let Ok(kid) = <[u8; 8]>::try_from(kid_of(der).as_slice()) else {
        return false;
    };
    if let Some(prev) = seen.get(&kid) {
        return prev.as_slice() == der;
    }
    seen.insert(kid, der.to_vec());
    true
}

fn role(value: &Value, kids: &mut [HashMap<[u8; 8], Vec<u8>>; 2]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let items = value.as_array()?;
    if items.is_empty() || items.len() > 32 {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let obj = entry.as_object()?;
        if !exact(obj, &["ed25519Spki", "mlDsa87Spki"]) {
            return None;
        }
        let ed = spki_der(obj.get("ed25519Spki")?.as_str()?)?;
        let pq = spki_der(obj.get("mlDsa87Spki")?.as_str()?)?;
        if !canonical_ed(&ed)
            || !canonical_pq(&pq)
            || !remember(&mut kids[0], &ed)
            || !remember(&mut kids[1], &pq)
        {
            return None;
        }
        out.push((ed, pq));
    }
    Some(out)
}

pub(crate) fn policy(value: &Value) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let obj = value.as_object()?;
    if !exact(obj, &["mode", "issuerId", "receiptPairs", "checkpointPairs"]) {
        return None;
    }
    if obj.get("mode")?.as_str() != Some("hybrid") || !issuer_ok(obj.get("issuerId")?) {
        return None;
    }
    let mut kids = [HashMap::new(), HashMap::new()];
    let receipt = role(obj.get("receiptPairs")?, &mut kids)?;
    role(obj.get("checkpointPairs")?, &mut kids)?;
    Some(receipt)
}

fn labels_ok(header: &Cbor, pq: bool) -> bool {
    let Cbor::Map(pairs) = header else { return false };
    let mut saw = false;
    for (key, _) in pairs {
        match key {
            Cbor::Int(n) if matches!(*n, 1..=4) => {}
            Cbor::Text(s) if s == PAIR => {
                if !pq {
                    return false;
                }
                saw = true;
            }
            _ => return false,
        }
    }
    !pq || saw
}

pub(crate) fn pq_suite_for(
    classic_bytes: &[u8],
    classic: &Sign1,
    pq_hex: &str,
    content_type: &str,
) -> Result<Sign1, &'static str> {
    if pq_hex.is_empty() {
        return Err("pq-signature-missing");
    }
    let opened = match hex_half(pq_hex).and_then(|octets| open_sign1(&octets)) {
        Ok(msg) => msg,
        Err(_) => return Err("pq-signature-bad"),
    };
    if !labels_ok(&classic.header, false) || !labels_ok(&opened.header, true) {
        return Err("pq-suite-mismatch");
    }
    if !is_int(&classic.header, 1, -19) || !is_int(&opened.header, 1, -50) {
        return Err("pq-suite-mismatch");
    }
    if !is_text(&classic.header, 3, content_type)
        || !is_text(&opened.header, 3, content_type)
        || opened.payload != classic.payload
    {
        return Err("pq-suite-mismatch");
    }
    let digest = Sha384::digest(classic_bytes);
    let expected = Cbor::Array(vec![
        Cbor::Int(1),
        Cbor::Array(vec![Cbor::Int(-19), Cbor::Int(-50)]),
        Cbor::Bytes(digest.to_vec()),
    ]);
    let pair = opened
        .header
        .get(&Cbor::Text(PAIR.into()))
        .ok_or("pq-suite-mismatch")?;
    if encode(pair).as_ref() != encode(&expected).as_ref() {
        return Err("pq-suite-mismatch");
    }
    Ok(opened)
}

pub(crate) fn pq_chosen_for(
    classic: &Sign1,
    opened: &Sign1,
    pairs: &[(Vec<u8>, Vec<u8>)],
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let (ck, qk) = match (classic.header.get_int(4), opened.header.get_int(4)) {
        (Some(Cbor::Bytes(ck)), Some(Cbor::Bytes(qk))) => (ck, qk),
        _ => return Err("issuer-key-mismatch"),
    };
    let Some(chosen) = pairs
        .iter()
        .find(|(ed, pq)| kid_of(ed) == *ck && kid_of(pq) == *qk)
    else {
        return Err("issuer-key-mismatch");
    };
    if opened.signature.len() != PQ_SIG_LEN {
        return Err("pq-signature-bad");
    }
    Ok(chosen.clone())
}

pub(crate) fn pq_signature_for(opened: &Sign1, pq_der: &[u8]) -> Result<(), &'static str> {
    let verified = SubjectPublicKeyInfoRef::from_der(pq_der)
        .ok()
        .and_then(|spki| VerifyingKey::<MlDsa87>::try_from(spki).ok())
        .is_some_and(|key| {
            EncodedSignature::<MlDsa87>::try_from(opened.signature.as_slice())
                .ok()
                .and_then(|enc| Signature::<MlDsa87>::decode(&enc))
                .is_some_and(|sig| {
                    key.verify_with_context(&sig_structure(&opened.protected, &opened.payload), &[], &sig)
                })
        });
    if verified { Ok(()) } else { Err("pq-signature-bad") }
}

fn pq_half(
    classic_bytes: &[u8],
    classic: &Sign1,
    pq_hex: &str,
    pairs: &[(Vec<u8>, Vec<u8>)],
) -> Result<(), &'static str> {
    let opened = pq_suite_for(classic_bytes, classic, pq_hex, CTY)?;
    let chosen = pq_chosen_for(classic, &opened, pairs)?;
    pq_signature_for(&opened, &chosen.1)
}

#[cfg(test)]
mod tests {
    use super::hex_half;

    /// The reference's inner refusals of a hex half, which the public codes merge.
    #[test]
    fn hex_half_counts_utf16_units() {
        let long = "0".repeat(131071);
        assert_eq!(hex_half(&format!("{long}\u{e9}")), Err("hex-not-hex"));
        assert_eq!(hex_half(&format!("{long}\u{1f600}")), Err("hex-too-long"));
        assert_eq!(hex_half("\u{e9}"), Err("hex-odd"));
        assert_eq!(hex_half("\u{1f600}"), Err("hex-not-hex"));
    }
}
