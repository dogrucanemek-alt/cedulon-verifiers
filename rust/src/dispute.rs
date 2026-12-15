//! Dispute opening, disclosure record, and recipient retention.
//!
//! The opening and the retention statement are COSE_Sign1 messages. The disclosure
//! record is a hybrid COSE_Sign1 in the receipt slot. Content types are
//! `application/cedulon-dispute-opening`, `application/cedulon-disclosure-record`
//! and `application/cedulon-recipient-retention`. Trust is the caller's pins and
//! the configured receipt pair, not a key carried in the evidence.
//!
//! An opening or a disclosure returns ok and, when refused, a code. A dispute
//! returns the report: ok, guarantee, refused when set, and the finding and
//! warning codes. Hex-length checks on this path count UTF-16 code units.

use crate::cbor::{Cbor, decode};
use crate::claims::is_hash;
use crate::cose::{object_hash, spki_der};
use crate::erasure::{
    HEX_MAX, classic_der_ok, classic_ok_for, policy, pq_chosen_for, pq_signature_for, pq_suite_for,
    read_classic_for,
};
use crate::public_value::same_number;
use serde_json::{Map, Value, json};
use std::collections::HashSet;

const CTY_OPENING: &str = "application/cedulon-dispute-opening";
const CTY_DISCLOSURE: &str = "application/cedulon-disclosure-record";
const CTY_RETENTION: &str = "application/cedulon-recipient-retention";

const OPENING_LABELS: [i64; 6] = [-70601, -70602, -70603, -70604, -70605, -70606];
const DISCLOSURE_LABELS: [i64; 7] = [-70701, -70702, -70703, -70704, -70705, -70706, -70707];
const RETENTION_LABELS: [i64; 6] = [-70801, -70802, -70803, -70804, -70805, -70806];

const STRUCTURAL: &[&str] = &[
    "policyHash",
    "manifestHash",
    "noManifest",
    "timestampMs",
    "nonce",
    "prevReceiptHash",
    "outcome",
];

const CHECK_CLAIMS: &[(&str, &[&str])] = &[
    ("chain", &[]),
    ("window", &[]),
    ("count", &[]),
    ("totals", &["amount", "currency"]),
    ("checkpoint-head", &[]),
    ("checkpoint-chain", &[]),
    ("equivocation", &[]),
    ("manifest-terms", &["amount", "currency", "payee"]),
    ("manifest-cover", &[]),
    ("manifest-pin", &[]),
    ("manifest-body", &[]),
    ("hash-grammar", &[]),
    ("ref-sieve", &["x402PaymentRef"]),
    ("boundary", &["amount", "currency", "x402PaymentRef"]),
    ("duplicate-ref", &["x402PaymentRef"]),
    ("duplicate-nonce", &["x402PaymentRef"]),
    ("step-8-match", &["amount", "currency", "x402PaymentRef"]),
    ("step-8-completeness", &["x402PaymentRef"]),
    ("repeated-ref", &["amount", "currency", "x402PaymentRef"]),
    ("beneficiary", &["payee"]),
    ("counterparty-unbound", &[]),
    ("countersign", &["payee"]),
    ("delivery", &[]),
    ("aborted", &[]),
    ("extract-rows", &[]),
    ("extract-signature", &[]),
    ("extract-scope", &[]),
    ("issuer-pin", &[]),
    ("retention-audience", &[]),
    ("checkpoint-time-anchor", &[]),
    ("extract-time-anchor", &[]),
    ("witness", &[]),
    (
        "receipt-payload",
        &["amount", "currency", "payee", "payer", "x402PaymentRef"],
    ),
    ("decision-match", &[]),
    ("decision-expects-row", &[]),
    ("decision-duplicate-ref", &[]),
    ("decision-aggregate", &[]),
    ("decision-chain", &[]),
    ("decision-window", &[]),
];

const MAX_ROWS: usize = 256;
const MAX_NAMES: usize = 32;
const MAX_SAFE: i64 = (1 << 53) - 1;
const BOUND: &[&str] = &["retention-until-exceeded", "retention-claim-undisclosed"];

/// Whether an opening or a disclosure was accepted. `code` is set only when `ok` is false.
#[derive(Debug)]
pub struct Verdict {
    pub ok: bool,
    pub code: Option<String>,
}

/// The dispute report. `refused` is set only when a later check refuses the chain.
#[derive(Debug)]
pub struct Report {
    pub ok: bool,
    pub guarantee: String,
    pub refused: Option<String>,
    pub findings: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OpeningClaims {
    pub(crate) id: String,
    pub(crate) hashes: Vec<String>,
    pub(crate) opener: String,
    pub(crate) parties: Vec<String>,
    pub(crate) rows: Vec<(String, Vec<String>)>,
    pub(crate) checks: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DisclosureClaims {
    pub(crate) id: String,
    pub(crate) recipient: String,
    pub(crate) hashes: Vec<String>,
    pub(crate) rows: Vec<(String, Vec<String>)>,
    pub(crate) created: i64,
    pub(crate) until: i64,
    pub(crate) opening_hash: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RetentionClaims {
    pub(crate) thumb: String,
    pub(crate) id: String,
    pub(crate) names: Vec<String>,
    pub(crate) until: i64,
    pub(crate) checks: Vec<String>,
    pub(crate) digest: String,
}

struct VerifiedOpening {
    claims: OpeningClaims,
    digest: String,
}

struct VerifiedDisclosure {
    claims: DisclosureClaims,
    opening: OpeningClaims,
    cose: Vec<u8>,
    digest: String,
    pair: (Vec<u8>, Vec<u8>),
}

/// The configured receipt pair a disclosure record verified under, as SPKI DER.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordPair {
    pub ed25519_spki: Vec<u8>,
    pub ml_dsa87_spki: Vec<u8>,
}

/// What a successful verification of a disclosure record established.
///
/// Only [`verify_disclosure_with_pair`] makes one, so a sealed disclosure is
/// opened against the values the record signs and not against values the
/// caller states. The fields are read through the accessors:
///
/// ```compile_fail,E0451
/// use cedulon_verify::dispute::{DisclosureFacts, RecordPair};
///
/// let stated = DisclosureFacts {
///     recipient: String::new(),
///     disclosure_record_hash: String::new(),
///     receipt_hashes: Vec::new(),
///     claims: Vec::new(),
///     pair: RecordPair {
///         ed25519_spki: Vec::new(),
///         ml_dsa87_spki: Vec::new(),
///     },
/// };
/// ```
#[derive(Clone, Debug)]
pub struct DisclosureFacts {
    recipient: String,
    disclosure_record_hash: String,
    receipt_hashes: Vec<String>,
    claims: Vec<(String, Vec<String>)>,
    pair: RecordPair,
}

impl DisclosureFacts {
    /// The recipient's thumbprint, as the record signs it.
    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    /// SHA-256 of the record's classic COSE_Sign1 octets, lowercase hex.
    pub fn disclosure_record_hash(&self) -> &str {
        &self.disclosure_record_hash
    }

    /// The record's receipt hashes, in the record's order.
    pub fn receipt_hashes(&self) -> &[String] {
        &self.receipt_hashes
    }

    /// Each receipt hash and the claim names the record lists for it, in the record's order.
    pub fn claims(&self) -> &[(String, Vec<String>)] {
        &self.claims
    }

    /// The pair whose two signatures verified the record.
    pub fn pair(&self) -> &RecordPair {
        &self.pair
    }
}

/// The control table: each check and the claim names it reads. 39 rows.
pub fn check_claims() -> &'static [(&'static str, &'static [&'static str])] {
    CHECK_CLAIMS
}

/// `ok`, `unknown-check`, or `dispute-shape`.
pub fn check_name(name: &str) -> &'static str {
    if !text_ok(name, 64) {
        return "dispute-shape";
    }
    if check_row(name).is_none() {
        return "unknown-check";
    }
    "ok"
}

/// The first of `structural-claim`, `claim-not-requested`, `claim-outside-check`.
pub fn claim_refusal(name: &str, requested: &[String], checks: &[String]) -> Option<&'static str> {
    if STRUCTURAL.contains(&name) {
        return Some("structural-claim");
    }
    if !requested.iter().any(|item| item == name) {
        return Some("claim-not-requested");
    }
    if !readable(checks).iter().any(|item| item == name) {
        return Some("claim-outside-check");
    }
    None
}

/// Verify a dispute opening under the pins and the held receipt hashes.
pub fn verify_opening(opening: &Value, pins: &Value, held_receipt_hashes: &Value) -> Verdict {
    match opening_of(opening, pins, held_receipt_hashes) {
        Ok(_) => Verdict { ok: true, code: None },
        Err(code) => Verdict {
            ok: false,
            code: Some(code.to_string()),
        },
    }
}

/// Verify a disclosure record against its opening, the policy, the pins and the held hashes.
pub fn verify_disclosure(
    record: &Value,
    opening: &Value,
    policy_value: &Value,
    pins: &Value,
    held_receipt_hashes: &Value,
) -> Verdict {
    match disclosure_of(record, opening, policy_value, pins, held_receipt_hashes) {
        Ok(_) => Verdict { ok: true, code: None },
        Err(code) => Verdict {
            ok: false,
            code: Some(code.to_string()),
        },
    }
}

/// Verify a disclosure record as [`verify_disclosure`] does. On success, return
/// what the verification established, with the pair that signed the record.
pub fn verify_disclosure_with_pair(
    record: &Value,
    opening: &Value,
    policy_value: &Value,
    pins: &Value,
    held_receipt_hashes: &Value,
) -> Result<DisclosureFacts, String> {
    let verified =
        disclosure_of(record, opening, policy_value, pins, held_receipt_hashes).map_err(str::to_string)?;
    let (ed25519_spki, ml_dsa87_spki) = verified.pair;
    Ok(DisclosureFacts {
        recipient: verified.claims.recipient,
        disclosure_record_hash: verified.digest,
        receipt_hashes: verified.claims.hashes,
        claims: verified.claims.rows,
        pair: RecordPair {
            ed25519_spki,
            ml_dsa87_spki,
        },
    })
}

/// Verify a dispute chain. `None` means the recipient stated no retention. `Some` null is a present null.
pub fn verify_dispute(
    opening: &Value,
    disclosure: &Value,
    pins: &Value,
    held_receipt_hashes: &Value,
    policy_value: &Value,
    retention: Option<&Value>,
) -> Report {
    dispute_of(
        opening,
        disclosure,
        pins,
        held_receipt_hashes,
        policy_value,
        retention,
    )
}

fn refused(code: &str) -> Report {
    Report {
        ok: false,
        guarantee: "conditional".into(),
        refused: Some(code.to_string()),
        findings: Vec::new(),
        warnings: Vec::new(),
    }
}

fn check_row(name: &str) -> Option<&'static [&'static str]> {
    CHECK_CLAIMS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, claims)| *claims)
}

pub(crate) fn readable(checks: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for name in checks {
        if let Some(row) = check_row(name) {
            for claim in row.iter() {
                if !out.iter().any(|seen| seen == claim) {
                    out.push((*claim).to_string());
                }
            }
        }
    }
    out
}

fn text_ok(value: &str, limit: usize) -> bool {
    let mut units = 0usize;
    for ch in value.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f || (0xD800..=0xDFFF).contains(&code) {
            return false;
        }
        units += if code > 0xFFFF { 2 } else { 1 };
    }
    (1..=limit).contains(&units)
}

fn uint_json(value: &Value) -> Option<i64> {
    let Value::Number(n) = value else { return None };
    let f: f64 = n.to_string().parse().ok()?;
    if !f.is_finite() || f != f.trunc() || !(0.0..=MAX_SAFE as f64).contains(&f) {
        return None;
    }
    Some(f as i64)
}

fn is_one(value: &Value) -> bool {
    match value {
        Value::Number(n) => same_number(&n.to_string(), 1),
        _ => false,
    }
}

pub(crate) fn thumb(pem: &str) -> Option<String> {
    spki_der(pem).map(|der| object_hash(&der))
}

fn pin_list(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(s) => Some(vec![s.clone()]),
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => None,
    }
}

fn roots(pins: &Value) -> Option<[Vec<String>; 3]> {
    let obj = pins.as_object()?;
    if !["issuerRootPem", "payeeRootPem", "arbiterPem"]
        .iter()
        .all(|name| obj.contains_key(*name))
    {
        return None;
    }
    Some([
        pin_list(obj.get("issuerRootPem")?)?,
        pin_list(obj.get("payeeRootPem")?)?,
        pin_list(obj.get("arbiterPem")?)?,
    ])
}

fn held_list(value: &Value) -> Option<Vec<String>> {
    let list = value.as_array()?;
    list.iter()
        .map(|item| item.as_str().map(str::to_string))
        .collect()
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

fn sorted_unique(raw: Vec<String>, ordered: bool) -> Option<Vec<String>> {
    let mut sorted = raw.clone();
    sorted.sort();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    if ordered && raw != sorted {
        return None;
    }
    Some(if ordered { raw } else { sorted })
}

fn dispute_id(value: Option<&Value>, allow_empty: bool) -> Result<String, &'static str> {
    match value.and_then(Value::as_str) {
        Some("") if allow_empty => Ok(String::new()),
        Some(text) if !text.is_empty() && text_ok(text, 256) => Ok(text.to_string()),
        Some(text) if !text.is_empty() => Err("dispute-shape"),
        _ => Err("missing-dispute-id"),
    }
}

fn hash_list(value: Option<&Value>, ordered: bool) -> Result<Vec<String>, &'static str> {
    let Some(raw) = value.and_then(|v| strings_of(v, 1, MAX_ROWS)) else {
        return Err("dispute-shape");
    };
    if raw.iter().any(|item| !is_hash(item)) {
        return Err("malformed-receipt-hash");
    }
    sorted_unique(raw, ordered).ok_or("dispute-shape")
}

fn thumbs(value: Option<&Value>, allow_empty: bool, ordered: bool) -> Result<Vec<String>, &'static str> {
    let Some(list) = value.and_then(Value::as_array) else {
        return Err("dispute-shape");
    };
    if list.is_empty() && allow_empty {
        return Ok(Vec::new());
    }
    let Some(raw) = strings_of(value.unwrap(), 1, MAX_ROWS) else {
        return Err("dispute-shape");
    };
    if raw.iter().any(|item| !is_hash(item)) {
        return Err("malformed-thumbprint");
    }
    sorted_unique(raw, ordered).ok_or("dispute-shape")
}

fn claim_name_ok(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..].iter().all(|b| b.is_ascii_alphanumeric())
}

fn names(value: Option<&Value>, ordered: bool) -> Result<Vec<String>, &'static str> {
    let Some(list) = value.and_then(Value::as_array) else {
        return Err("dispute-shape");
    };
    if list.len() > MAX_NAMES {
        return Err("dispute-shape");
    }
    let mut raw = Vec::new();
    for item in list {
        let Some(text) = item.as_str() else {
            return Err("dispute-shape");
        };
        if !claim_name_ok(text) {
            return Err("dispute-shape");
        }
        raw.push(text.to_string());
    }
    sorted_unique(raw, ordered).ok_or("dispute-shape")
}

fn checks(value: Option<&Value>, ordered: bool) -> Result<Vec<String>, &'static str> {
    let Some(list) = value.and_then(Value::as_array) else {
        return Err("dispute-shape");
    };
    if list.len() > MAX_ROWS {
        return Err("dispute-shape");
    }
    let mut raw = Vec::new();
    for item in list {
        let Some(text) = item.as_str() else {
            return Err("dispute-shape");
        };
        if !text_ok(text, 64) {
            return Err("dispute-shape");
        }
        if check_row(text).is_none() {
            return Err("unknown-check");
        }
        raw.push(text.to_string());
    }
    sorted_unique(raw, ordered).ok_or("dispute-shape")
}

fn rows(
    value: Option<&Value>,
    hashes: &[String],
    ordered: bool,
) -> Result<Vec<(String, Vec<String>)>, &'static str> {
    let Some(list) = value.and_then(Value::as_array) else {
        return Err("dispute-shape");
    };
    if list.len() != hashes.len() {
        return Err("dispute-shape");
    }
    let mut out = Vec::new();
    for item in list {
        let Some(row) = item.as_object() else {
            return Err("dispute-shape");
        };
        let Some(digest) = row.get("receiptHash").and_then(Value::as_str) else {
            return Err("dispute-shape");
        };
        if !is_hash(digest) {
            return Err("malformed-receipt-hash");
        }
        let names = names(row.get("claims"), ordered)?;
        out.push((digest.to_string(), names));
    }
    let mut sorted = out.clone();
    sorted.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    if sorted.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err("dispute-shape");
    }
    if ordered && out != sorted {
        return Err("dispute-shape");
    }
    let seen: HashSet<&str> = sorted.iter().map(|row| row.0.as_str()).collect();
    if hashes.iter().any(|digest| !seen.contains(digest.as_str())) {
        return Err("dispute-shape");
    }
    Ok(if ordered { out } else { sorted })
}

pub(crate) fn normalize_opening(value: &Value, ordered: bool) -> Result<OpeningClaims, &'static str> {
    let Some(obj) = value.as_object() else {
        return Err("dispute-shape");
    };
    let id = dispute_id(obj.get("disputeId"), false)?;
    let hashes = hash_list(obj.get("receiptHashes"), ordered)?;
    let Some(opener) = obj.get("opener").and_then(Value::as_str) else {
        return Err("malformed-thumbprint");
    };
    if !is_hash(opener) {
        return Err("malformed-thumbprint");
    }
    let parties = thumbs(obj.get("parties"), true, ordered)?;
    let rows = rows(obj.get("claims"), &hashes, ordered)?;
    let checks = checks(obj.get("checks"), ordered)?;
    Ok(OpeningClaims {
        id,
        hashes,
        opener: opener.to_string(),
        parties,
        rows,
        checks,
    })
}

pub(crate) fn normalize_disclosure(
    value: &Value,
    ordered: bool,
    allow_empty: bool,
) -> Result<DisclosureClaims, &'static str> {
    let Some(obj) = value.as_object() else {
        return Err("dispute-shape");
    };
    let id = dispute_id(obj.get("disputeId"), allow_empty)?;
    let Some(recipient) = obj.get("recipient").and_then(Value::as_str) else {
        return Err("malformed-thumbprint");
    };
    if !is_hash(recipient) {
        return Err("malformed-thumbprint");
    }
    let hashes = hash_list(obj.get("receiptHashes"), ordered)?;
    let rows = rows(obj.get("claims"), &hashes, ordered)?;
    let Some(created) = obj.get("createdMs").and_then(uint_json) else {
        return Err("dispute-shape");
    };
    let Some(until) = obj.get("retentionUntilMs").and_then(uint_json) else {
        return Err("dispute-shape");
    };
    let Some(opening_hash) = obj.get("openingHash").and_then(Value::as_str) else {
        return Err("dispute-shape");
    };
    if !is_hash(opening_hash) {
        return Err("dispute-shape");
    }
    Ok(DisclosureClaims {
        id,
        recipient: recipient.to_string(),
        hashes,
        rows,
        created,
        until,
        opening_hash: opening_hash.to_string(),
    })
}

pub(crate) fn normalize_retention(value: &Value, ordered: bool) -> Result<RetentionClaims, &'static str> {
    let Some(obj) = value.as_object() else {
        return Err("dispute-shape");
    };
    let Some(thumb) = obj.get("thumbprint").and_then(Value::as_str) else {
        return Err("malformed-thumbprint");
    };
    if !is_hash(thumb) {
        return Err("malformed-thumbprint");
    }
    let id = dispute_id(obj.get("disputeId"), false)?;
    let names = names(obj.get("claims"), ordered)?;
    let Some(until) = obj.get("retentionUntilMs").and_then(uint_json) else {
        return Err("dispute-shape");
    };
    let checks = checks(obj.get("checks"), ordered)?;
    let Some(digest) = obj.get("disclosureHash").and_then(Value::as_str) else {
        return Err("dispute-shape");
    };
    if !is_hash(digest) {
        return Err("dispute-shape");
    }
    Ok(RetentionClaims {
        thumb: thumb.to_string(),
        id,
        names,
        until,
        checks,
        digest: digest.to_string(),
    })
}

fn map_of(payload: &[u8]) -> Result<Cbor, &'static str> {
    match decode(payload) {
        Ok(value @ Cbor::Map(_)) => Ok(value),
        _ => Err("dispute-shape"),
    }
}

fn exact_labels(decoded: &Cbor, labels: &[i64]) -> bool {
    let Cbor::Map(pairs) = decoded else { return false };
    if pairs.len() != labels.len() {
        return false;
    }
    pairs
        .iter()
        .all(|(key, _)| matches!(key, Cbor::Int(n) if labels.contains(n)))
}

fn text_list(value: Option<&Cbor>) -> Option<Vec<String>> {
    let Cbor::Array(items) = value? else { return None };
    items
        .iter()
        .map(|item| match item {
            Cbor::Text(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

fn row_list(value: Option<&Cbor>) -> Option<Vec<Value>> {
    let Cbor::Array(items) = value? else { return None };
    let mut rows = Vec::new();
    for item in items {
        let Cbor::Array(pair) = item else { return None };
        if pair.len() != 2 {
            return None;
        }
        let Cbor::Text(digest) = &pair[0] else { return None };
        let names = text_list(Some(&pair[1]))?;
        rows.push(json!({"receiptHash": digest, "claims": names}));
    }
    Some(rows)
}

fn cbor_text(value: Option<&Cbor>) -> Option<String> {
    match value {
        Some(Cbor::Text(s)) => Some(s.clone()),
        _ => None,
    }
}

fn cbor_int(value: Option<&Cbor>) -> Option<i64> {
    match value {
        Some(Cbor::Int(n)) => Some(*n),
        _ => None,
    }
}

pub(crate) fn opening_payload(payload: &[u8]) -> Result<OpeningClaims, &'static str> {
    let decoded = map_of(payload)?;
    let Some(ident) = cbor_text(decoded.get_int(OPENING_LABELS[0])) else {
        return Err("missing-dispute-id");
    };
    if ident.is_empty() {
        return Err("missing-dispute-id");
    }
    if !exact_labels(&decoded, &OPENING_LABELS) {
        return Err("dispute-shape");
    }
    let Some(hashes) = text_list(decoded.get_int(OPENING_LABELS[1])) else {
        return Err("dispute-shape");
    };
    let Some(opener) = cbor_text(decoded.get_int(OPENING_LABELS[2])) else {
        return Err("dispute-shape");
    };
    let Some(parties) = text_list(decoded.get_int(OPENING_LABELS[3])) else {
        return Err("dispute-shape");
    };
    let Some(rows) = row_list(decoded.get_int(OPENING_LABELS[4])) else {
        return Err("dispute-shape");
    };
    let Some(checks) = text_list(decoded.get_int(OPENING_LABELS[5])) else {
        return Err("dispute-shape");
    };
    normalize_opening(
        &json!({
            "disputeId": ident,
            "receiptHashes": hashes,
            "opener": opener,
            "parties": parties,
            "claims": rows,
            "checks": checks,
        }),
        true,
    )
}

pub(crate) fn disclosure_payload(
    payload: &[u8],
    allow_empty: bool,
) -> Result<DisclosureClaims, &'static str> {
    let decoded = map_of(payload)?;
    let Some(ident) = cbor_text(decoded.get_int(DISCLOSURE_LABELS[0])) else {
        return Err("missing-dispute-id");
    };
    if ident.is_empty() && !allow_empty {
        return Err("missing-dispute-id");
    }
    if !exact_labels(&decoded, &DISCLOSURE_LABELS) {
        return Err("dispute-shape");
    }
    let Some(recipient) = cbor_text(decoded.get_int(DISCLOSURE_LABELS[1])) else {
        return Err("dispute-shape");
    };
    let Some(hashes) = text_list(decoded.get_int(DISCLOSURE_LABELS[2])) else {
        return Err("dispute-shape");
    };
    let Some(rows) = row_list(decoded.get_int(DISCLOSURE_LABELS[3])) else {
        return Err("dispute-shape");
    };
    let Some(created) = cbor_int(decoded.get_int(DISCLOSURE_LABELS[4])) else {
        return Err("dispute-shape");
    };
    let Some(until) = cbor_int(decoded.get_int(DISCLOSURE_LABELS[5])) else {
        return Err("dispute-shape");
    };
    let Some(opening_hash) = cbor_text(decoded.get_int(DISCLOSURE_LABELS[6])) else {
        return Err("dispute-shape");
    };
    normalize_disclosure(
        &json!({
            "disputeId": ident,
            "recipient": recipient,
            "receiptHashes": hashes,
            "claims": rows,
            "createdMs": created,
            "retentionUntilMs": until,
            "openingHash": opening_hash,
        }),
        true,
        allow_empty,
    )
}

pub(crate) fn retention_payload(payload: &[u8]) -> Result<RetentionClaims, &'static str> {
    let decoded = map_of(payload)?;
    let Some(ident) = cbor_text(decoded.get_int(RETENTION_LABELS[1])) else {
        return Err("retention-dispute-mismatch");
    };
    if ident.is_empty() {
        return Err("retention-dispute-mismatch");
    }
    if !exact_labels(&decoded, &RETENTION_LABELS) {
        return Err("dispute-shape");
    }
    let Some(thumb) = cbor_text(decoded.get_int(RETENTION_LABELS[0])) else {
        return Err("dispute-shape");
    };
    let Some(names) = text_list(decoded.get_int(RETENTION_LABELS[2])) else {
        return Err("dispute-shape");
    };
    let Some(until) = cbor_int(decoded.get_int(RETENTION_LABELS[3])) else {
        return Err("dispute-shape");
    };
    let Some(checks) = text_list(decoded.get_int(RETENTION_LABELS[4])) else {
        return Err("dispute-shape");
    };
    let Some(digest) = cbor_text(decoded.get_int(RETENTION_LABELS[5])) else {
        return Err("dispute-shape");
    };
    normalize_retention(
        &json!({
            "thumbprint": thumb,
            "disputeId": ident,
            "claims": names,
            "retentionUntilMs": until,
            "checks": checks,
            "disclosureHash": digest,
        }),
        true,
    )
}

fn opening_of(
    opening: &Value,
    pins: &Value,
    held_receipt_hashes: &Value,
) -> Result<VerifiedOpening, &'static str> {
    let Some(groups) = roots(pins) else {
        return Err("dispute-shape");
    };
    let Some(held) = held_list(held_receipt_hashes) else {
        return Err("dispute-shape");
    };
    let Some(obj) = opening.as_object() else {
        return Err("dispute-shape");
    };
    let Some(cose) = obj.get("coseHex").filter(|v| v.is_string()) else {
        return Err("dispute-shape");
    };
    if !obj.get("claims").is_some_and(Value::is_object) {
        return Err("dispute-shape");
    }
    let opened = read_classic_for(cose, Some(CTY_OPENING), "dispute-shape", true)?;
    let signed = opening_payload(&opened.msg.payload)?;
    let presented = normalize_opening(&obj["claims"], true).ok();
    if presented.as_ref() != Some(&signed) {
        return Err("dispute-shape");
    }
    let mut signer = None;
    for group in &groups {
        for pem in group {
            if classic_ok_for(&opened.msg, pem, CTY_OPENING) {
                signer = Some(pem.clone());
                break;
            }
        }
        if signer.is_some() {
            break;
        }
    }
    let Some(signer) = signer else {
        return Err("unpinned-signer");
    };
    let Some(thumb) = thumb(&signer) else {
        return Err("dispute-shape");
    };
    if thumb != signed.opener {
        return Err("opener-mismatch");
    }
    let held_set: HashSet<&str> = held.iter().map(String::as_str).collect();
    if signed
        .hashes
        .iter()
        .any(|digest| !held_set.contains(digest.as_str()))
    {
        return Err("receipt-unheld");
    }
    Ok(VerifiedOpening {
        digest: object_hash(&opened.octets),
        claims: signed,
    })
}

pub(crate) fn allowed(opening: &OpeningClaims, arbiter: &[String]) -> HashSet<String> {
    let mut allowed: HashSet<String> = opening.parties.iter().cloned().collect();
    allowed.insert(opening.opener.clone());
    for pem in arbiter {
        if let Some(thumb) = thumb(pem) {
            allowed.insert(thumb);
        }
    }
    allowed
}

fn has_keys(obj: &Map<String, Value>, keys: &[&str]) -> bool {
    keys.iter().all(|key| obj.contains_key(*key))
}

fn extra_keys(obj: &Map<String, Value>, keys: &[&str]) -> bool {
    obj.keys().any(|key| !keys.contains(&key.as_str()))
}

fn disclosure_of(
    record: &Value,
    opening: &Value,
    policy_value: &Value,
    pins: &Value,
    held_receipt_hashes: &Value,
) -> Result<VerifiedDisclosure, &'static str> {
    let Some(obj) = record.as_object() else {
        return Err("dispute-shape");
    };
    // The shape is read first, as the reference reads it; `claims` may be an
    // object or an array at this stage. Only then is an extra wrapper member
    // refused, before the hybrid check.
    if !has_keys(obj, &["hybrid", "receipt", "pqCoseHex"]) {
        return Err("dispute-shape");
    }
    if !is_one(&obj["hybrid"]) || !obj["pqCoseHex"].is_string() {
        return Err("dispute-shape");
    }
    let Some(receipt) = obj["receipt"].as_object() else {
        return Err("dispute-shape");
    };
    if !receipt
        .get("claims")
        .is_some_and(|c| c.is_object() || c.is_array())
    {
        return Err("dispute-shape");
    }
    if ["coseHex", "publicKeyPem", "signature"]
        .iter()
        .any(|name| !receipt.get(*name).is_some_and(Value::is_string))
    {
        return Err("dispute-shape");
    }
    if receipt.get("encoding").and_then(Value::as_str) != Some("cose") {
        return Err("dispute-shape");
    }
    if extra_keys(obj, &["hybrid", "receipt", "pqCoseHex"]) {
        return Err("pq-suite-mismatch");
    }
    let Some(pairs) = policy(policy_value) else {
        return Err("hybrid-policy-invalid");
    };
    let pq_hex = obj["pqCoseHex"].as_str().unwrap();
    if pq_hex.is_empty() {
        return Err("pq-signature-missing");
    }
    if pq_hex.encode_utf16().count() > HEX_MAX {
        return Err("pq-signature-bad");
    }
    let classic_hex = receipt["coseHex"].as_str().unwrap();
    if classic_hex.encode_utf16().count() > HEX_MAX {
        return Err("pq-suite-mismatch");
    }
    let opened = read_classic_for(&receipt["coseHex"], None, "pq-suite-mismatch", false)?;
    let suite = pq_suite_for(&opened.octets, &opened.msg, pq_hex, CTY_DISCLOSURE)?;
    let signed = match disclosure_payload(&opened.msg.payload, true) {
        Ok(claims) => claims,
        Err(_) => return Err("pq-suite-mismatch"),
    };
    let presented = normalize_disclosure(&receipt["claims"], true, true).ok();
    if presented.as_ref() != Some(&signed) {
        return Err("pq-suite-mismatch");
    }
    let chosen = pq_chosen_for(&opened.msg, &suite, &pairs)?;
    if !classic_der_ok(&opened.msg, &chosen.0, CTY_DISCLOSURE) {
        return Err("classic-signature-bad");
    }
    pq_signature_for(&suite, &chosen.1)?;
    if signed.id.is_empty() {
        return Err("missing-dispute-id");
    }
    // A failed opening does not surface its own code.
    let verified = match opening_of(opening, pins, held_receipt_hashes) {
        Ok(value) => value,
        Err(_) => return Err("opening-unverified"),
    };
    if !is_hash(&signed.opening_hash) || signed.opening_hash != verified.digest {
        return Err("opening-unverified");
    }
    if signed.id != verified.claims.id {
        return Err("dispute-id-mismatch");
    }
    let Some(groups) = roots(pins) else {
        return Err("dispute-shape");
    };
    if !allowed(&verified.claims, &groups[2]).contains(&signed.recipient) {
        return Err("recipient-not-party");
    }
    let Some(held) = held_list(held_receipt_hashes) else {
        return Err("dispute-shape");
    };
    let held_set: HashSet<&str> = held.iter().map(String::as_str).collect();
    let opened_hashes: HashSet<&str> = verified.claims.hashes.iter().map(String::as_str).collect();
    for (digest, names) in &signed.rows {
        if !opened_hashes.contains(digest.as_str()) || !held_set.contains(digest.as_str()) {
            return Err("receipt-unheld");
        }
        let asked = verified
            .claims
            .rows
            .iter()
            .find(|row| row.0 == *digest)
            .map(|row| row.1.clone())
            .unwrap_or_default();
        for name in names {
            if let Some(code) = claim_refusal(name, &asked, &verified.claims.checks) {
                return Err(code);
            }
        }
    }
    let digest = object_hash(&opened.octets);
    Ok(VerifiedDisclosure {
        claims: signed,
        opening: verified.claims,
        cose: opened.octets,
        digest,
        pair: chosen,
    })
}

fn retention_of(statement: &Value, bound: &VerifiedDisclosure) -> Result<RetentionClaims, &'static str> {
    let Some(obj) = statement.as_object() else {
        return Err("dispute-shape");
    };
    let Some(cose_hex) = obj.get("coseHex").filter(|v| v.is_string()) else {
        return Err("dispute-shape");
    };
    let Some(pem) = obj.get("publicKeyPem").and_then(Value::as_str) else {
        return Err("dispute-shape");
    };
    if !obj.get("claims").is_some_and(Value::is_object) {
        return Err("dispute-shape");
    }
    let classic_hex = Value::String(hex::encode(&bound.cose));
    let reopened = read_classic_for(&classic_hex, Some(CTY_DISCLOSURE), "dispute-shape", false)?;
    let derived = disclosure_payload(&reopened.msg.payload, false).map_err(|_| "dispute-shape")?;
    let digest = object_hash(&bound.cose);
    if !is_hash(&digest) || digest != bound.digest {
        return Err("retention-record-hash");
    }
    if derived != bound.claims {
        return Err("dispute-shape");
    }
    let ret = read_classic_for(cose_hex, Some(CTY_RETENTION), "dispute-shape", true)?;
    let decoded = retention_payload(&ret.msg.payload)?;
    let presented = normalize_retention(&obj["claims"], true).ok();
    if presented.as_ref() != Some(&decoded) {
        return Err("dispute-shape");
    }
    if decoded.id != derived.id {
        return Err("retention-dispute-mismatch");
    }
    if decoded.thumb != derived.recipient {
        return Err("retention-thumbprint-mismatch");
    }
    if !classic_ok_for(&ret.msg, pem, CTY_RETENTION) {
        return Err("retention-signature");
    }
    if thumb(pem).as_deref() != Some(decoded.thumb.as_str()) {
        return Err("retention-thumbprint-mismatch");
    }
    if !is_hash(&decoded.digest) || decoded.digest != digest {
        return Err("retention-record-hash");
    }
    if decoded.until > derived.until {
        return Err("retention-until-exceeded");
    }
    let mut disclosed = HashSet::new();
    for row in &derived.rows {
        for name in &row.1 {
            disclosed.insert(name.clone());
        }
    }
    if decoded.names.iter().any(|name| !disclosed.contains(name)) {
        return Err("retention-claim-undisclosed");
    }
    Ok(decoded)
}

struct Stated {
    ok: bool,
    code: &'static str,
    claims: Option<RetentionClaims>,
}

fn retention_stated(statement: &Value, bound: &VerifiedDisclosure) -> Stated {
    match retention_of(statement, bound) {
        Ok(claims) => Stated {
            ok: true,
            code: "",
            claims: Some(claims),
        },
        Err(code @ "retention-until-exceeded") | Err(code @ "retention-claim-undisclosed") => {
            // Those two refusals keep the decoded statement so findings run before the refusal.
            let claims = bound_claims(statement);
            Stated {
                ok: false,
                code,
                claims,
            }
        }
        Err(code) => Stated {
            ok: false,
            code,
            claims: None,
        },
    }
}

fn bound_claims(statement: &Value) -> Option<RetentionClaims> {
    let obj = statement.as_object()?;
    let cose_hex = obj.get("coseHex")?;
    let ret = read_classic_for(cose_hex, Some(CTY_RETENTION), "dispute-shape", true).ok()?;
    retention_payload(&ret.msg.payload).ok()
}

fn dispute_of(
    opening: &Value,
    disclosure: &Value,
    pins: &Value,
    held: &Value,
    policy_value: &Value,
    retention: Option<&Value>,
) -> Report {
    let disclosed = match disclosure_of(disclosure, opening, policy_value, pins, held) {
        Ok(value) => value,
        Err(code) => return refused(code),
    };
    let Some(statement) = retention else {
        return Report {
            ok: true,
            guarantee: "conditional".into(),
            refused: None,
            findings: Vec::new(),
            warnings: vec!["recipient-retention-unstated".into()],
        };
    };
    let stated = retention_stated(statement, &disclosed);
    if !stated.ok && (!BOUND.contains(&stated.code) || stated.claims.is_none()) {
        return refused(stated.code);
    }
    let Some(claims) = stated.claims else {
        return refused("dispute-shape");
    };
    let readable = readable(&disclosed.opening.checks);
    let findings: Vec<String> = claims
        .names
        .iter()
        .filter(|name| !readable.iter().any(|item| item == *name))
        .map(|_| "recipient-claims-exceed-check".to_string())
        .collect();
    if !findings.is_empty() {
        return Report {
            ok: false,
            guarantee: "unconditional".into(),
            refused: None,
            findings,
            warnings: Vec::new(),
        };
    }
    if !stated.ok {
        return refused(stated.code);
    }
    let opened: HashSet<&str> = disclosed.opening.checks.iter().map(String::as_str).collect();
    for check in &claims.checks {
        if !opened.contains(check.as_str()) {
            return refused("retention-check-not-opened");
        }
    }
    Report {
        ok: true,
        guarantee: "unconditional".into(),
        refused: None,
        findings: Vec::new(),
        warnings: Vec::new(),
    }
}
