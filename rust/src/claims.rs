//! Receipt and checkpoint claims, and the comparison with the claims an object is presented with.

use crate::cbor::{Cbor, decode};
use serde_json::Value;

const RECEIPT_LABELS: [(&str, i64); 12] = [
    ("payer", -70001),
    ("payee", -70002),
    ("amount", -70003),
    ("currency", -70004),
    ("policyHash", -70005),
    ("manifestHash", -70006),
    ("noManifest", -70007),
    ("x402PaymentRef", -70008),
    ("timestampMs", -70009),
    ("nonce", -70010),
    ("prevReceiptHash", -70011),
    ("outcome", -70012),
];

const CHECKPOINT_LABELS: [(&str, i64); 7] = [
    ("epoch", -70101),
    ("startMs", -70102),
    ("endMs", -70103),
    ("receiptCount", -70104),
    ("chainHeadHash", -70105),
    ("totals", -70106),
    ("prevCheckpointHash", -70107),
];

/// Claims by name. A checkpoint's totals are a map of text to text.
pub type Claims = Vec<(String, Cbor)>;

fn claim<'a>(c: &'a Claims, name: &str) -> &'a Cbor {
    &c.iter().find(|(n, _)| n == name).expect("claim was read").1
}

/// Whether a text is 64 lowercase hex digits.
pub fn is_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read(payload: &[u8], labels: &[(&str, i64)]) -> Result<Claims, String> {
    let m = decode(payload).map_err(String::from)?;
    if !matches!(m, Cbor::Map(_)) {
        return Err("cbor-not-map".into());
    }
    let mut out = Claims::new();
    for (name, label) in labels {
        match m.get_int(*label) {
            Some(v) => out.push((name.to_string(), v.clone())),
            None => return Err(format!("missing-{name}")),
        }
    }
    Ok(out)
}

/// The twelve receipt claims with their types, or why they do not verify.
pub fn decode_receipt_claims(payload: &[u8]) -> Result<Claims, String> {
    let out = read(payload, &RECEIPT_LABELS)?;
    for n in [
        "payer",
        "payee",
        "amount",
        "currency",
        "nonce",
        "outcome",
        "policyHash",
    ] {
        if !matches!(claim(&out, n), Cbor::Text(_)) {
            return Err(format!("malformed-{n}"));
        }
    }
    for n in ["manifestHash", "x402PaymentRef", "prevReceiptHash"] {
        if !matches!(claim(&out, n), Cbor::Text(_) | Cbor::Null) {
            return Err(format!("malformed-{n}"));
        }
    }
    let no_manifest = match claim(&out, "noManifest") {
        Cbor::Bool(b) => *b,
        _ => return Err("malformed-noManifest".into()),
    };
    if !matches!(claim(&out, "timestampMs"), Cbor::Int(t) if *t >= 0) {
        return Err("malformed-timestampMs".into());
    }
    if no_manifest != (claim(&out, "manifestHash") == &Cbor::Null) {
        return Err("no-manifest-mismatch".into());
    }
    match claim(&out, "outcome") {
        Cbor::Text(o) if o == "settled" || o == "aborted" => {}
        _ => return Err("malformed-outcome".into()),
    }
    match claim(&out, "nonce") {
        Cbor::Text(n) if n.len() >= 16 => {}
        _ => return Err("nonce-too-short".into()),
    }
    Ok(out)
}

/// The seven checkpoint claims; a further label is ignored.
pub fn decode_checkpoint_claims(payload: &[u8]) -> Result<Claims, String> {
    let mut out = read(payload, &CHECKPOINT_LABELS)?;
    for n in ["epoch", "startMs", "endMs", "receiptCount"] {
        if !matches!(claim(&out, n), Cbor::Int(x) if *x >= 0) {
            return Err(format!("malformed-{n}"));
        }
    }
    for n in ["chainHeadHash", "prevCheckpointHash"] {
        match claim(&out, n) {
            Cbor::Null => {}
            Cbor::Text(s) if is_hash(s) => {}
            _ => return Err(format!("malformed-{n}")),
        }
    }
    let totals = out
        .iter_mut()
        .find(|(n, _)| n == "totals")
        .expect("claim was read");
    match &totals.1 {
        Cbor::Null => {}
        Cbor::Map(pairs) => {
            if !pairs
                .iter()
                .all(|(k, v)| matches!((k, v), (Cbor::Text(_), Cbor::Text(_))))
            {
                return Err("malformed-totals".into());
            }
        }
        _ => return Err("malformed-totals".into()),
    }
    Ok(out)
}

/// Whether presented JSON claims equal decoded claims: the same names, and each value equal.
/// A number compares by its JSON text against the decimal form of the decoded integer.
pub fn same_claims(presented: Option<&Value>, decoded: &Claims) -> bool {
    let p = match presented {
        Some(Value::Object(p)) => p,
        _ => return false,
    };
    p.len() == decoded.len()
        && decoded
            .iter()
            .all(|(k, dv)| p.get(k).is_some_and(|pv| same_value(pv, dv)))
}

fn same_value(presented: &Value, decoded: &Cbor) -> bool {
    match (decoded, presented) {
        (Cbor::Null, Value::Null) => true,
        (Cbor::Bool(d), Value::Bool(p)) => p == d,
        (Cbor::Text(d), Value::String(p)) => p == d,
        (Cbor::Int(d), Value::Number(p)) => crate::public_value::same_number(&p.to_string(), *d),
        (Cbor::Map(pairs), Value::Object(p)) => {
            p.len() == pairs.len()
                && pairs.iter().all(|(k, dv)| match k {
                    Cbor::Text(k) => p.get(k).is_some_and(|pv| same_value(pv, dv)),
                    _ => false,
                })
        }
        _ => false,
    }
}
