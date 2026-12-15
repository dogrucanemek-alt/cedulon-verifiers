#![doc = include_str!("../README.md")]

pub mod cbor;
pub mod claims;
pub mod cose;
pub mod dispute;
pub mod erasure;
pub mod hybrid;
pub mod hybrid_records;
pub mod public_value;
pub mod sealed;

use claims::{Claims, decode_checkpoint_claims, decode_receipt_claims, same_claims};
use cose::{CTY_CHECKPOINT, CTY_RECEIPT, hex_bytes, object_hash, parse_classic, verify_sign1};
use serde_json::Value;

pub use hybrid::{HybridPair, HybridResult, verify_hybrid_receipt, verify_hybrid_receipt_json};

/// A verdict and, when it is a refusal, its name.
#[derive(Debug)]
pub struct VerifyResult {
    pub ok: bool,
    pub reason: String,
    pub claims: Claims,
    pub hash: String,
}

fn refused(reason: impl Into<String>) -> VerifyResult {
    VerifyResult {
        ok: false,
        reason: reason.into(),
        claims: Claims::new(),
        hash: String::new(),
    }
}

fn verify(presented: &Value, pin_pem: &str, content_type: &str, is_receipt: bool) -> VerifyResult {
    let p = match presented {
        Value::Object(p) => p,
        _ => return refused("presented-object-malformed"),
    };
    if is_receipt && p.get("encoding") != Some(&Value::String("cose".into())) {
        return refused("receipt-not-cose");
    }
    let octets = match hex_bytes(p.get("coseHex")) {
        Ok(b) => b,
        Err(r) => return refused(r),
    };
    let msg = match parse_classic(&octets) {
        Ok(m) => m,
        Err(r) => return refused(r),
    };
    if !verify_sign1(&msg, pin_pem, content_type) {
        return refused("signature");
    }
    let decoded = if is_receipt {
        decode_receipt_claims(&msg.payload)
    } else {
        decode_checkpoint_claims(&msg.payload)
    };
    let claims = match decoded {
        Ok(c) => c,
        Err(r) => return refused(r),
    };
    if !same_claims(p.get("claims"), &claims) {
        return refused("claims-differ");
    }
    VerifyResult {
        ok: true,
        reason: String::new(),
        claims,
        hash: object_hash(&octets),
    }
}

/// Verifies a presented Spend Receipt (a JSON object) under the pinned issuer key.
pub fn verify_receipt(presented: &Value, pin_pem: &str) -> VerifyResult {
    verify(presented, pin_pem, CTY_RECEIPT, true)
}

/// Verifies a presented epoch checkpoint under the pinned issuer key. It does not read `encoding`.
pub fn verify_checkpoint(presented: &Value, pin_pem: &str) -> VerifyResult {
    verify(presented, pin_pem, CTY_CHECKPOINT, false)
}
