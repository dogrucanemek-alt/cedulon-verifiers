//! Untagged COSE_Sign1 with an empty unprotected header, as the drafts profile it.

use crate::cbor::{Cbor, Refusal, decode, encode};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use spki::der::Decode;
use spki::{ObjectIdentifier, SubjectPublicKeyInfoRef};

pub const CTY_RECEIPT: &str = "application/cedulon-receipt+cbor";
pub const CTY_CHECKPOINT: &str = "application/cedulon-checkpoint+cbor";

const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// A parsed COSE_Sign1: the protected header octets and their decoded map, the payload and the signature.
pub struct Sign1 {
    pub protected: Vec<u8>,
    pub header: Cbor,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The odd check counts bytes. Dispute passes `utf16` so the count is UTF-16 code units.
pub(crate) fn hex_text(s: &str, utf16: bool) -> Result<Vec<u8>, Refusal> {
    let n = if utf16 { s.encode_utf16().count() } else { s.len() };
    if n % 2 == 1 {
        return Err("hex-odd");
    }
    for c in s.chars() {
        match c {
            '0'..='9' | 'a'..='f' => {}
            'A'..='F' => return Err("hex-not-lowercase"),
            _ => return Err("hex-not-hex"),
        }
    }
    hex::decode(s).map_err(|_| "hex-not-hex")
}

/// Reads the lowercase hex an object travels as. The odd check counts bytes.
pub fn hex_bytes(v: Option<&serde_json::Value>) -> Result<Vec<u8>, Refusal> {
    let s = match v {
        Some(serde_json::Value::String(s)) => s,
        _ => return Err("hex-not-hex"),
    };
    hex_text(s, false)
}

/// Decodes the COSE_Sign1 structure without judging the protected header's contents.
pub fn parse_sign1(octets: &[u8]) -> Result<Sign1, Refusal> {
    let arr = match decode(octets)? {
        Cbor::Array(a) => a,
        _ => return Err("cbor-not-array"),
    };
    if arr.len() != 4 {
        return Err("cose-sign1-length");
    }
    let (protected, payload, signature) = match (&arr[0], &arr[2], &arr[3]) {
        (Cbor::Bytes(p), Cbor::Bytes(l), Cbor::Bytes(s)) => (p.clone(), l.clone(), s.clone()),
        _ => return Err("cose-sign1-types"),
    };
    match &arr[1] {
        Cbor::Map(m) if m.is_empty() => {}
        _ => return Err("cose-sign1-unprotected"),
    }
    let header = decode(&protected)?;
    if !matches!(header, Cbor::Map(_)) {
        return Err("cose-protected-header");
    }
    Ok(Sign1 {
        protected,
        header,
        payload,
        signature,
    })
}

/// A crit list, when present, is a non-empty list of distinct labels 1, 3 or 4, each present.
pub fn crit_ok(h: &Cbor) -> bool {
    let list = match h.get_int(2) {
        None => return true,
        Some(Cbor::Array(l)) if !l.is_empty() => l,
        Some(_) => return false,
    };
    let mut seen: Vec<i64> = Vec::new();
    for e in list {
        let label = match e {
            Cbor::Int(l) if matches!(l, 1 | 3 | 4) => *l,
            _ => return false,
        };
        if seen.contains(&label) || h.get_int(label).is_none() {
            return false;
        }
        seen.push(label);
    }
    true
}

/// parse_sign1 plus the classic profile header: alg -19, a text content type, a byte-string kid, a valid crit.
pub fn parse_classic(octets: &[u8]) -> Result<Sign1, Refusal> {
    let msg = parse_sign1(octets)?;
    let h = &msg.header;
    let ok = h.get_int(1) == Some(&Cbor::Int(-19))
        && matches!(h.get_int(3), Some(Cbor::Text(_)))
        && matches!(h.get_int(4), Some(Cbor::Bytes(_)))
        && crit_ok(h);
    if !ok {
        return Err("cose-protected-header");
    }
    Ok(msg)
}

pub use crate::public_value::spki_der;

/// The canonical Ed25519 SPKI is these 12 octets and the 32-octet key: 44 octets in all.
pub(crate) const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// An Ed25519 key from a public value, with the SPKI DER its kid is computed over.
pub fn ed25519_key(text: &str) -> Option<(VerifyingKey, Vec<u8>)> {
    let der = spki_der(text)?;
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        return None;
    }
    let spki = SubjectPublicKeyInfoRef::from_der(&der).ok()?;
    if spki.algorithm.oid != OID_ED25519 || spki.algorithm.parameters.is_some() {
        return None;
    }
    let raw: [u8; 32] = spki.subject_public_key.as_bytes()?.try_into().ok()?;
    let key = VerifyingKey::from_bytes(&raw).ok()?;
    Some((key, der))
}

/// The kid of a key: the first eight octets of SHA-256 over its SPKI DER.
pub fn kid_of(der: &[u8]) -> Vec<u8> {
    Sha256::digest(der)[..8].to_vec()
}

/// The COSE Sig_structure for Signature1 with empty external data.
pub fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let s = Cbor::Array(vec![
        Cbor::Text("Signature1".into()),
        Cbor::Bytes(protected.to_vec()),
        Cbor::Bytes(Vec::new()),
        Cbor::Bytes(payload.to_vec()),
    ]);
    encode(&s).expect("Sig_structure has no map")
}

/// Ed25519 over the Sig_structure.
pub fn ed25519_ok(key: &VerifyingKey, msg: &Sign1) -> bool {
    let sig: [u8; 64] = match msg.signature.as_slice().try_into() {
        Ok(s) => s,
        Err(_) => return false,
    };
    key.verify(
        &sig_structure(&msg.protected, &msg.payload),
        &Signature::from_bytes(&sig),
    )
    .is_ok()
}

/// Checks the content type, the kid against the pin, and the Ed25519 signature.
pub fn verify_sign1(msg: &Sign1, pin_pem: &str, content_type: &str) -> bool {
    if msg.header.get_int(3) != Some(&Cbor::Text(content_type.into())) {
        return false;
    }
    let (key, der) = match ed25519_key(pin_pem) {
        Some(k) => k,
        None => return false,
    };
    match msg.header.get_int(4) {
        Some(Cbor::Bytes(k)) if *k == kid_of(&der) => {}
        _ => return false,
    }
    ed25519_ok(&key, msg)
}

/// SHA-256 of the untagged COSE_Sign1 octets, lowercase hex.
pub fn object_hash(octets: &[u8]) -> String {
    hex::encode(Sha256::digest(octets))
}
