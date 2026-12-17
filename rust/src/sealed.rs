//! Sealed disclosure: the objects that carry a disclosure record's receipts to
//! its recipient, sealed to the recipient's MLKEM1024-P384 key.
//!
//! Each object is a hybrid envelope in the receipt slot, content type
//! `application/cedulon-sealed-disclosure`, signed by the pair that signed the
//! record. Its payload is an untagged COSE_Encrypt0: HPKE base mode with
//! MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM (alg -65601), an empty `info`,
//! and the Enc_structure `["Encrypt0", protected, record hash]` as `aad`. The
//! plaintext holds the receipt's presentation and its issuer ML-DSA-87 half,
//! or the compact triple of presentation, detached issuer half and holder
//! half, padded to a multiple of 1024 octets.
//!
//! The objects may come in any order. Every envelope and COSE_Encrypt0
//! structure is checked before any value is compared. Each object must name,
//! in its protected `receiptHash`, a receipt the record lists and no other
//! object names, and each listed receipt must have its object. Then each
//! object is opened on its own. The opened presentation must carry the
//! receipt its object names: the SHA-256 of the issued octets is that receipt
//! hash. Both plaintext forms then run one issuer check: the issued header's
//! profile and key lookup, the Ed25519 signature, and the ML-DSA-87 half's
//! protected header, pair binding and signature. A compact triple restores the
//! issuer half's null payload from that issued SD-CWT and checks the holder
//! half under the ML-DSA-87 key claim -71101 names. A two-element plaintext
//! whose issued payload names that claim is `pq-signature-missing`. The
//! plaintexts are returned in the record's order. This verifier does not
//! verify the recipient's KEM key statement; the caller passes the statement's
//! hash.

use crate::cbor::{Cbor, decode, encode};
use crate::claims::is_hash;
use crate::cose::{Sign1, parse_sign1};
use crate::dispute::DisclosureFacts;
use crate::erasure::{classic_der_ok, pq_chosen_for, pq_signature_for, pq_suite_for, read_classic_for};
use crate::hybrid_records::{
    check_holder_half, holder_key_from_issued, issued_names_holder_key, verify_issued_halves,
};
use crate::public_value::same_number;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::MlKem1024P384;
use hpke::{Deserializable, Kem, OpModeR, Serializable, single_shot_open};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const CTY_SEALED_DISCLOSURE: &str = "application/cedulon-sealed-disclosure";
/// HPKE base mode with MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM.
pub const COSE_ALG_HPKE_MLKEM1024_P384: i64 = -65601;

const HDR_ALG: i64 = 1;
const HDR_KID: i64 = 4;
const HDR_KCWT: i64 = 13;
const HDR_EK: i64 = -4;
const HDR_KEM_STATEMENT_HASH: i64 = -71001;
const HDR_RECEIPT_HASH: i64 = -71002;
const LABEL_PRESENTATION: i64 = -71011;
const LABEL_PAD: i64 = -71012;

const HASH_LEN: usize = 32;
const EK_LEN: usize = 1665;
const TAG_LEN: usize = 16;
const PLAINTEXT_MAX: usize = 14336;
const PAD_BLOCK: usize = 1024;
const STRING_MAX: u64 = 16384;
const OBJECTS_MAX: usize = 256;

const ENCODING: &str = "disclosure-encoding";
const UNSIGNED: &str = "disclosure-envelope-unsigned";
const OPEN_FAILED: &str = "disclosure-open-failed";
const PADDING: &str = "disclosure-padding";
const RECEIPT_SET: &str = "disclosure-receipt-set";

/// The outcome of opening a record's sealed objects. A refusal carries its
/// code and, when one object is refused, that object's index.
#[derive(Debug, PartialEq)]
pub struct Opened {
    pub ok: bool,
    pub code: Option<String>,
    pub index: Option<usize>,
    /// Each object's plaintext, in the record's order. Empty when refused.
    pub plaintexts: Vec<Vec<u8>>,
}

/// DeriveKeyPair of MLKEM1024-P384: the serialized private key (32 octets) and public key (1665 octets).
pub fn derive_kem_key_pair(ikm: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (private_key, public_key) = MlKem1024P384::derive_keypair(ikm);
    (private_key.to_bytes().to_vec(), public_key.to_bytes().to_vec())
}

/// Open the sealed objects (a JSON array of hybrid envelopes) of the record
/// `facts` describes, with the recipient's serialized private key and the
/// lowercase hex SHA-256 of the recipient's KEM key statement. Each plaintext
/// is a two-element pair or a compact triple, and both forms run the issuer check.
pub fn open_sealed_disclosure(
    facts: &DisclosureFacts,
    kem_statement_hash: &str,
    recipient_private_key: &[u8],
    sealed: &Value,
) -> Opened {
    match open_all(facts, kem_statement_hash, recipient_private_key, sealed) {
        Ok(plaintexts) => Opened {
            ok: true,
            code: None,
            index: None,
            plaintexts,
        },
        Err((code, index)) => Opened {
            ok: false,
            code: Some(code.to_string()),
            index,
            plaintexts: Vec::new(),
        },
    }
}

type Refused = (&'static str, Option<usize>);

fn hash_octets(text: &str) -> Option<Vec<u8>> {
    if is_hash(text) {
        hex::decode(text).ok()
    } else {
        None
    }
}

fn open_all(
    facts: &DisclosureFacts,
    kem_statement_hash: &str,
    private_key: &[u8],
    sealed: &Value,
) -> Result<Vec<Vec<u8>>, Refused> {
    let record_hash = hash_octets(facts.disclosure_record_hash()).ok_or((ENCODING, None))?;
    let statement = hash_octets(kem_statement_hash).ok_or(("disclosure-statement-hash", None))?;
    let Some(list) = sealed.as_array() else {
        return Err((ENCODING, None));
    };
    if list.len() > OBJECTS_MAX {
        return Err((ENCODING, None));
    }
    if list.is_empty() {
        return Err((RECEIPT_SET, None));
    }
    let mut parsed = Vec::with_capacity(list.len());
    for (index, object) in list.iter().enumerate() {
        let payload = envelope_payload(object, facts).map_err(|code| (code, Some(index)))?;
        parsed.push(parse_encrypt0(&payload).map_err(|code| (code, Some(index)))?);
    }
    let mut named: HashMap<&[u8], usize> = HashMap::new();
    for object in &parsed {
        *named.entry(object.receipt_hash.as_slice()).or_default() += 1;
    }
    let mut opened: HashMap<String, Vec<u8>> = HashMap::new();
    for (index, object) in parsed.iter().enumerate() {
        let once = named.get(object.receipt_hash.as_slice()) == Some(&1);
        let plaintext = open_object(facts, &statement, &record_hash, private_key, object, once)
            .map_err(|code| (code, Some(index)))?;
        opened.insert(hex::encode(&object.receipt_hash), plaintext);
    }
    facts
        .receipt_hashes()
        .iter()
        .map(|listed| opened.get(listed).cloned().ok_or((RECEIPT_SET, None)))
        .collect()
}

/// The wrapper members, read as the reference reads a hybrid envelope: the
/// classic `coseHex` and the ML-DSA-87 half's hex.
fn wrapper(object: &Value) -> Result<(&Value, &str), &'static str> {
    let Some(obj) = object.as_object() else {
        return Err(UNSIGNED);
    };
    let Some(version) = obj.get("hybrid") else {
        let legacy = ["claims", "coseHex", "encoding", "signature", "publicKeyPem"]
            .iter()
            .any(|name| obj.contains_key(*name));
        return Err(if legacy { "pq-signature-missing" } else { UNSIGNED });
    };
    if !matches!(version, Value::Number(n) if same_number(&n.to_string(), 1)) {
        return Err(UNSIGNED);
    }
    if obj.contains_key("checkpoint") && !obj.contains_key("receipt") {
        return Err(UNSIGNED);
    }
    if obj
        .keys()
        .any(|key| !matches!(key.as_str(), "hybrid" | "receipt" | "pqCoseHex"))
    {
        return Err(UNSIGNED);
    }
    let Some(receipt) = obj.get("receipt").and_then(Value::as_object) else {
        return Err(UNSIGNED);
    };
    match obj.get("pqCoseHex") {
        None => Err("pq-signature-missing"),
        Some(Value::String(pq_hex)) if pq_hex.is_empty() => Err("pq-signature-missing"),
        Some(Value::String(pq_hex)) => Ok((receipt.get("coseHex").unwrap_or(&Value::Null), pq_hex)),
        Some(_) => Err(UNSIGNED),
    }
}

/// The verified payload of one object's envelope: both halves under the
/// record's pair. Any refusal but a missing ML-DSA-87 half is
/// `disclosure-envelope-unsigned`.
fn envelope_payload(object: &Value, facts: &DisclosureFacts) -> Result<Vec<u8>, &'static str> {
    let (classic_hex, pq_hex) = wrapper(object)?;
    let verified = || -> Result<Vec<u8>, &'static str> {
        let classic = read_classic_for(classic_hex, None, UNSIGNED, false)?;
        let pq = pq_suite_for(&classic.octets, &classic.msg, pq_hex, CTY_SEALED_DISCLOSURE)?;
        let pair = [(
            facts.pair().ed25519_spki.clone(),
            facts.pair().ml_dsa87_spki.clone(),
        )];
        let (ed, ml) = pq_chosen_for(&classic.msg, &pq, &pair)?;
        if !classic_der_ok(&classic.msg, &ed, CTY_SEALED_DISCLOSURE) {
            return Err(UNSIGNED);
        }
        pq_signature_for(&pq, &ml)?;
        Ok(classic.msg.payload)
    };
    verified().map_err(|_| UNSIGNED)
}

struct Encrypt0 {
    protected: Vec<u8>,
    kid: Vec<u8>,
    statement_hash: Vec<u8>,
    receipt_hash: Vec<u8>,
    ek: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// Whether a CBOR item holds a byte or text string longer than the reader's
/// string bound: the one `cbor-too-large` that is a size.
fn oversized_string(bytes: &[u8]) -> bool {
    let mut offset = 0usize;
    let mut pending = 1u64;
    while pending > 0 {
        let Some(&initial) = bytes.get(offset) else {
            return false;
        };
        pending -= 1;
        offset += 1;
        let major = initial >> 5;
        let info = initial & 0x1f;
        let mut argument = u64::from(info);
        if info >= 24 {
            if info > 27 {
                return false;
            }
            let size = 1usize << (info - 24);
            let Some(octets) = bytes.get(offset..offset + size) else {
                return false;
            };
            argument = octets.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            offset += size;
        }
        match major {
            2 | 3 if argument > STRING_MAX => return true,
            2 | 3 => offset = offset.saturating_add(argument as usize),
            4 => pending = pending.saturating_add(argument),
            5 => pending = pending.saturating_add(argument.saturating_mul(2)),
            6 => pending = pending.saturating_add(1),
            _ => {}
        }
    }
    false
}

fn fixed(value: Option<&Cbor>, len: usize) -> Option<Vec<u8>> {
    match value {
        Some(Cbor::Bytes(octets)) if octets.len() == len => Some(octets.clone()),
        _ => None,
    }
}

fn labels_only(header: &Cbor, allowed: &[i64]) -> bool {
    let Cbor::Map(pairs) = header else { return false };
    pairs
        .iter()
        .all(|(key, _)| matches!(key, Cbor::Int(label) if allowed.contains(label)))
}

/// One COSE_Encrypt0, checked in the reference's order: the structure, the
/// protected header, `kid`, `kemStatementHash`, `receiptHash`, `ek`, any other
/// label, then `alg`.
fn parse_encrypt0(bytes: &[u8]) -> Result<Encrypt0, &'static str> {
    let outer = match decode(bytes) {
        Ok(value) => value,
        Err("cbor-too-large") if oversized_string(bytes) => return Err("disclosure-too-large"),
        Err(_) => return Err(ENCODING),
    };
    let Cbor::Array(items) = outer else {
        return Err(ENCODING);
    };
    let [protected, unprotected, ciphertext] = items.as_slice() else {
        return Err(ENCODING);
    };
    let Cbor::Bytes(protected) = protected else {
        return Err(ENCODING);
    };
    if !matches!(unprotected, Cbor::Map(_)) {
        return Err(ENCODING);
    }
    // A nil ciphertext is detached content, outside the profile.
    let Cbor::Bytes(ciphertext) = ciphertext else {
        return Err(ENCODING);
    };
    if ciphertext.len() > PLAINTEXT_MAX + TAG_LEN {
        return Err("disclosure-too-large");
    }
    let header = if protected.is_empty() {
        Cbor::Map(Vec::new())
    } else {
        match decode(protected) {
            Ok(map @ Cbor::Map(_)) => map,
            _ => return Err(ENCODING),
        }
    };
    let kid = match header.get_int(HDR_KID) {
        Some(Cbor::Bytes(kid)) if !kid.is_empty() && std::str::from_utf8(kid).is_ok() => kid.clone(),
        _ => return Err("disclosure-kid"),
    };
    let statement_hash =
        fixed(header.get_int(HDR_KEM_STATEMENT_HASH), HASH_LEN).ok_or("disclosure-statement-hash")?;
    let receipt_hash = fixed(header.get_int(HDR_RECEIPT_HASH), HASH_LEN).ok_or(RECEIPT_SET)?;
    let ek = fixed(unprotected.get_int(HDR_EK), EK_LEN).ok_or("disclosure-ek")?;
    if !labels_only(
        &header,
        &[HDR_ALG, HDR_KID, HDR_KEM_STATEMENT_HASH, HDR_RECEIPT_HASH],
    ) || !labels_only(unprotected, &[HDR_EK])
    {
        return Err("disclosure-header");
    }
    match header.get_int(HDR_ALG) {
        Some(Cbor::Int(COSE_ALG_HPKE_MLKEM1024_P384)) => {}
        Some(Cbor::Int(_)) => return Err("disclosure-alg"),
        _ => return Err("disclosure-header"),
    }
    Ok(Encrypt0 {
        protected: protected.clone(),
        kid,
        statement_hash,
        receipt_hash,
        ek,
        ciphertext: ciphertext.clone(),
    })
}

/// The values of one object against the record, in the order the reference
/// compares them: `kid`, `kemStatementHash`, then a `receiptHash` the record
/// lists and that only this object names (`once`). Then HPKE opens it. The
/// plaintext must carry the receipt the object names, and both forms run the
/// issuer check.
fn open_object(
    facts: &DisclosureFacts,
    statement: &[u8],
    record_hash: &[u8],
    private_key: &[u8],
    object: &Encrypt0,
    once: bool,
) -> Result<Vec<u8>, &'static str> {
    if object.kid != facts.recipient().as_bytes() {
        return Err("disclosure-kid");
    }
    if object.statement_hash != statement {
        return Err("disclosure-statement-hash");
    }
    let named = hex::encode(&object.receipt_hash);
    if !facts.receipt_hashes().contains(&named) || !once {
        return Err(RECEIPT_SET);
    }
    open_encrypt0(
        private_key,
        object,
        record_hash,
        &facts.pair().ed25519_spki,
        &facts.pair().ml_dsa87_spki,
    )
}

/// HPKE-open one object, then the issuer check for its plaintext form.
/// `object.receipt_hash` is the receipt the presentation must carry. The
/// record's receipt list is not consulted here.
fn open_encrypt0(
    private_key: &[u8],
    object: &Encrypt0,
    record_hash: &[u8],
    issuer_ed: &[u8],
    issuer_pq: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let plaintext = hpke_open(private_key, object, record_hash)?;
    let plain = sealed_presentation(&plaintext)?;
    let issued = issued_octets(&plain.presentation)?;
    if Sha256::digest(&issued).as_slice() != object.receipt_hash {
        return Err(RECEIPT_SET);
    }
    if plain.triple {
        verify_compact_triple(
            &plain.presentation,
            &plain.detached,
            &plain.holder,
            &issued,
            issuer_ed,
            issuer_pq,
        )?;
    } else {
        verify_two_element(&plain.pq, &issued, issuer_ed, issuer_pq)?;
    }
    Ok(plaintext)
}

/// The receipt the presentation in an opened plaintext carries: the hex
/// SHA-256 of its issued SD-CWT.
#[cfg(test)]
fn presented_receipt(plaintext: &[u8]) -> Result<String, &'static str> {
    let presentation = sealed_presentation(plaintext)?.presentation;
    let issued = issued_octets(&presentation)?;
    Ok(hex::encode(Sha256::digest(&issued)))
}

fn hpke_open(private_key: &[u8], object: &Encrypt0, record_hash: &[u8]) -> Result<Vec<u8>, &'static str> {
    let enc_structure = Cbor::Array(vec![
        Cbor::Text("Encrypt0".into()),
        Cbor::Bytes(object.protected.clone()),
        Cbor::Bytes(record_hash.to_vec()),
    ]);
    let aad = encode(&enc_structure).ok_or(OPEN_FAILED)?;
    let private_key = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(private_key).map_err(|_| OPEN_FAILED)?;
    let ek = <MlKem1024P384 as Kem>::EncappedKey::from_bytes(&object.ek).map_err(|_| OPEN_FAILED)?;
    single_shot_open::<AesGcm256, HkdfSha384, MlKem1024P384>(
        &OpModeR::Base,
        &private_key,
        &ek,
        &[],
        &object.ciphertext,
        &aad,
    )
    .map_err(|_| OPEN_FAILED)
}

/// The octets of a CBOR head for argument `n`.
fn head_len(n: usize) -> usize {
    match n {
        0..24 => 1,
        24..0x100 => 2,
        0x100..0x10000 => 3,
        0x10000..0x1_0000_0000 => 5,
        _ => 9,
    }
}

/// The plaintext map without the pad: the map head, two 5-octet keys, the
/// array head, and one byte string for each stored length. The array head is
/// one octet; the forms read here hold two or three elements.
fn unpadded_lens(lengths: &[usize]) -> usize {
    let mut n = 1 + 5 + 1 + 5;
    for length in lengths {
        n += head_len(*length) + length;
    }
    n
}

/// The two-element plaintext map without the pad.
#[cfg(test)]
fn unpadded_len(presentation: usize, pq_half: usize) -> usize {
    unpadded_lens(&[presentation, pq_half])
}

/// The smallest pad that brings `unpadded` octets, with the pad's own head, to a multiple of 1024.
fn pad_len(unpadded: usize) -> Option<usize> {
    let missing = (PAD_BLOCK - unpadded % PAD_BLOCK) % PAD_BLOCK;
    [missing, missing + PAD_BLOCK].into_iter().find_map(|room| {
        [1, 2, 3]
            .into_iter()
            .find_map(|head| room.checked_sub(head).filter(|pad| head_len(*pad) == head))
    })
}

/// One opened plaintext. A two-element form carries the PQ half. A compact
/// triple sets `triple` and carries the detached issuer half and the holder half.
struct SealedPlain {
    presentation: Vec<u8>,
    pq: Vec<u8>,
    detached: Vec<u8>,
    holder: Vec<u8>,
    triple: bool,
}

/// The padded plaintext `{-71011: parts, -71012: pad}`. `parts` is
/// `[presentation, pqHalf]` or the compact triple `[presentation,
/// detachedIssuerHalf, holderPqHalf]`. The pad is the smallest run of zero
/// octets that, with its own head, brings the map to a multiple of 1024
/// octets, computed from the stored lengths.
fn sealed_presentation(octets: &[u8]) -> Result<SealedPlain, &'static str> {
    if octets.len() > PLAINTEXT_MAX {
        return Err("disclosure-too-large");
    }
    let value = decode(octets).map_err(|_| ENCODING)?;
    let Cbor::Map(pairs) = &value else {
        return Err(ENCODING);
    };
    if pairs
        .iter()
        .any(|(key, _)| !matches!(key, Cbor::Int(LABEL_PRESENTATION | LABEL_PAD)))
    {
        return Err(PADDING);
    }
    let (Some(parts), Some(pad)) = (value.get_int(LABEL_PRESENTATION), value.get_int(LABEL_PAD)) else {
        return Err(PADDING);
    };
    let Cbor::Array(list) = parts else {
        return Err(ENCODING);
    };
    if list.is_empty() || list.len() > 3 {
        return Err(ENCODING);
    }
    let mut elems = Vec::with_capacity(list.len());
    for item in list {
        let Cbor::Bytes(octets) = item else {
            return Err(ENCODING);
        };
        elems.push(octets.clone());
    }
    let holder_absent = elems.len() == 1
        || (elems.len() == 2 && elems[1].is_empty())
        || (elems.len() == 3 && elems[2].is_empty());
    if holder_absent {
        return Err("pq-signature-missing");
    }
    let Cbor::Bytes(pad) = pad else {
        return Err(ENCODING);
    };
    let lengths: Vec<usize> = elems.iter().map(Vec::len).collect();
    if !octets.len().is_multiple_of(PAD_BLOCK) || pad_len(unpadded_lens(&lengths)) != Some(pad.len()) {
        return Err(PADDING);
    }
    if pad.iter().any(|octet| *octet != 0) {
        return Err(PADDING);
    }
    let mut out = SealedPlain {
        presentation: elems[0].clone(),
        pq: Vec::new(),
        detached: Vec::new(),
        holder: Vec::new(),
        triple: false,
    };
    if elems.len() == 2 {
        out.pq = elems[1].clone();
    } else {
        out.triple = true;
        out.detached = elems[1].clone();
        out.holder = elems[2].clone();
    }
    Ok(out)
}

/// The compact triple: restore the issuer half's null payload from the issued
/// SD-CWT, run the issuer check, then the holder half under claim -71101.
fn verify_compact_triple(
    presentation: &[u8],
    detached: &[u8],
    holder: &[u8],
    issued: &[u8],
    issuer_ed: &[u8],
    issuer_pq: &[u8],
) -> Result<(), &'static str> {
    let restored = restore_issuer_half(detached, issued)?;
    let pq = restored_pq_half(&restored.protected, &restored.payload, &restored.signature)?;
    verify_issued_halves(issued, &pq, issuer_ed, issuer_pq)?;
    let raw_key = holder_key_from_issued(issued)?;
    check_holder_half(presentation, holder, &raw_key)
}

/// The two-element form. The issuer check is `verify_issued_halves`. A payload
/// that names claim -71101 has no holder half here, so it is `pq-signature-missing`.
fn verify_two_element(
    pq_half: &[u8],
    issued: &[u8],
    issuer_ed: &[u8],
    issuer_pq: &[u8],
) -> Result<(), &'static str> {
    let pq = parse_sign1(pq_half).map_err(|_| "pq-signature-bad")?;
    verify_issued_halves(issued, &pq, issuer_ed, issuer_pq)?;
    if issued_names_holder_key(issued) {
        return Err("pq-signature-missing");
    }
    Ok(())
}

/// The issuer half with its payload restored. An unreadable protected header
/// is the PQ half's decode refusal.
fn restored_pq_half(protected: &[u8], payload: &[u8], signature: &[u8]) -> Result<Sign1, &'static str> {
    let header = match decode(protected) {
        Ok(map @ Cbor::Map(_)) => map,
        _ => return Err("pq-signature-bad"),
    };
    Ok(Sign1 {
        protected: protected.to_vec(),
        header,
        payload: payload.to_vec(),
        signature: signature.to_vec(),
    })
}

/// A detached issuer half whose payload is the CBOR null. Any other payload
/// is `disclosure-encoding`. The payload here is the issued SD-CWT's.
struct RestoredIssuer {
    protected: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

fn restore_issuer_half(detached: &[u8], issued: &[u8]) -> Result<RestoredIssuer, &'static str> {
    let top = decode(detached).map_err(|_| ENCODING)?;
    let Cbor::Array(arr) = top else {
        return Err(ENCODING);
    };
    let [protected, unprotected, payload, signature] = arr.as_slice() else {
        return Err(ENCODING);
    };
    let (Cbor::Bytes(protected), Cbor::Map(unprotected), Cbor::Bytes(signature)) =
        (protected, unprotected, signature)
    else {
        return Err(ENCODING);
    };
    if !unprotected.is_empty() || !matches!(payload, Cbor::Null) || signature.is_empty() {
        return Err(ENCODING);
    }
    let msg = parse_sign1(issued).map_err(|_| ENCODING)?;
    if msg.payload.is_empty() {
        return Err(ENCODING);
    }
    Ok(RestoredIssuer {
        protected: protected.clone(),
        payload: msg.payload,
        signature: signature.clone(),
    })
}

/// The issued SD-CWT a presentation carries in its protected `kcwt` (13),
/// with the empty unprotected header it was issued with: the octets whose
/// SHA-256 is the receipt hash.
fn issued_octets(presentation: &[u8]) -> Result<Vec<u8>, &'static str> {
    const MISSING_KBT: &str = "missing-kbt";
    let Ok(Cbor::Array(outer)) = decode(presentation) else {
        return Err(MISSING_KBT);
    };
    let [
        Cbor::Bytes(protected),
        Cbor::Map(_),
        Cbor::Bytes(_),
        Cbor::Bytes(_),
    ] = outer.as_slice()
    else {
        return Err(MISSING_KBT);
    };
    let Ok(header) = decode(protected) else {
        return Err(MISSING_KBT);
    };
    let Some(Cbor::Array(kcwt)) = header.get_int(HDR_KCWT) else {
        return Err(MISSING_KBT);
    };
    let [
        Cbor::Bytes(issued_protected),
        Cbor::Map(_),
        Cbor::Bytes(payload),
        Cbor::Bytes(signature),
    ] = kcwt.as_slice()
    else {
        return Err(MISSING_KBT);
    };
    // An array of four; `encode` writes no maps, so the empty map (0xa0) is written here.
    let mut issued = vec![0x84];
    for (at, octets) in [issued_protected, payload, signature].into_iter().enumerate() {
        if at == 1 {
            issued.push(0xa0);
        }
        issued.extend(encode(&Cbor::Bytes(octets.clone())).ok_or(MISSING_KBT)?);
    }
    Ok(issued)
}

#[cfg(test)]
mod tests {
    use super::{LABEL_PAD, LABEL_PRESENTATION, oversized_string, pad_len, presented_receipt, unpadded_len};
    use crate::cbor::{Cbor, encode};
    use sha2::{Digest, Sha256};

    fn bstr(octets: &[u8]) -> Vec<u8> {
        encode(&Cbor::Bytes(octets.to_vec())).expect("a byte string")
    }

    /// A COSE_Sign1 array of four: the protected octets, `unprotected` as
    /// written, a payload and a signature.
    fn sign1(protected: &[u8], unprotected: &[u8]) -> Vec<u8> {
        let mut out = vec![0x84];
        out.extend(bstr(protected));
        out.extend(unprotected);
        out.extend(bstr(b"payload"));
        out.extend(bstr(&[7; 64]));
        out
    }

    /// The plaintext `{-71011: [presentation, pqHalf], -71012: pad}` with the
    /// smallest pad.
    fn padded(presentation: &[u8], pq_half: &[u8]) -> Vec<u8> {
        let mut out = vec![0xa2];
        out.extend(encode(&Cbor::Int(LABEL_PRESENTATION)).expect("a label"));
        out.push(0x82);
        out.extend(bstr(presentation));
        out.extend(bstr(pq_half));
        out.extend(encode(&Cbor::Int(LABEL_PAD)).expect("a label"));
        let pad = pad_len(unpadded_len(presentation.len(), pq_half.len())).expect("a pad");
        out.extend(bstr(&vec![0; pad]));
        assert!(out.len().is_multiple_of(1024));
        out
    }

    /// A presentation that is not a key binding token over an issued SD-CWT is
    /// `missing-kbt`: the issued SD-CWT alone, and a token whose unprotected
    /// header is not a map.
    #[test]
    fn unreadable_presentation_is_missing_kbt() {
        // {1: -19}
        let issued = sign1(&[0xa1, 0x01, 0x32], &[0xa0]);
        // {13: issued}
        let mut kbt_protected = vec![0xa1, 0x0d];
        kbt_protected.extend(&issued);
        let pq_half = [5u8; 40];
        assert_eq!(
            presented_receipt(&padded(&sign1(&kbt_protected, &[0xa0]), &pq_half)),
            Ok(hex::encode(Sha256::digest(&issued)))
        );
        for (name, presentation) in [
            ("the issued SD-CWT alone", issued),
            ("unprotected header not a map", sign1(&kbt_protected, &[0x00])),
        ] {
            assert_eq!(
                presented_receipt(&padded(&presentation, &pq_half)),
                Err("missing-kbt"),
                "{name}"
            );
        }
    }

    /// The pad of the reference's encoder: the smallest that reaches a multiple of 1024 with its own head.
    #[test]
    fn pad_reaches_a_block() {
        for unpadded in [1usize, 1021, 1022, 1023, 1024, 1025, 6300, 6311] {
            let pad = pad_len(unpadded).expect("a pad");
            let head = if pad < 24 {
                1
            } else if pad < 0x100 {
                2
            } else {
                3
            };
            assert_eq!((unpadded + head + pad) % 1024, 0, "{unpadded}");
        }
        assert_eq!(unpadded_len(946, 5344), 1 + 5 + 1 + 3 + 946 + 3 + 5344 + 5);
    }

    #[test]
    fn oversized_string_is_a_size() {
        let mut long = vec![0x59, 0x40, 0x01];
        long.extend(vec![0u8; 16385]);
        assert!(oversized_string(&long));
        assert!(!oversized_string(&[0x83, 0x01, 0x02, 0x03]));
        assert!(!oversized_string(&[0x9a, 0xff, 0xff, 0xff, 0xff]));
    }
}

#[cfg(test)]
#[path = "sealed_issuer_tests.rs"]
mod issuer_tests;
