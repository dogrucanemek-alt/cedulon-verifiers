//! Hybrid records from the published 0.24.0. Trust is the caller's pins.
//! A refusal keeps the reference code and detail, including an empty detail.

#![allow(clippy::too_many_arguments, clippy::cognitive_complexity)]

use crate::cbor::{Cbor, decode, encode};
use crate::claims::is_hash;
use crate::cose::{ED25519_SPKI_PREFIX, Sign1, ed25519_key, kid_of, parse_sign1, sig_structure, spki_der};
use crate::dispute::{
    DisclosureClaims, OpeningClaims, Report, RetentionClaims, allowed, claim_refusal, disclosure_payload,
    normalize_disclosure, normalize_opening, normalize_retention, opening_payload, readable,
    retention_payload, thumb,
};
use crate::hybrid::{HybridPair, HybridResult};
use crate::public_value::same_number;
use base64ct::{Base64, Base64Unpadded, Encoding};
use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey as EdKey};
use ml_dsa::{EncodedSignature, MlDsa87, Signature, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384};
use spki::SubjectPublicKeyInfoRef;
use spki::der::Decode as _;
use std::collections::{HashMap, HashSet};

const BLINDED: &str = "application/cedulon-receipt+sd-cwt";
const KBT: &str = "application/kb+cwt";
const MANIFEST: &str = "application/cedulon-manifest+cbor";
const INCLUSION: &str = "application/cedulon-inclusion+cbor";
const DECISION: &str = "application/cedulon-decision-record+cbor";
const COUNTER: &str = "application/cedulon-countersign+cbor";
const RAIL: &str = "application/cedulon-rail-extract+json";
const EFFECT: &str = "application/cedulon-effect-extract+json";
const OPENING: &str = "application/cedulon-dispute-opening";
const DISCLOSURE: &str = "application/cedulon-disclosure-record";
const RETENTION: &str = "application/cedulon-recipient-retention";
const PAIR: &str = "cedulon-pair";
const RFC9162: &str = "rfc9162-sha256";
const HEX_MAX: usize = 131072;
const PQ_SIG: usize = 4627;
const MAX_SAFE: i64 = (1 << 53) - 1;
const MLDSA87_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    0x03, 0x82, 0x0a, 0x21, 0x00,
];
const BOUND: &[&str] = &["retention-until-exceeded", "retention-claim-undisclosed"];
const TRUST: &[&str] = &[
    "policy",
    "receiptPairs",
    "checkpointPairs",
    "ed25519Spki",
    "mlDsa87Spki",
];
const DECISION_NAMES: &[&str] = &[
    "decider",
    "subject",
    "requestHash",
    "policyHash",
    "inputsHash",
    "decision",
    "reasonCode",
    "ref",
    "effectHash",
    "timestampMs",
    "nonce",
    "prevRecordHash",
    "effectClass",
];

/// One case. A dispute chain sets `report` and leaves `result` unused.
pub struct Outcome {
    pub result: HybridResult,
    pub report: Option<Report>,
}

struct FullPin {
    ed: Vec<u8>,
    pq: Vec<u8>,
    ed_pem: String,
}

struct Env {
    result: HybridResult,
    pin: Option<FullPin>,
}

/// Checks one hybrid-records case. `kind` is the directory name.
pub fn verify_hybrid_record(
    kind: &str,
    evidence: &Value,
    caller: &Value,
    pins: &HashMap<String, HybridPair>,
) -> Outcome {
    let call = caller.as_object();
    match kind {
        "dispute-opening" => {
            let (groups, _) = match resolve_roots(call.and_then(|m| m.get("roots")), pins) {
                Ok(v) => v,
                Err(r) => return single(r),
            };
            let Some(held) = strings(call.and_then(|m| m.get("heldReceiptHashes"))) else {
                return single(blank("dispute-shape"));
            };
            let Some(opening) = evidence
                .as_object()
                .and_then(|m| m.get("opening"))
                .filter(|v| v.is_object())
            else {
                return single(fail("pq-suite-mismatch", "wrapper-type"));
            };
            single(verify_opening(opening, &groups, &held))
        }
        "recipient-retention" => {
            let pol = match resolve_full(call.and_then(|m| m.get("recipientPolicy")), pins) {
                Ok(v) => v,
                Err(r) => return single(r),
            };
            let Some(ev) = evidence.as_object() else {
                return single(blank("dispute-shape"));
            };
            let (Some(statement), Some(disclosure)) = (
                ev.get("statement").filter(|v| v.is_object()),
                ev.get("disclosure").filter(|v| v.is_object()),
            ) else {
                return single(blank("dispute-shape"));
            };
            single(verify_retention(statement, disclosure, &pol))
        }
        "rail-extract" => single(verify_extract(
            evidence.as_object().and_then(|m| m.get("extract")),
            call.and_then(|m| m.get("policy")),
            pins,
            RAIL,
            true,
        )),
        "effect-extract" => single(verify_extract(
            evidence.as_object().and_then(|m| m.get("extract")),
            call.and_then(|m| m.get("policy")),
            pins,
            EFFECT,
            false,
        )),
        "manifest" => single(verify_wrapped(
            evidence.as_object().and_then(|m| m.get("manifest")),
            call.and_then(|m| m.get("policy")),
            pins,
            MANIFEST,
            &["body", "signature", "publicKeyPem", "encoding", "coseHex"],
            manifest_claims,
        )),
        "decision-record" => single(verify_wrapped(
            evidence.as_object().and_then(|m| m.get("record")),
            call.and_then(|m| m.get("policy")),
            pins,
            DECISION,
            &["claims", "publicKeyPem", "encoding", "coseHex"],
            decision_claims,
        )),
        "inclusion" => single(verify_sibling(
            evidence.as_object().and_then(|m| m.get("receipt")),
            call.and_then(|m| m.get("policy")),
            pins,
            true,
            INCLUSION,
        )),
        "countersign" => single(verify_sibling(
            evidence.as_object().and_then(|m| m.get("receipt")),
            call.and_then(|m| m.get("policy")),
            pins,
            false,
            COUNTER,
        )),
        "blinded-holder" => {
            let pol = match resolve_full(call.and_then(|m| m.get("policy")), pins) {
                Ok(v) => v,
                Err(r) => return single(r),
            };
            let Some(presentation) = evidence
                .as_object()
                .and_then(|m| m.get("presentation"))
                .filter(|v| v.is_object())
            else {
                return single(fail("pq-suite-mismatch", "presented-object"));
            };
            let aud = call
                .and_then(|m| m.get("aud"))
                .and_then(Value::as_str)
                .unwrap_or("");
            single(verify_holder(presentation, &pol, aud))
        }
        "dispute" => Outcome {
            result: ok(),
            report: Some(verify_dispute(evidence, caller, pins)),
        },
        _ => single(blank("dispute-shape")),
    }
}

fn single(result: HybridResult) -> Outcome {
    Outcome { result, report: None }
}

fn ok() -> HybridResult {
    HybridResult {
        ok: true,
        code: "",
        detail: String::new(),
    }
}

fn fail(code: &'static str, detail: &str) -> HybridResult {
    HybridResult {
        ok: false,
        code,
        detail: detail.to_string(),
    }
}

fn blank(code: &'static str) -> HybridResult {
    fail(code, "")
}

fn resolve_full(
    spec: Option<&Value>,
    named: &HashMap<String, HybridPair>,
) -> Result<Vec<FullPin>, HybridResult> {
    let Some(obj) = spec.and_then(Value::as_object) else {
        return Err(fail("hybrid-policy-invalid", "policy"));
    };
    let Some(raw) = obj.get("pins").and_then(Value::as_array) else {
        return Err(fail("hybrid-policy-invalid", "policy"));
    };
    if raw.is_empty() || raw.len() > 32 {
        return Err(fail("hybrid-policy-invalid", "policy"));
    }
    let mut out = Vec::new();
    let mut ed_kids = HashMap::new();
    let mut pq_kids = HashMap::new();
    for item in raw {
        let Some(name) = item.as_str() else {
            return Err(fail("hybrid-policy-invalid", "policy"));
        };
        let Some(pair) = named.get(name) else {
            return Err(fail("hybrid-policy-invalid", "policy"));
        };
        let (Some(ed), Some(pq)) = (spki_der(&pair.ed25519_spki), spki_der(&pair.ml_dsa87_spki)) else {
            return Err(fail("hybrid-policy-invalid", "policy"));
        };
        if !canonical_ed(&ed)
            || !canonical_pq(&pq)
            || collides(&mut ed_kids, &ed)
            || collides(&mut pq_kids, &pq)
        {
            return Err(fail("hybrid-policy-invalid", "policy"));
        }
        out.push(FullPin {
            ed,
            pq,
            ed_pem: pair.ed25519_spki.clone(),
        });
    }
    Ok(out)
}

fn resolve_roots(
    spec: Option<&Value>,
    named: &HashMap<String, HybridPair>,
) -> Result<(Vec<Vec<FullPin>>, Vec<String>), HybridResult> {
    let Some(obj) = spec.and_then(Value::as_object) else {
        return Err(fail("hybrid-policy-invalid", "roots"));
    };
    if obj
        .keys()
        .any(|k| k != "issuer" && k != "payee" && k != "arbiter")
    {
        return Err(fail("hybrid-policy-invalid", "roots"));
    }
    if !obj.contains_key("issuer") {
        return Err(fail("hybrid-policy-invalid", "roots.issuer"));
    }
    let mut groups = Vec::new();
    let mut arbiter = Vec::new();
    for name in ["issuer", "payee", "arbiter"] {
        let Some(item) = obj.get(name) else {
            continue;
        };
        if item.is_null() {
            continue;
        }
        let pins = resolve_full(Some(item), named)
            .map_err(|_| fail("hybrid-policy-invalid", &format!("roots.{name}")))?;
        if name == "arbiter" {
            arbiter.extend(pins.iter().map(|p| p.ed_pem.clone()));
        }
        groups.push(pins);
    }
    Ok((groups, arbiter))
}

fn collides(seen: &mut HashMap<Vec<u8>, Vec<u8>>, der: &[u8]) -> bool {
    let kid = kid_of(der);
    match seen.get(&kid) {
        Some(prev) if prev.as_slice() != der => true,
        Some(_) => false,
        None => {
            seen.insert(kid, der.to_vec());
            false
        }
    }
}

fn canonical_ed(der: &[u8]) -> bool {
    der.len() == 44 && der[..12] == ED25519_SPKI_PREFIX
}

fn canonical_pq(der: &[u8]) -> bool {
    der.len() == 2614 && der[..22] == MLDSA87_SPKI_PREFIX
}

fn verify_envelope(evidence: &Value, pins: &[FullPin], content_type: &str, claims: Option<ClaimsFn>) -> Env {
    let (nested, pq_hex) = match open_wrapper(evidence) {
        Ok(v) => v,
        Err(r) => return Env { result: r, pin: None },
    };
    let opened = match open_halves(nested, pq_hex, content_type) {
        Ok(v) => v,
        Err(r) => return Env { result: r, pin: None },
    };
    if let Some(check) = claims
        && let Some(rejected) = check(&opened.classic.payload, nested)
    {
        return Env {
            result: rejected,
            pin: None,
        };
    }
    let chosen = match find_full(&opened.classic.header, &opened.pq.header, pins) {
        Ok(v) => v,
        Err(r) => return Env { result: r, pin: None },
    };
    let verdict = verify_halves(&opened.classic, &opened.pq, &chosen);
    if !verdict.ok {
        return Env {
            result: verdict,
            pin: None,
        };
    }
    Env {
        result: ok(),
        pin: Some(chosen),
    }
}

type ClaimsFn = fn(&[u8], &Value) -> Option<HybridResult>;

struct Opened {
    classic: Sign1,
    pq: Sign1,
}

fn open_wrapper(evidence: &Value) -> Result<(&Value, &str), HybridResult> {
    let Some(obj) = evidence.as_object() else {
        return Err(fail("pq-suite-mismatch", "wrapper-type"));
    };
    if !obj.contains_key("hybrid") {
        let classic = ["claims", "coseHex", "encoding", "signature", "publicKeyPem"]
            .iter()
            .any(|k| obj.contains_key(*k));
        return Err(if classic {
            fail("pq-signature-missing", "legacy-object")
        } else {
            fail("pq-suite-mismatch", "wrapper-members")
        });
    }
    match obj.get("hybrid") {
        Some(Value::Number(n)) if same_number(&n.to_string(), 1) => {}
        _ => return Err(fail("pq-suite-mismatch", "wrapper-version")),
    }
    if obj.contains_key("checkpoint") && !obj.contains_key("receipt") {
        return Err(fail("pq-suite-mismatch", "wrapper-role"));
    }
    if obj
        .keys()
        .any(|k| k != "hybrid" && k != "receipt" && k != "pqCoseHex")
    {
        return Err(fail("pq-suite-mismatch", "wrapper-members"));
    }
    let Some(nested) = obj.get("receipt").filter(|v| v.is_object()) else {
        return Err(fail("pq-suite-mismatch", "wrapper-role"));
    };
    let Some(pq) = obj.get("pqCoseHex") else {
        return Err(fail("pq-signature-missing", "pq-absent"));
    };
    match pq {
        Value::String(s) if s.is_empty() => Err(fail("pq-signature-missing", "pq-absent")),
        Value::String(s) => Ok((nested, s.as_str())),
        _ => Err(fail("pq-signature-bad", "pq-hex-type")),
    }
}

fn open_halves(nested: &Value, pq_hex: &str, content_type: &str) -> Result<Opened, HybridResult> {
    if utf16_len(pq_hex) > HEX_MAX {
        return Err(fail("pq-signature-bad", "pq-hex-too-long"));
    }
    let classic_hex = nested.get("coseHex").and_then(Value::as_str).unwrap_or("");
    if classic_hex.is_empty() {
        return Err(fail("pq-suite-mismatch", "classic-hex-absent"));
    }
    if utf16_len(classic_hex) > HEX_MAX {
        return Err(fail("pq-suite-mismatch", "classic-hex-too-long"));
    }
    let mut classic_bytes =
        take_hex(classic_hex, "classic-hex-too-long").map_err(|d| fail("pq-suite-mismatch", d))?;
    if content_type == BLINDED {
        let (kind, issued) = classify(&classic_bytes);
        if kind != "other" {
            classic_bytes = issued.unwrap_or_default();
        }
    }
    let classic = parse_sign1(&classic_bytes).map_err(|e| fail("pq-suite-mismatch", e))?;
    let pq_raw = take_hex(pq_hex, "pq-hex-too-long").map_err(|d| fail("pq-signature-bad", d))?;
    let pq = parse_sign1(&pq_raw).map_err(|e| fail("pq-signature-bad", e))?;
    let problem = profile_problem(
        &classic.header,
        &pq.header,
        &classic.payload,
        &pq.payload,
        &classic_bytes,
        content_type,
        false,
    );
    if !problem.is_empty() {
        return Err(fail("pq-suite-mismatch", problem));
    }
    Ok(Opened { classic, pq })
}

fn find_full(classic: &Cbor, pq: &Cbor, pins: &[FullPin]) -> Result<FullPin, HybridResult> {
    let (Some(ck), Some(qk)) = (bytes_at(classic, 4), bytes_at(pq, 4)) else {
        return Err(fail("pq-suite-mismatch", "cose-protected-header"));
    };
    for pin in pins {
        if kid_of(&pin.ed) == ck && kid_of(&pin.pq) == qk {
            return Ok(FullPin {
                ed: pin.ed.clone(),
                pq: pin.pq.clone(),
                ed_pem: pin.ed_pem.clone(),
            });
        }
    }
    Err(fail("issuer-key-mismatch", "kid"))
}

fn verify_halves(classic: &Sign1, pq: &Sign1, chosen: &FullPin) -> HybridResult {
    if pq.signature.len() != PQ_SIG {
        return fail("pq-signature-bad", "pq-signature-length");
    }
    if classic.signature.len() != 64 {
        return fail("classic-signature-bad", "classic-signature-length");
    }
    if !ed_verify(
        &chosen.ed,
        &sig_structure(&classic.protected, &classic.payload),
        &classic.signature,
    ) {
        return fail("classic-signature-bad", "classic-verify");
    }
    if !pq_verify(
        &chosen.pq,
        &sig_structure(&pq.protected, &pq.payload),
        &pq.signature,
    ) {
        return fail("pq-signature-bad", "pq-verify");
    }
    ok()
}

fn ed_verify(der: &[u8], tbs: &[u8], sig: &[u8]) -> bool {
    if !canonical_ed(der) || sig.len() != 64 {
        return false;
    }
    let Ok(raw) = <[u8; 32]>::try_from(&der[12..]) else {
        return false;
    };
    let Ok(key) = EdKey::from_bytes(&raw) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    key.verify(tbs, &EdSignature::from_bytes(&bytes)).is_ok()
}

fn pq_verify(der: &[u8], tbs: &[u8], sig: &[u8]) -> bool {
    if !canonical_pq(der) {
        return false;
    }
    let Ok(spki) = SubjectPublicKeyInfoRef::from_der(der) else {
        return false;
    };
    let Ok(key) = VerifyingKey::<MlDsa87>::try_from(spki) else {
        return false;
    };
    EncodedSignature::<MlDsa87>::try_from(sig)
        .ok()
        .and_then(|enc| Signature::<MlDsa87>::decode(&enc))
        .is_some_and(|signature| key.verify_with_context(tbs, &[], &signature))
}

fn profile_problem(
    classic: &Cbor,
    pq: &Cbor,
    classic_payload: &[u8],
    pq_payload: &[u8],
    classic_bytes: &[u8],
    content_type: &str,
    kbt: bool,
) -> &'static str {
    let mut problem = if kbt {
        kbt_label_problem(classic)
    } else {
        label_problem(classic, false)
    };
    if problem.is_empty() {
        problem = label_problem(pq, true);
    }
    if !problem.is_empty() {
        return problem;
    }
    if int_at(classic, 1) != Some(-19) {
        return "classic-alg";
    }
    if int_at(pq, 1) != Some(-50) {
        return "pq-alg";
    }
    if text_at(classic, 3) != Some(content_type) || text_at(pq, 3) != Some(content_type) {
        return "content-type";
    }
    if content_type == BLINDED && (int_at(classic, 16) != Some(293) || int_at(classic, 170) != Some(-16)) {
        return "protected-label";
    }
    if classic_payload != pq_payload {
        return "payload";
    }
    pair_problem(pq, &Sha384::digest(classic_bytes))
}

fn label_problem(header: &Cbor, pq: bool) -> &'static str {
    let cty = text_at(header, 3);
    if !pq
        && cty == Some("application/cedulon-receipt+cbor")
        && (header.get_int(16).is_some() || header.get_int(13).is_some())
    {
        return "protected-label";
    }
    let blinded = cty == Some(BLINDED);
    let Cbor::Map(pairs) = header else {
        return "protected-label";
    };
    let mut saw_pair = false;
    for (key, _) in pairs {
        match key {
            Cbor::Int(n)
                if *n == 1 || *n == 2 || *n == 3 || *n == 4 || (blinded && (*n == 16 || *n == 170)) => {}
            Cbor::Text(t) if t == PAIR => {
                saw_pair = true;
                if !pq {
                    return "classic-pair-label";
                }
            }
            _ => return "protected-label",
        }
    }
    if pq && !saw_pair { "pair-missing" } else { "" }
}

fn kbt_label_problem(header: &Cbor) -> &'static str {
    let Cbor::Map(pairs) = header else {
        return "protected-label";
    };
    for (key, value) in pairs {
        match key {
            Cbor::Int(n) if *n == 1 || *n == 2 || *n == 3 || *n == 4 || *n == 13 => {}
            Cbor::Int(16) if value == &Cbor::Int(294) => {}
            Cbor::Text(t) if t == PAIR => return "classic-pair-label",
            _ => return "protected-label",
        }
    }
    ""
}

fn pair_problem(header: &Cbor, digest: &[u8]) -> &'static str {
    let Some(value) = header.get(&Cbor::Text(PAIR.into())) else {
        return "pair-missing";
    };
    let Cbor::Array(arr) = value else {
        return "pair-value";
    };
    if arr.len() != 3 || arr.first() != Some(&Cbor::Int(1)) {
        return "pair-value";
    }
    let Cbor::Array(algs) = &arr[1] else {
        return "pair-value";
    };
    if algs.len() != 2 || algs.first() != Some(&Cbor::Int(-19)) || algs.get(1) != Some(&Cbor::Int(-50)) {
        return "pair-value";
    }
    match &arr[2] {
        Cbor::Bytes(got) if got.len() != digest.len() => "pair-value",
        Cbor::Bytes(got) if got.as_slice() != digest => "pair-digest",
        Cbor::Bytes(_) => "",
        _ => "pair-value",
    }
}

fn verify_extract(
    evidence: Option<&Value>,
    policy: Option<&Value>,
    named: &HashMap<String, HybridPair>,
    content_type: &str,
    rail: bool,
) -> HybridResult {
    let pins = match resolve_full(policy, named) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(obj) = evidence.and_then(Value::as_object) else {
        return fail("pq-suite-mismatch", "wrapper-type");
    };
    if obj
        .keys()
        .any(|k| !matches!(k.as_str(), "body" | "signature" | "publicKeyPem" | "pqCoseHex"))
    {
        return fail("pq-suite-mismatch", "wrapper-members");
    }
    if !obj.contains_key("pqCoseHex") || !obj.contains_key("signature") {
        return fail("pq-signature-missing", "legacy-object");
    }
    let Some(pq_hex) = obj.get("pqCoseHex").and_then(Value::as_str) else {
        return fail("pq-signature-bad", "pq-hex-type");
    };
    if pq_hex.is_empty() {
        return fail("pq-signature-missing", "pq-absent");
    }
    if utf16_len(pq_hex) > HEX_MAX {
        return fail("pq-signature-bad", "pq-hex-too-long");
    }
    let Some(signature) = obj.get("signature").and_then(Value::as_str) else {
        return fail("classic-signature-bad", "classic-signature-type");
    };
    let Some(carried_pem) = obj.get("publicKeyPem").and_then(Value::as_str) else {
        return fail("issuer-key-mismatch", "carried-key");
    };
    let Some((_, carried)) = ed25519_key(carried_pem) else {
        return fail("issuer-key-mismatch", "carried-key");
    };
    let body = obj.get("body").unwrap_or(&Value::Null);
    let shape = if rail {
        rail_shape(body).to_string()
    } else {
        effect_shape(body)
    };
    if !shape.is_empty() {
        return fail("pq-suite-mismatch", &shape);
    }
    let payload_text = match jcs(body) {
        Ok(v) => v,
        Err(e) => return fail("pq-suite-mismatch", e),
    };
    let Some(anchored) = anchored(body, signature, &carried) else {
        return fail("pq-suite-mismatch", "anchored-octets");
    };
    let payload = payload_text.into_bytes();
    let Some(classic_sig) = decode_b64(signature) else {
        return fail("classic-signature-bad", "classic-signature-length");
    };
    let pq_raw = match take_hex(pq_hex, "pq-hex-too-long") {
        Ok(v) => v,
        Err(d) => return fail("pq-signature-bad", d),
    };
    let pq = match parse_sign1(&pq_raw) {
        Ok(v) => v,
        Err(e) => return fail("pq-signature-bad", e),
    };
    let problem = extract_profile(&pq.header, &pq.payload, &payload, &anchored, content_type);
    if !problem.is_empty() {
        return fail("pq-suite-mismatch", problem);
    }
    let Some(pq_kid) = bytes_at(&pq.header, 4) else {
        return fail("pq-suite-mismatch", "cose-protected-header");
    };
    let chosen = pins
        .iter()
        .find(|pin| kid_of(&pin.ed) == kid_of(&carried) && kid_of(&pin.pq) == pq_kid);
    let Some(chosen) = chosen else {
        return fail("issuer-key-mismatch", "kid");
    };
    if chosen.ed != carried {
        return fail("issuer-key-mismatch", "kid");
    }
    if pq.signature.len() != PQ_SIG {
        return fail("pq-signature-bad", "pq-signature-length");
    }
    if classic_sig.len() != 64 {
        return fail("classic-signature-bad", "classic-signature-length");
    }
    if !ed_verify(&chosen.ed, &payload, &classic_sig) {
        return fail("classic-signature-bad", "classic-verify");
    }
    if !pq_verify(
        &chosen.pq,
        &sig_structure(&pq.protected, &pq.payload),
        &pq.signature,
    ) {
        return fail("pq-signature-bad", "pq-verify");
    }
    ok()
}

fn extract_profile(
    header: &Cbor,
    pq_payload: &[u8],
    payload: &[u8],
    anchored: &[u8],
    content_type: &str,
) -> &'static str {
    let Cbor::Map(pairs) = header else {
        return "protected-label";
    };
    let mut saw = false;
    for (key, _) in pairs {
        match key {
            Cbor::Int(n) if *n == 1 || *n == 3 || *n == 4 => {}
            Cbor::Text(t) if t == PAIR => saw = true,
            _ => return "protected-label",
        }
    }
    if !saw {
        return "pair-missing";
    }
    if int_at(header, 1) != Some(-50) {
        return "pq-alg";
    }
    if text_at(header, 3) != Some(content_type) {
        return "content-type";
    }
    if pq_payload != payload {
        return "payload";
    }
    pair_problem(header, &Sha384::digest(anchored))
}

fn rail_shape(body: &Value) -> &'static str {
    let Some(rec) = body.as_object() else {
        return "missing-extract-body";
    };
    for field in [
        "accountId",
        "railId",
        "windowStartMs",
        "windowEndMs",
        "settlements",
    ] {
        if !rec.contains_key(field) {
            return missing_extract(field);
        }
    }
    if rec.get("accountId").and_then(Value::as_str).is_none() {
        return "missing-extract-accountId";
    }
    if rec.get("railId").and_then(Value::as_str).is_none() {
        return "missing-extract-railId";
    }
    if !rec.get("windowStartMs").is_some_and(Value::is_number) {
        return "missing-extract-windowStartMs";
    }
    let Some(start) = rec.get("windowStartMs").and_then(safe_i64) else {
        return "malformed-extract-windowStartMs";
    };
    if !rec.get("windowEndMs").is_some_and(Value::is_number) {
        return "missing-extract-windowEndMs";
    }
    let Some(end) = rec.get("windowEndMs").and_then(safe_i64) else {
        return "malformed-extract-windowEndMs";
    };
    if end <= start {
        return "malformed-extract-window";
    }
    let Some(rows) = rec.get("settlements").and_then(Value::as_array) else {
        return "missing-extract-settlements";
    };
    for row in rows {
        let Some(s) = row.as_object() else {
            return "renamed-settlement-ref";
        };
        for field in ["ref", "amount", "currency", "timestampMs"] {
            if !s.contains_key(field) {
                return renamed_settlement(field);
            }
        }
        if s.get("ref").and_then(Value::as_str).is_none() {
            return "renamed-settlement-ref";
        }
        let Some(amount) = s.get("amount").and_then(Value::as_str) else {
            return "renamed-settlement-amount";
        };
        if !amount_ok(amount) {
            return "renamed-settlement-amount";
        }
        if s.get("currency").and_then(Value::as_str).is_none() {
            return "renamed-settlement-currency";
        }
        if !s.get("timestampMs").is_some_and(Value::is_number) {
            return "renamed-settlement-timestampMs";
        }
        if s.get("timestampMs").and_then(safe_i64).is_none() {
            return "malformed-settlement-timestampMs";
        }
        if s.contains_key("beneficiary") && s.get("beneficiary").and_then(Value::as_str).is_none() {
            return "malformed-settlement-beneficiary";
        }
    }
    if rec.contains_key("clockSkewMs") {
        match rec.get("clockSkewMs").and_then(safe_i64) {
            Some(n) if n >= 0 => {}
            _ => return "malformed-extract-clockSkewMs",
        }
    }
    ""
}

fn effect_shape(body: &Value) -> String {
    let Some(rec) = body.as_object() else {
        return "missing-extract-body".into();
    };
    let extra = unknown_effect(
        rec,
        &[
            "deciderId",
            "channelId",
            "windowStartMs",
            "windowEndMs",
            "effects",
        ],
    );
    if !extra.is_empty() {
        return extra;
    }
    for field in [
        "deciderId",
        "channelId",
        "windowStartMs",
        "windowEndMs",
        "effects",
    ] {
        if !rec.contains_key(field) {
            return format!("missing-extract-{field}");
        }
    }
    if rec
        .get("deciderId")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return "missing-extract-deciderId".into();
    }
    if rec
        .get("channelId")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return "missing-extract-channelId".into();
    }
    let Some(start) = rec.get("windowStartMs").and_then(safe_i64) else {
        return "malformed-extract-windowStartMs".into();
    };
    let Some(end) = rec.get("windowEndMs").and_then(safe_i64) else {
        return "malformed-extract-windowEndMs".into();
    };
    if end <= start {
        return "malformed-extract-window".into();
    }
    let Some(rows) = rec.get("effects").and_then(Value::as_array) else {
        return "missing-extract-effects".into();
    };
    for row in rows {
        let Some(s) = row.as_object() else {
            return "renamed-effect-ref".into();
        };
        let extra = unknown_effect(s, &["ref", "effectHash", "effectClass", "timestampMs", "actor"]);
        if !extra.is_empty() {
            return extra;
        }
        for field in ["ref", "effectHash", "effectClass", "timestampMs"] {
            if !s.contains_key(field) {
                return format!("renamed-effect-{field}");
            }
        }
        if s.get("ref").and_then(Value::as_str).is_none_or(str::is_empty) {
            return "empty-effect-ref".into();
        }
        if !s.get("effectHash").and_then(Value::as_str).is_some_and(is_hash) {
            return "malformed-effect-hash".into();
        }
        if s.get("effectClass")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return "renamed-effect-effectClass".into();
        }
        let Some(ts) = s.get("timestampMs").and_then(safe_i64) else {
            return "malformed-effect-timestampMs".into();
        };
        if s.contains_key("actor") && s.get("actor").and_then(Value::as_str).is_none() {
            return "malformed-effect-actor".into();
        }
        if ts < start || ts >= end {
            return "effect-outside-window".into();
        }
    }
    String::new()
}

fn array_index(key: &str) -> Option<u64> {
    let bytes = key.as_bytes();
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return None;
    }
    if bytes.iter().any(|b| !b.is_ascii_digit()) {
        return None;
    }
    let n = key.parse::<u64>().ok()?;
    (n < 4_294_967_295).then_some(n)
}

/// The first unknown member is the one `Object.keys` names. Integer indices in
/// `[0, 2^32-2]` come first, in ascending numeric order. Other keys keep
/// document order, which `serde_json` preserves when `preserve_order` is on.
fn unknown_effect(rec: &Map<String, Value>, allowed: &[&str]) -> String {
    let mut indices: Vec<&str> = Vec::new();
    let mut rest: Vec<&str> = Vec::new();
    for key in rec.keys() {
        if allowed.contains(&key.as_str()) {
            continue;
        }
        if array_index(key).is_some() {
            indices.push(key.as_str());
        } else {
            rest.push(key.as_str());
        }
    }
    if !indices.is_empty() {
        indices.sort_by_key(|key| array_index(key).unwrap_or(0));
        return format!("unknown-effect-field-{}", indices[0]);
    }
    if let Some(key) = rest.first() {
        return format!("unknown-effect-field-{key}");
    }
    String::new()
}

fn missing_extract(field: &str) -> &'static str {
    match field {
        "accountId" => "missing-extract-accountId",
        "railId" => "missing-extract-railId",
        "windowStartMs" => "missing-extract-windowStartMs",
        "windowEndMs" => "missing-extract-windowEndMs",
        "settlements" => "missing-extract-settlements",
        _ => "missing-extract-body",
    }
}

fn renamed_settlement(field: &str) -> &'static str {
    match field {
        "ref" => "renamed-settlement-ref",
        "amount" => "renamed-settlement-amount",
        "currency" => "renamed-settlement-currency",
        "timestampMs" => "renamed-settlement-timestampMs",
        _ => "renamed-settlement-ref",
    }
}

fn verify_wrapped(
    evidence: Option<&Value>,
    policy: Option<&Value>,
    named: &HashMap<String, HybridPair>,
    content_type: &str,
    allowed: &[&str],
    claims: ClaimsFn,
) -> HybridResult {
    let pins = match resolve_full(policy, named) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(obj) = evidence else {
        return fail("pq-suite-mismatch", "wrapper-type");
    };
    let Some(map) = obj.as_object() else {
        return fail("pq-suite-mismatch", "wrapper-type");
    };
    if map.contains_key("hybrid")
        && let Some(inner) = map.get("receipt").and_then(Value::as_object)
        && inner.keys().any(|k| !allowed.contains(&k.as_str()))
    {
        return fail("pq-suite-mismatch", "wrapper-members");
    }
    verify_envelope(obj, &pins, content_type, Some(claims)).result
}

fn manifest_claims(payload: &[u8], _nested: &Value) -> Option<HybridResult> {
    if manifest_payload(payload) {
        None
    } else {
        Some(fail("pq-suite-mismatch", "claims"))
    }
}

fn manifest_payload(payload: &[u8]) -> bool {
    let Ok(Cbor::Map(pairs)) = decode(payload) else {
        return false;
    };
    let map = Cbor::Map(pairs);
    for label in [-70201, -70202, -70203, -70204, -70205] {
        if text_at(&map, label).is_none() {
            return false;
        }
    }
    let Some(exp) = int_at(&map, -70206) else {
        return false;
    };
    if !(0..=MAX_SAFE).contains(&exp) {
        return false;
    }
    match map.get_int(-70207) {
        Some(Cbor::Null | Cbor::Text(_)) => {}
        _ => return false,
    }
    match map.get_int(-70208) {
        None | Some(Cbor::Text(_)) => true,
        Some(_) => false,
    }
}

fn decision_claims(payload: &[u8], nested: &Value) -> Option<HybridResult> {
    let Some(signed) = decision_from(payload) else {
        return Some(fail("pq-suite-mismatch", "claims"));
    };
    let Some(presented) = nested.get("claims").and_then(Value::as_object) else {
        return Some(fail("pq-suite-mismatch", "claims"));
    };
    if presented.len() != DECISION_NAMES.len() {
        return Some(fail("pq-suite-mismatch", "claims"));
    }
    for name in DECISION_NAMES {
        let Some(got) = presented.get(*name) else {
            return Some(fail("pq-suite-mismatch", "claims"));
        };
        if !same_json(signed.get(*name).unwrap_or(&Value::Null), got) {
            return Some(fail("pq-suite-mismatch", "claims"));
        }
    }
    None
}

fn decision_from(payload: &[u8]) -> Option<Map<String, Value>> {
    let Cbor::Map(pairs) = decode(payload).ok()? else {
        return None;
    };
    let map = Cbor::Map(pairs);
    let mut out = Map::new();
    let texts = [
        ("decider", -70501),
        ("subject", -70502),
        ("requestHash", -70503),
        ("policyHash", -70504),
        ("reasonCode", -70507),
        ("nonce", -70511),
    ];
    for (name, label) in texts {
        out.insert(name.into(), Value::String(text_at(&map, label)?.to_string()));
    }
    for (name, label) in [
        ("inputsHash", -70505),
        ("ref", -70508),
        ("effectHash", -70509),
        ("prevRecordHash", -70512),
        ("effectClass", -70513),
    ] {
        out.insert(name.into(), cbor_text_or_null(&map, label)?);
    }
    let decision = text_at(&map, -70506)?;
    if decision != "allow" && decision != "deny" && decision != "defer" {
        return None;
    }
    out.insert("decision".into(), Value::String(decision.into()));
    let ts = int_at(&map, -70510)?;
    if !(0..=MAX_SAFE).contains(&ts) {
        return None;
    }
    out.insert("timestampMs".into(), Value::from(ts));
    if !is_hash(out.get("requestHash")?.as_str()?) || !is_hash(out.get("policyHash")?.as_str()?) {
        return None;
    }
    for name in ["inputsHash", "effectHash", "prevRecordHash"] {
        if let Some(s) = out.get(name).and_then(Value::as_str)
            && !is_hash(s)
        {
            return None;
        }
    }
    if decision == "allow" {
        let ref_ok = out
            .get("ref")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        let class_ok = out
            .get("effectClass")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if !ref_ok || out.get("effectHash").is_some_and(Value::is_null) || !class_ok {
            return None;
        }
    } else if !out.get("effectHash").is_some_and(Value::is_null) {
        return None;
    }
    Some(out)
}

fn cbor_text_or_null(map: &Cbor, label: i64) -> Option<Value> {
    match map.get_int(label)? {
        Cbor::Null => Some(Value::Null),
        Cbor::Text(s) => Some(Value::String(s.clone())),
        _ => None,
    }
}

fn same_json(signed: &Value, presented: &Value) -> bool {
    match signed {
        Value::Null => presented.is_null(),
        Value::String(s) => presented.as_str() == Some(s),
        Value::Number(_) => safe_i64(signed).is_some() && safe_i64(signed) == safe_i64(presented),
        Value::Bool(b) => presented.as_bool() == Some(*b),
        _ => false,
    }
}

fn verify_sibling(
    evidence: Option<&Value>,
    policy: Option<&Value>,
    named: &HashMap<String, HybridPair>,
    inclusion: bool,
    content_type: &str,
) -> HybridResult {
    let pins = match resolve_full(policy, named) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(obj) = evidence.and_then(Value::as_object) else {
        return fail("pq-suite-mismatch", "wrapper-type");
    };
    let members_list: &[&str] = if inclusion {
        &[
            "statementHash",
            "index",
            "treeHead",
            "issuerPublicKeyPem",
            "coseHex",
            "alg",
            "treeSize",
            "witnessPqCoseHex",
        ]
    } else {
        &["encoding", "coseHex", "counterCoseHex", "counterPqCoseHex"]
    };
    let policy_member = if inclusion { "witnessPolicy" } else { "payeePolicy" };
    let mut members = Map::new();
    for (key, value) in obj {
        if TRUST.contains(&key.as_str()) || key == policy_member {
            return fail("pq-suite-mismatch", "wrapper-members");
        }
        if members_list.contains(&key.as_str()) {
            members.insert(key.clone(), value.clone());
        }
    }
    if !inclusion
        && let Some(s) = members.get("coseHex").and_then(Value::as_str)
        && utf16_len(s) > HEX_MAX
    {
        return fail("pq-suite-mismatch", "classic-hex-too-long");
    }
    let classic_name = if inclusion { "coseHex" } else { "counterCoseHex" };
    let pq_name = if inclusion {
        "witnessPqCoseHex"
    } else {
        "counterPqCoseHex"
    };
    let Some(classic_hex) = members
        .get(classic_name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return fail("pq-suite-mismatch", "classic-hex-absent");
    };
    let Some(pq_node) = members.get(pq_name) else {
        return fail("pq-signature-missing", "legacy-object");
    };
    let pq_hex = match pq_node {
        Value::String(s) if s.is_empty() => return fail("pq-signature-missing", "pq-absent"),
        Value::String(s) => s.as_str(),
        _ => return fail("pq-signature-bad", "pq-hex-type"),
    };
    let mut receipt = Map::new();
    receipt.insert("coseHex".into(), Value::String(classic_hex.into()));
    let mut wrapper = Map::new();
    wrapper.insert("hybrid".into(), Value::from(1));
    wrapper.insert("receipt".into(), Value::Object(receipt));
    wrapper.insert("pqCoseHex".into(), Value::String(pq_hex.into()));
    let verdict = verify_envelope(&Value::Object(wrapper), &pins, content_type, None);
    if !verdict.result.ok {
        return verdict.result;
    }
    let pin = verdict.pin.unwrap();
    let classic_ok = if inclusion {
        inclusion_classic(&members, &pin)
    } else {
        counter_classic(&members, &pin)
    };
    if classic_ok {
        ok()
    } else {
        fail("classic-signature-bad", "classic-record")
    }
}

fn inclusion_classic(members: &Map<String, Value>, pin: &FullPin) -> bool {
    let Some(carried_pem) = members.get("issuerPublicKeyPem").and_then(Value::as_str) else {
        return false;
    };
    if members.contains_key("alg") && members.get("alg").and_then(Value::as_str) != Some(RFC9162) {
        return false;
    }
    let Some((_, carried)) = ed25519_key(carried_pem) else {
        return false;
    };
    if carried != pin.ed {
        return false;
    }
    let Some(cose_hex) = members.get("coseHex").and_then(Value::as_str) else {
        return false;
    };
    let Ok(raw) = take_hex(cose_hex, "classic-hex-too-long") else {
        return false;
    };
    let Ok(msg) = parse_sign1(&raw) else {
        return false;
    };
    if !ed_verify(
        &pin.ed,
        &sig_structure(&msg.protected, &msg.payload),
        &msg.signature,
    ) || text_at(&msg.header, 3) != Some(INCLUSION)
    {
        return false;
    }
    let Ok(decoded) = decode(&msg.payload) else {
        return false;
    };
    let Cbor::Map(pairs) = &decoded else {
        return false;
    };
    let (Some(statement), Some(index), Some(head)) =
        (text_at(&decoded, 1), int_at(&decoded, 2), text_at(&decoded, 3))
    else {
        return false;
    };
    if index < 0 || !is_hash(statement) || !is_hash(head) {
        return false;
    }
    if members.get("statementHash").and_then(Value::as_str) != Some(statement)
        || members.get("index").and_then(safe_i64) != Some(index)
        || members.get("treeHead").and_then(Value::as_str) != Some(head)
    {
        return false;
    }
    let n = pairs.len();
    if n == 3 {
        return decoded.get_int(4).is_none()
            && decoded.get_int(5).is_none()
            && !members.contains_key("alg")
            && !members.contains_key("treeSize");
    }
    if n != 5 {
        return false;
    }
    let (Some(size), Some(alg)) = (int_at(&decoded, 4), text_at(&decoded, 5)) else {
        return false;
    };
    (1..=0xffff_ffff).contains(&size)
        && alg == RFC9162
        && members.get("alg").and_then(Value::as_str) == Some(RFC9162)
        && members.get("treeSize").and_then(safe_i64) == Some(size)
}

fn counter_classic(members: &Map<String, Value>, pin: &FullPin) -> bool {
    if members.get("encoding").and_then(Value::as_str) != Some("cose") {
        return false;
    }
    let (Some(counter_hex), Some(cose_hex)) = (
        members.get("counterCoseHex").and_then(Value::as_str),
        members.get("coseHex").and_then(Value::as_str),
    ) else {
        return false;
    };
    if counter_hex.is_empty() || cose_hex.is_empty() {
        return false;
    }
    let Ok(raw) = take_hex(counter_hex, "classic-hex-too-long") else {
        return false;
    };
    let Ok(msg) = parse_sign1(&raw) else {
        return false;
    };
    if !ed_verify(
        &pin.ed,
        &sig_structure(&msg.protected, &msg.payload),
        &msg.signature,
    ) || text_at(&msg.header, 3) != Some(COUNTER)
    {
        return false;
    }
    let Ok(decoded) = decode(&msg.payload) else {
        return false;
    };
    let Some(bound) = bytes_at(&decoded, -70401) else {
        return false;
    };
    take_hex(cose_hex, "classic-hex-too-long").is_ok_and(|issuer| issuer == bound)
}

fn prepare_classic(evidence: &Value) -> HybridResult {
    let Some(receipt) = evidence.get("receipt").and_then(Value::as_object) else {
        return ok();
    };
    for (key, value) in receipt {
        if key != "claims" && key != "coseHex" && key != "publicKeyPem" && key != "signature" {
            return blank("dispute-shape");
        }
        if (key == "publicKeyPem" || key == "signature") && !value.is_string() {
            return blank("dispute-shape");
        }
    }
    ok()
}

fn verify_opening(opening: &Value, groups: &[Vec<FullPin>], held: &[String]) -> HybridResult {
    let prepared = prepare_classic(opening);
    if !prepared.ok {
        return prepared;
    }
    let verdict = under_roots(opening, groups, OPENING);
    if !verdict.result.ok {
        return verdict.result;
    }
    finish_opening(opening, verdict.pin.as_ref().unwrap(), held).2
}

fn under_roots(evidence: &Value, groups: &[Vec<FullPin>], content_type: &str) -> Env {
    let mut last = fail("issuer-key-mismatch", "kid");
    for group in groups {
        let verdict = verify_envelope(evidence, group, content_type, None);
        if verdict.result.ok {
            return verdict;
        }
        if verdict.result.code != "issuer-key-mismatch" || verdict.result.detail != "kid" {
            return verdict;
        }
        last = verdict.result;
    }
    Env {
        result: last,
        pin: None,
    }
}

fn finish_opening(
    opening: &Value,
    pin: &FullPin,
    held: &[String],
) -> (Option<OpeningClaims>, Vec<u8>, HybridResult) {
    let Some(cose_hex) = opening
        .get("receipt")
        .and_then(|r| r.get("coseHex"))
        .and_then(Value::as_str)
    else {
        return (None, Vec::new(), blank("dispute-shape"));
    };
    if !opening.get("receipt").is_some_and(Value::is_object) {
        return (None, Vec::new(), blank("dispute-shape"));
    }
    let (msg, raw) = match read_cose(cose_hex, OPENING) {
        Ok(v) => v,
        Err(code) => return (None, Vec::new(), blank(code)),
    };
    let signed = match opening_payload(&msg.payload) {
        Ok(v) => v,
        Err(code) => return (None, Vec::new(), blank(code)),
    };
    let claims = opening
        .get("receipt")
        .and_then(|r| r.get("claims"))
        .unwrap_or(&Value::Null);
    match normalize_opening(claims, true) {
        Ok(presented) if presented == signed => {}
        _ => return (None, Vec::new(), blank("dispute-shape")),
    }
    let Some(thumb) = thumb(&pin.ed_pem) else {
        return (None, Vec::new(), blank("opener-mismatch"));
    };
    if thumb != signed.opener {
        return (None, Vec::new(), blank("opener-mismatch"));
    }
    if signed.hashes.iter().any(|item| !held.iter().any(|h| h == item)) {
        return (None, Vec::new(), blank("receipt-unheld"));
    }
    (Some(signed), raw, ok())
}

fn read_cose(cose_hex: &str, content_type: &str) -> Result<(Sign1, Vec<u8>), &'static str> {
    if utf16_len(cose_hex) > HEX_MAX {
        return Err("cbor-too-large");
    }
    let raw = take_hex(cose_hex, "cbor-too-large")?;
    let msg = parse_sign1(&raw)?;
    if text_at(&msg.header, 3) != Some(content_type) {
        return Err("dispute-shape");
    }
    Ok((msg, raw))
}

fn verify_retention(statement: &Value, disclosure: &Value, pins: &[FullPin]) -> HybridResult {
    let prepared = prepare_classic(statement);
    if !prepared.ok {
        return prepared;
    }
    let verdict = verify_envelope(statement, pins, RETENTION, None);
    if !verdict.result.ok {
        return verdict.result;
    }
    let Some(cose_hex) = disclosure_cose(disclosure) else {
        return blank("dispute-shape");
    };
    let (body, digest) = match read_disclosure(cose_hex) {
        Ok(v) => v,
        Err(code) => return blank(code),
    };
    retention_against(statement, verdict.pin.as_ref().unwrap(), &body, &digest)
}

fn disclosure_cose(disclosure: &Value) -> Option<&str> {
    disclosure
        .get("receipt")
        .filter(|v| v.is_object())?
        .get("coseHex")?
        .as_str()
}

fn read_disclosure(cose_hex: &str) -> Result<(DisclosureClaims, String), &'static str> {
    let (msg, raw) = read_cose(cose_hex, DISCLOSURE)?;
    let body = disclosure_payload(&msg.payload, false).map_err(|_| "dispute-shape")?;
    Ok((body, hex::encode(Sha256::digest(raw))))
}

fn retention_against(
    statement: &Value,
    pin: &FullPin,
    disclosed: &DisclosureClaims,
    digest: &str,
) -> HybridResult {
    let Some(cose_hex) = statement
        .get("receipt")
        .filter(|v| v.is_object())
        .and_then(|r| r.get("coseHex"))
        .and_then(Value::as_str)
    else {
        return blank("dispute-shape");
    };
    let (msg, _) = match read_cose(cose_hex, RETENTION) {
        Ok(v) => v,
        Err(code) => return blank(code),
    };
    let decoded = match retention_payload(&msg.payload) {
        Ok(v) => v,
        Err(code) => return blank(code),
    };
    let claims = statement
        .get("receipt")
        .and_then(|r| r.get("claims"))
        .unwrap_or(&Value::Null);
    match normalize_retention(claims, true) {
        Ok(presented) if presented == decoded => {}
        _ => return blank("dispute-shape"),
    }
    if decoded.id != disclosed.id {
        return blank("retention-dispute-mismatch");
    }
    let Some(thumb) = thumb(&pin.ed_pem) else {
        return blank("retention-thumbprint-mismatch");
    };
    if decoded.thumb != disclosed.recipient || thumb != decoded.thumb {
        return blank("retention-thumbprint-mismatch");
    }
    if !is_hash(&decoded.digest) || !is_hash(digest) || decoded.digest != digest {
        return blank("retention-record-hash");
    }
    if decoded.until > disclosed.until {
        return blank("retention-until-exceeded");
    }
    let mut names = HashSet::new();
    for (_, row_names) in &disclosed.rows {
        names.extend(row_names.iter().cloned());
    }
    if decoded.names.iter().any(|name| !names.contains(name)) {
        return blank("retention-claim-undisclosed");
    }
    ok()
}

fn verify_dispute(evidence: &Value, caller: &Value, named: &HashMap<String, HybridPair>) -> Report {
    let call = caller.as_object();
    let (groups, arbiter) = match resolve_roots(call.and_then(|m| m.get("roots")), named) {
        Ok(v) => v,
        Err(_) => return refused("hybrid-policy-invalid"),
    };
    let policy = match resolve_full(call.and_then(|m| m.get("policy")), named) {
        Ok(v) => v,
        Err(_) => return refused("hybrid-policy-invalid"),
    };
    if let Some(obj) = evidence.as_object()
        && ["pins", "roots", "policy", "recipientPolicy"]
            .iter()
            .any(|k| obj.contains_key(*k))
    {
        return refused("dispute-trust-not-input");
    }
    let Some(held) = strings(call.and_then(|m| m.get("heldReceiptHashes"))) else {
        return refused("dispute-shape");
    };
    let Some(ev) = evidence.as_object() else {
        return refused("dispute-shape");
    };
    let (Some(opening), Some(disclosure)) = (
        ev.get("opening").filter(|v| v.is_object()),
        ev.get("disclosure").filter(|v| v.is_object()),
    ) else {
        return refused("dispute-shape");
    };
    let (disclosed, opened) =
        match verify_disclosure_hybrid(disclosure, opening, &policy, &groups, &arbiter, &held) {
            Ok(v) => v,
            Err(code) => return refused(code),
        };
    let Some(retention) = ev.get("retention") else {
        return unstated();
    };
    if retention.is_null() {
        return unstated();
    }
    if !call.is_some_and(|m| m.get("recipientPolicy").is_some_and(|v| !v.is_null())) {
        return refused("retention-signature");
    }
    let recipient = match resolve_full(call.and_then(|m| m.get("recipientPolicy")), named) {
        Ok(v) => v,
        Err(_) => return refused("retention-signature"),
    };
    if !retention.is_object() {
        return refused("dispute-shape");
    }
    let stated = stated_hybrid(retention, disclosure, &recipient, &disclosed);
    if !stated.ok && stated.code == "issuer-key-mismatch" {
        return refused("retention-signature");
    }
    retention_report(&opened, &stated)
}

fn verify_disclosure_hybrid(
    record: &Value,
    opening: &Value,
    policy: &[FullPin],
    groups: &[Vec<FullPin>],
    arbiter: &[String],
    held: &[String],
) -> Result<(DisclosureClaims, OpeningClaims), &'static str> {
    let verdict = verify_envelope(record, policy, DISCLOSURE, Some(disclosure_claims));
    if !verdict.result.ok {
        return Err(verdict.result.code);
    }
    let cose_hex = disclosure_cose(record).ok_or("dispute-shape")?;
    let (msg, _) = read_cose(cose_hex, DISCLOSURE)?;
    let signed = disclosure_payload(&msg.payload, false)?;
    let prepared = prepare_classic(opening);
    if !prepared.ok {
        return Err(prepared.code);
    }
    let open_verdict = under_roots(opening, groups, OPENING);
    if !open_verdict.result.ok {
        return Err(open_verdict.result.code);
    }
    let (opened, raw, done) = finish_opening(opening, open_verdict.pin.as_ref().unwrap(), held);
    if !done.ok {
        return Err(done.code);
    }
    let opened = opened.ok_or("dispute-shape")?;
    if !is_hash(&signed.opening_hash) || signed.opening_hash != hex::encode(Sha256::digest(&raw)) {
        return Err("opening-unverified");
    }
    let refusal = bind(&signed, &opened, &allowed(&opened, arbiter), held);
    if !refusal.is_empty() {
        return Err(refusal);
    }
    Ok((signed, opened))
}

fn disclosure_claims(payload: &[u8], nested: &Value) -> Option<HybridResult> {
    if nested.get("encoding").and_then(Value::as_str) != Some("cose") {
        return Some(fail("pq-suite-mismatch", "encoding"));
    }
    if !nested.get("claims").is_some_and(Value::is_object) {
        return Some(fail("pq-suite-mismatch", "claims"));
    }
    let Ok(signed) = disclosure_payload(payload, true) else {
        return Some(fail("pq-suite-mismatch", "claims"));
    };
    let Some(claims) = nested.get("claims") else {
        return Some(fail("pq-suite-mismatch", "claims"));
    };
    match normalize_disclosure(claims, true, true) {
        Ok(got) if got == signed => None,
        _ => Some(fail("pq-suite-mismatch", "claims")),
    }
}

fn bind(
    signed: &DisclosureClaims,
    opened: &OpeningClaims,
    allowed_set: &HashSet<String>,
    held: &[String],
) -> &'static str {
    if signed.id != opened.id {
        return "dispute-id-mismatch";
    }
    if !allowed_set.contains(&signed.recipient) {
        return "recipient-not-party";
    }
    let mut requested: HashMap<&str, &[String]> = HashMap::new();
    for (hash, names) in &opened.rows {
        requested.insert(hash.as_str(), names.as_slice());
    }
    let open_hashes: HashSet<&str> = opened.hashes.iter().map(String::as_str).collect();
    let held_set: HashSet<&str> = held.iter().map(String::as_str).collect();
    for (hash, names) in &signed.rows {
        if !open_hashes.contains(hash.as_str()) || !held_set.contains(hash.as_str()) {
            return "receipt-unheld";
        }
        let row = requested.get(hash.as_str()).copied().unwrap_or(&[]);
        for name in names {
            if claim_refusal(name, row, &opened.checks).is_some() {
                return claim_refusal(name, row, &opened.checks).unwrap();
            }
        }
    }
    ""
}

struct Stated {
    ok: bool,
    code: &'static str,
    body: Option<RetentionClaims>,
}

fn stated_hybrid(
    statement: &Value,
    disclosure: &Value,
    pins: &[FullPin],
    disclosed: &DisclosureClaims,
) -> Stated {
    let prepared = prepare_classic(statement);
    if !prepared.ok {
        return Stated {
            ok: false,
            code: prepared.code,
            body: None,
        };
    }
    let verdict = verify_envelope(statement, pins, RETENTION, None);
    if !verdict.result.ok {
        return Stated {
            ok: false,
            code: verdict.result.code,
            body: None,
        };
    }
    let Some(cose_hex) = disclosure_cose(disclosure) else {
        return Stated {
            ok: false,
            code: "dispute-shape",
            body: None,
        };
    };
    let (decoded_disclosure, digest) = match read_disclosure(cose_hex) {
        Ok(v) => v,
        Err(code) => {
            return Stated {
                ok: false,
                code,
                body: None,
            };
        }
    };
    if decoded_disclosure != *disclosed {
        return Stated {
            ok: false,
            code: "dispute-shape",
            body: None,
        };
    }
    let result = retention_against(statement, verdict.pin.as_ref().unwrap(), disclosed, &digest);
    let body = statement
        .get("receipt")
        .and_then(|r| r.get("coseHex"))
        .and_then(Value::as_str)
        .and_then(|cose| read_cose(cose, RETENTION).ok())
        .and_then(|(msg, _)| retention_payload(&msg.payload).ok());
    if result.ok {
        return Stated {
            ok: true,
            code: "",
            body,
        };
    }
    if BOUND.contains(&result.code) {
        return Stated {
            ok: false,
            code: result.code,
            body,
        };
    }
    Stated {
        ok: false,
        code: result.code,
        body: None,
    }
}

fn retention_report(opened: &OpeningClaims, stated: &Stated) -> Report {
    if !stated.ok && (!BOUND.contains(&stated.code) || stated.body.is_none()) {
        return refused(stated.code);
    }
    let Some(body) = &stated.body else {
        return refused("dispute-shape");
    };
    let readable_names: HashSet<String> = readable(&opened.checks).into_iter().collect();
    let findings: Vec<String> = body
        .names
        .iter()
        .filter(|name| !readable_names.contains(*name))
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
    let open_checks: HashSet<&str> = opened.checks.iter().map(String::as_str).collect();
    for check in &body.checks {
        if !open_checks.contains(check.as_str()) {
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

fn refused(code: &str) -> Report {
    Report {
        ok: false,
        guarantee: "conditional".into(),
        refused: Some(code.to_string()),
        findings: Vec::new(),
        warnings: Vec::new(),
    }
}

fn unstated() -> Report {
    Report {
        ok: true,
        guarantee: "conditional".into(),
        refused: None,
        findings: Vec::new(),
        warnings: vec!["recipient-retention-unstated".into()],
    }
}

fn verify_holder(evidence: &Value, pins: &[FullPin], aud: &str) -> HybridResult {
    let Some(receipt) = evidence.get("receipt").and_then(Value::as_object) else {
        return fail("pq-suite-mismatch", "presented-object");
    };
    let holder = receipt.get("holderPqCoseHex");
    let holder_present = holder.is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
    if holder_present {
        let Some(text) = holder.and_then(Value::as_str) else {
            return fail("pq-signature-bad", "pq-hex-type");
        };
        if utf16_len(text) > HEX_MAX {
            return fail("pq-signature-bad", "pq-hex-too-long");
        }
    }
    let verdict = verify_envelope(evidence, pins, BLINDED, Some(blinded_claims));
    if !verdict.result.ok {
        return verdict.result;
    }
    let Some(cose_hex) = receipt.get("coseHex").and_then(Value::as_str) else {
        return fail("pq-suite-mismatch", "classic-hex");
    };
    let raw = match take_hex(cose_hex, "classic-hex-too-long") {
        Ok(v) => v,
        Err(_) => return fail("pq-suite-mismatch", "classic-hex"),
    };
    if classify(&raw).0 != "presentation" {
        return fail("pq-suite-mismatch", "missing-kbt");
    }
    if aud.is_empty() {
        return fail("pq-suite-mismatch", "kbt-aud");
    }
    let payload = match verify_presentation(&raw, aud, pins) {
        Ok(v) => v,
        Err(code) => return fail("pq-suite-mismatch", code),
    };
    if loose_get(&payload, &Loose::Int(-71101)).is_none() {
        return fail("pq-signature-missing", "legacy-object");
    }
    let Some(raw_key) = holder_raw(loose_get(&payload, &Loose::Int(-71101)).unwrap()) else {
        return fail("pq-suite-mismatch", "holder-key");
    };
    verify_holder_half(&raw, if holder_present { holder } else { None }, &raw_key)
}

fn blinded_claims(payload: &[u8], _nested: &Value) -> Option<HybridResult> {
    let Ok(decoded) = decode_loose(payload) else {
        return Some(fail("pq-suite-mismatch", "payload"));
    };
    let Loose::Map(_) = &decoded else {
        return Some(fail("pq-suite-mismatch", "payload"));
    };
    if !matches!(loose_get(&decoded, &Loose::Int(8)), Some(Loose::Map(_))) {
        return Some(fail("pq-suite-mismatch", "cnf"));
    }
    if !matches!(loose_get(&decoded, &Loose::Int(1)), Some(Loose::Text(_)))
        || !matches!(loose_get(&decoded, &Loose::Int(2)), Some(Loose::Text(_)))
    {
        return Some(fail("pq-suite-mismatch", "iss"));
    }
    None
}

fn holder_raw(value: &Loose) -> Option<Vec<u8>> {
    let Loose::Map(pairs) = value else {
        return None;
    };
    if pairs.len() != 1 {
        return None;
    }
    let Loose::Map(key) = loose_get(value, &Loose::Int(1))? else {
        return None;
    };
    if key.len() != 3 {
        return None;
    }
    let key_map = Loose::Map(key.clone());
    if loose_get(&key_map, &Loose::Int(1)) != Some(&Loose::Int(7))
        || loose_get(&key_map, &Loose::Int(3)) != Some(&Loose::Int(-50))
    {
        return None;
    }
    let Loose::Bytes(raw) = loose_get(&key_map, &Loose::Int(-1))? else {
        return None;
    };
    if raw.len() != 2592 {
        return None;
    }
    let mut der = MLDSA87_SPKI_PREFIX.to_vec();
    der.extend_from_slice(raw);
    SubjectPublicKeyInfoRef::from_der(&der)
        .ok()
        .and_then(|spki| VerifyingKey::<MlDsa87>::try_from(spki).ok())?;
    Some(raw.clone())
}

fn verify_holder_half(kbt: &[u8], hex_value: Option<&Value>, raw_key: &[u8]) -> HybridResult {
    let Some(hex_value) = hex_value else {
        return fail("pq-signature-missing", "pq-absent");
    };
    if hex_value.is_null() || hex_value.as_str() == Some("") {
        return fail("pq-signature-missing", "pq-absent");
    }
    let Some(text) = hex_value.as_str() else {
        return fail("pq-signature-bad", "pq-hex-type");
    };
    if utf16_len(text) > HEX_MAX {
        return fail("pq-signature-bad", "pq-hex-too-long");
    }
    let (classic, _) = match parse_open(kbt) {
        Ok(v) => v,
        Err(e) => return fail("pq-suite-mismatch", e),
    };
    let pq_raw = match take_hex(text, "pq-hex-too-long") {
        Ok(v) => v,
        Err(d) => return fail("pq-signature-bad", d),
    };
    let pq = match parse_sign1(&pq_raw) {
        Ok(v) => v,
        Err(e) => return fail("pq-signature-bad", e),
    };
    let problem = profile_problem(
        &classic.header,
        &pq.header,
        &classic.payload,
        &pq.payload,
        kbt,
        KBT,
        true,
    );
    if !problem.is_empty() {
        return fail("pq-suite-mismatch", problem);
    }
    let mut der = MLDSA87_SPKI_PREFIX.to_vec();
    der.extend_from_slice(raw_key);
    let Some(kid) = bytes_at(&pq.header, 4) else {
        return fail("issuer-key-mismatch", "kid");
    };
    if kid != kid_of(&der) {
        return fail("issuer-key-mismatch", "kid");
    }
    if pq.signature.len() != PQ_SIG {
        return fail("pq-signature-bad", "pq-signature-length");
    }
    if !pq_verify(&der, &sig_structure(&pq.protected, &pq.payload), &pq.signature) {
        return fail("pq-signature-bad", "pq-verify");
    }
    ok()
}

/// The issuer check shared by both sealed plaintext forms. A profile fault is
/// `pq-suite-mismatch`. Key lookup and the two signatures keep their codes.
pub(crate) fn verify_issued_halves(
    issued: &[u8],
    pq: &Sign1,
    ed: &[u8],
    pq_der: &[u8],
) -> Result<(), &'static str> {
    let issued_msg = parse_sign1(issued).map_err(|_| "disclosure-encoding")?;
    let problem = profile_problem(
        &issued_msg.header,
        &pq.header,
        &issued_msg.payload,
        &pq.payload,
        issued,
        BLINDED,
        false,
    );
    if !problem.is_empty() {
        return Err("pq-suite-mismatch");
    }
    let pin = FullPin {
        ed: ed.to_vec(),
        pq: pq_der.to_vec(),
        ed_pem: String::new(),
    };
    if let Err(verdict) = find_full(&issued_msg.header, &pq.header, std::slice::from_ref(&pin)) {
        return Err(verdict.code);
    }
    let verdict = verify_halves(&issued_msg, pq, &pin);
    if verdict.ok { Ok(()) } else { Err(verdict.code) }
}

/// Whether the issued payload names claim -71101. An unreadable payload does not.
pub(crate) fn issued_names_holder_key(issued: &[u8]) -> bool {
    let Ok(msg) = parse_sign1(issued) else {
        return false;
    };
    let Ok(claims) = decode_loose(&msg.payload) else {
        return false;
    };
    matches!(claims, Loose::Map(_)) && loose_get(&claims, &Loose::Int(-71101)).is_some()
}

/// The ML-DSA-87 raw key claim -71101 names. Missing, unreadable and a bad
/// confirmation each keep the code `holder_raw`'s caller uses.
pub(crate) fn holder_key_from_issued(issued: &[u8]) -> Result<Vec<u8>, &'static str> {
    let msg = parse_sign1(issued).map_err(|_| "disclosure-encoding")?;
    let claims = decode_loose(&msg.payload).map_err(|_| "disclosure-encoding")?;
    let Loose::Map(_) = &claims else {
        return Err("disclosure-encoding");
    };
    let Some(confirmation) = loose_get(&claims, &Loose::Int(-71101)) else {
        return Err("pq-signature-missing");
    };
    holder_raw(confirmation).ok_or("pq-suite-mismatch")
}

/// The holder half under the raw ML-DSA-87 key, as `verify_holder_half` checks it.
pub(crate) fn check_holder_half(
    presentation: &[u8],
    holder: &[u8],
    raw_key: &[u8],
) -> Result<(), &'static str> {
    let hex = Value::String(hex::encode(holder));
    let verdict = verify_holder_half(presentation, Some(&hex), raw_key);
    if verdict.ok { Ok(()) } else { Err(verdict.code) }
}

/// `profile_problem` for an issued SD-CWT and a PQ half that is itself a COSE_Sign1.
#[cfg(test)]
pub(crate) fn blinded_profile_detail(issued: &[u8], pq_half: &[u8]) -> Result<&'static str, &'static str> {
    let issued_msg = parse_sign1(issued)?;
    let pq = parse_sign1(pq_half)?;
    Ok(profile_problem(
        &issued_msg.header,
        &pq.header,
        &issued_msg.payload,
        &pq.payload,
        issued,
        BLINDED,
        false,
    ))
}

/// `profile_problem` when the PQ half's protected header is not yet a COSE_Sign1.
#[cfg(test)]
pub(crate) fn blinded_header_problem(
    issued: &[u8],
    pq_protected: &[u8],
    pq_payload: &[u8],
) -> Result<&'static str, &'static str> {
    let issued_msg = parse_sign1(issued)?;
    let header = decode(pq_protected).map_err(|_| "cose-protected-header")?;
    if !matches!(header, Cbor::Map(_)) {
        return Err("cose-protected-header");
    }
    Ok(profile_problem(
        &issued_msg.header,
        &header,
        &issued_msg.payload,
        pq_payload,
        issued,
        BLINDED,
        false,
    ))
}

#[cfg(test)]
pub(crate) fn ed_signature_ok(der: &[u8], protected: &[u8], payload: &[u8], sig: &[u8]) -> bool {
    ed_verify(der, &sig_structure(protected, payload), sig)
}

#[cfg(test)]
pub(crate) fn pq_signature_ok(der: &[u8], protected: &[u8], payload: &[u8], sig: &[u8]) -> bool {
    pq_verify(der, &sig_structure(protected, payload), sig)
}

fn verify_presentation(presentation: &[u8], aud: &str, pins: &[FullPin]) -> Result<Loose, &'static str> {
    if classify(presentation).0 != "presentation" {
        return Err("missing-kbt");
    }
    let (outer, _) = parse_open(presentation).map_err(|_| "missing-kbt")?;
    let Some(Cbor::Array(arr)) = outer.header.get_int(13) else {
        return Err("missing-kbt");
    };
    if arr.len() != 4 {
        return Err("missing-kbt");
    }
    let (Cbor::Bytes(protected), Cbor::Map(_), Cbor::Bytes(payload_bytes), Cbor::Bytes(sig)) =
        (&arr[0], &arr[1], &arr[2], &arr[3])
    else {
        return Err("missing-kbt");
    };
    let Some(issued) = reissued(protected, payload_bytes, sig) else {
        return Err("missing-kbt");
    };
    let Some(pin) = pins
        .iter()
        .find(|candidate| cose_ed(&issued, &candidate.ed, BLINDED))
    else {
        return Err("issuer-signature");
    };
    let payload = decode_loose(payload_bytes).map_err(|_| "issuer-signature")?;
    let inner = decode(protected).map_err(|_| "issuer-signature")?;
    if int_at(&inner, 16) != Some(293)
        || int_at(&inner, 170) != Some(-16)
        || text_at(&inner, 3) != Some(BLINDED)
    {
        return Err("issuer-signature");
    }
    let Some(Loose::Text(_)) = loose_get(&payload, &Loose::Int(2)) else {
        return Err("issuer-signature");
    };
    if !issuer_bound(&payload, &pin.ed) {
        return Err("issuer-signature");
    }
    if !audience_admits(
        loose_get(&payload, &Loose::Int(3)),
        loose_has(&payload, &Loose::Int(3)),
        aud,
    ) {
        return Err("kbt-aud");
    }
    let kbt = decode_loose(&outer.payload).map_err(|_| "kbt-claims")?;
    if loose_has(&kbt, &Loose::Int(1)) || loose_has(&kbt, &Loose::Int(2)) {
        return Err("kbt-claims");
    }
    if loose_get(&kbt, &Loose::Int(3)) != Some(&Loose::Text(aud.into())) {
        return Err("kbt-aud");
    }
    let has_iat = loose_has(&kbt, &Loose::Int(6));
    let has_cti = loose_has(&kbt, &Loose::Int(7));
    if has_iat == has_cti {
        return Err("kbt-time");
    }
    if has_iat && !uint_loose(loose_get(&kbt, &Loose::Int(6))) {
        return Err("kbt-time");
    }
    if has_cti && !matches!(loose_get(&kbt, &Loose::Int(7)), Some(Loose::Bytes(_))) {
        return Err("kbt-time");
    }
    let Some(holder_der) = bound_holder(&payload) else {
        return Err("kbt-cnf");
    };
    if !cose_ed_open(presentation, &holder_der, KBT) {
        return Err("kbt-cnf");
    }
    let Some(Loose::Array(list)) = loose_get(&payload, &Loose::Simple(59)).cloned() else {
        return Err("issuer-signature");
    };
    for item in &list {
        let Loose::Bytes(b) = item else {
            return Err("issuer-signature");
        };
        if b.len() != 32 {
            return Err("issuer-signature");
        }
    }
    let mut revealed: HashMap<i64, Loose> = HashMap::new();
    let unprot = cbor_to_loose(&arr[1]);
    if loose_has(&unprot, &Loose::Int(17)) {
        let Some(Loose::Array(items)) = loose_get(&unprot, &Loose::Int(17)) else {
            return Err("sd-claims-empty");
        };
        if items.is_empty() {
            return Err("sd-claims-empty");
        }
        let mut seen_digest = HashSet::new();
        let mut seen_key = HashSet::new();
        for item in items {
            let Loose::Bytes(inner_bytes) = item else {
                return Err("disclosure-digest-mismatch");
            };
            let Some(encoded) = encode(&Cbor::Bytes(inner_bytes.clone())) else {
                return Err("disclosure-digest-mismatch");
            };
            let sum = Sha256::digest(&encoded);
            if !seen_digest.insert(hex::encode(sum)) {
                return Err("duplicate-disclosure");
            }
            let decoded_item = decode_loose(inner_bytes).map_err(|_| "disclosure-digest-mismatch")?;
            let Loose::Array(parts) = &decoded_item else {
                return Err("disclosure-digest-mismatch");
            };
            if parts.is_empty() {
                return Err("disclosure-digest-mismatch");
            }
            let Loose::Bytes(salt) = &parts[0] else {
                return Err("disclosure-digest-mismatch");
            };
            if salt.len() != 16 {
                return Err("disclosure-digest-mismatch");
            }
            if parts.len() == 1 {
                if !digest_listed(&list, &sum) {
                    return Err("disclosure-digest-mismatch");
                }
                continue;
            }
            if parts.len() != 3 {
                return Err("disclosure-digest-mismatch");
            }
            let Loose::Int(label) = parts[2] else {
                return Err("disclosure-digest-mismatch");
            };
            if !redactable(label) || loose_has(&payload, &Loose::Int(label)) {
                return Err(if loose_has(&payload, &Loose::Int(label)) {
                    "disclosure-structural"
                } else {
                    "disclosure-digest-mismatch"
                });
            }
            if !seen_key.insert(label) {
                return Err("duplicate-disclosure");
            }
            if !digest_listed(&list, &sum) {
                return Err("disclosure-digest-mismatch");
            }
            revealed.insert(label, parts[1].clone());
        }
    }
    let policy = loose_text_or_null(&payload, -70005).ok_or("issuer-signature")?;
    let manifest = loose_text_or_null(&payload, -70006).ok_or("issuer-signature")?;
    let nonce = loose_text_or_null(&payload, -70010).ok_or("issuer-signature")?;
    let prev = loose_text_or_null(&payload, -70011).ok_or("issuer-signature")?;
    let outcome = loose_text_or_null(&payload, -70012).ok_or("issuer-signature")?;
    let Some(Loose::Bool(flag)) = loose_get(&payload, &Loose::Int(-70007)) else {
        return Err("issuer-signature");
    };
    if !uint_loose(loose_get(&payload, &Loose::Int(-70009))) {
        return Err("issuer-signature");
    }
    let policy_text = policy.as_deref().unwrap_or("");
    let nonce_text = nonce.as_deref().unwrap_or("");
    let outcome_text = outcome.as_deref().unwrap_or("");
    if policy_text.is_empty()
        || nonce_text.is_empty()
        || (outcome_text != "settled" && outcome_text != "aborted")
    {
        return Err("issuer-signature");
    }
    let mut amount = None;
    let mut x402_nil = false;
    let mut x402_set = false;
    for label in [-70001, -70002, -70003, -70004, -70008] {
        let disclosed = revealed.contains_key(&label);
        if !disclosed && !loose_has(&payload, &Loose::Int(label)) {
            continue;
        }
        let value = if disclosed {
            revealed.get(&label).unwrap()
        } else {
            loose_get(&payload, &Loose::Int(label)).unwrap()
        };
        if label == -70008 {
            match value {
                Loose::Null => x402_nil = true,
                Loose::Text(_) => {}
                _ => return Err("disclosure-digest-mismatch"),
            }
            x402_set = true;
            continue;
        }
        let Loose::Text(text) = value else {
            return Err("disclosure-digest-mismatch");
        };
        if label == -70003 {
            amount = Some(text.clone());
        }
    }
    if nonce_text.len() < 16 || *flag != manifest.is_none() || !is_hash(policy_text) {
        return Err("issuer-signature");
    }
    if manifest.as_deref().is_some_and(|s| !is_hash(s)) || prev.as_deref().is_some_and(|s| !is_hash(s)) {
        return Err("issuer-signature");
    }
    if amount.as_deref().is_some_and(|s| !amount_ok(s)) {
        return Err("issuer-signature");
    }
    if outcome_text == "settled" && x402_set && x402_nil {
        return Err("issuer-signature");
    }
    Ok(payload)
}

fn parse_open(octets: &[u8]) -> Result<(Sign1, Cbor), &'static str> {
    let arr = match decode(octets)? {
        Cbor::Array(a) if a.len() == 4 => a,
        Cbor::Array(_) => return Err("cose-sign1-length"),
        _ => return Err("cose-sign1-length"),
    };
    let (protected, payload, signature) = match (&arr[0], &arr[2], &arr[3]) {
        (Cbor::Bytes(p), Cbor::Bytes(l), Cbor::Bytes(s)) => (p.clone(), l.clone(), s.clone()),
        _ => return Err("cose-sign1-types"),
    };
    let unprot = match &arr[1] {
        Cbor::Map(_) => arr[1].clone(),
        _ => return Err("cose-sign1-types"),
    };
    let header = decode(&protected)?;
    if !matches!(header, Cbor::Map(_)) {
        return Err("cose-protected-header");
    }
    Ok((
        Sign1 {
            protected,
            header,
            payload,
            signature,
        },
        unprot,
    ))
}

fn reissued(protected: &[u8], payload: &[u8], sig: &[u8]) -> Option<Vec<u8>> {
    let p = encode(&Cbor::Bytes(protected.to_vec()))?;
    let body = encode(&Cbor::Bytes(payload.to_vec()))?;
    let s = encode(&Cbor::Bytes(sig.to_vec()))?;
    let mut out = vec![0x84];
    out.extend(p);
    out.push(0xa0);
    out.extend(body);
    out.extend(s);
    Some(out)
}

fn classify(octets: &[u8]) -> (&'static str, Option<Vec<u8>>) {
    let Ok((msg, unprot)) = parse_open(octets) else {
        return ("other", None);
    };
    let typ = int_at(&msg.header, 16);
    let cty = text_at(&msg.header, 3);
    if typ == Some(294) && cty == Some(KBT) {
        let Some(Cbor::Array(arr)) = msg.header.get_int(13) else {
            return ("other", None);
        };
        if arr.len() != 4 {
            return ("other", None);
        }
        let (Cbor::Bytes(b0), Cbor::Bytes(b2), Cbor::Bytes(b3)) = (&arr[0], &arr[2], &arr[3]) else {
            return ("other", None);
        };
        return ("presentation", reissued(b0, b2, b3));
    }
    if typ == Some(293) || cty == Some(BLINDED) {
        if matches!(unprot, Cbor::Map(ref pairs) if pairs.is_empty()) {
            return ("issued", Some(octets.to_vec()));
        }
        return ("issued", reissued(&msg.protected, &msg.payload, &msg.signature));
    }
    ("other", None)
}

fn cose_ed(octets: &[u8], der: &[u8], content_type: &str) -> bool {
    let Ok(msg) = parse_sign1(octets) else {
        return false;
    };
    text_at(&msg.header, 3) == Some(content_type)
        && int_at(&msg.header, 1) == Some(-19)
        && ed_verify(der, &sig_structure(&msg.protected, &msg.payload), &msg.signature)
}

fn cose_ed_open(octets: &[u8], der: &[u8], content_type: &str) -> bool {
    let Ok((msg, _)) = parse_open(octets) else {
        return false;
    };
    text_at(&msg.header, 3) == Some(content_type)
        && int_at(&msg.header, 1) == Some(-19)
        && ed_verify(der, &sig_structure(&msg.protected, &msg.payload), &msg.signature)
}

fn issuer_bound(payload: &Loose, der: &[u8]) -> bool {
    loose_get(payload, &Loose::Int(1)) == Some(&Loose::Text(identity("cedulon:issuer:", der)))
}

fn bound_holder(payload: &Loose) -> Option<Vec<u8>> {
    let Loose::Text(sub) = loose_get(payload, &Loose::Int(2))? else {
        return None;
    };
    let cnf = loose_get(payload, &Loose::Int(8))?;
    let der = cose_key_der(loose_get(cnf, &Loose::Int(1))?)?;
    if sub == &identity("cedulon:holder:", &der) {
        Some(der)
    } else {
        None
    }
}

fn cose_key_der(key: &Loose) -> Option<Vec<u8>> {
    if loose_get(key, &Loose::Int(1)) != Some(&Loose::Int(1))
        || loose_get(key, &Loose::Int(-1)) != Some(&Loose::Int(6))
    {
        return None;
    }
    let Loose::Bytes(raw) = loose_get(key, &Loose::Int(-2))? else {
        return None;
    };
    if raw.len() != 32 {
        return None;
    }
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(raw);
    canonical_ed(&der).then_some(der)
}

fn audience_admits(value: Option<&Loose>, present: bool, expected: &str) -> bool {
    if !present {
        return true;
    }
    match value {
        Some(Loose::Text(s)) => s == expected,
        Some(Loose::Array(list)) => {
            let mut found = false;
            for item in list {
                let Loose::Text(s) = item else {
                    return false;
                };
                if s == expected {
                    found = true;
                }
            }
            found
        }
        _ => false,
    }
}

fn digest_listed(list: &[Loose], hash: &[u8]) -> bool {
    list.iter()
        .any(|item| matches!(item, Loose::Bytes(b) if b.as_slice() == hash))
}

fn redactable(label: i64) -> bool {
    matches!(label, -70001 | -70002 | -70003 | -70004 | -70008)
}

fn uint_loose(value: Option<&Loose>) -> bool {
    matches!(value, Some(Loose::Int(n)) if *n >= 0 && *n <= MAX_SAFE)
}

fn identity(prefix: &str, der: &[u8]) -> String {
    format!("{prefix}{}", hex::encode(Sha256::digest(der)))
}

fn loose_text_or_null(map: &Loose, label: i64) -> Option<Option<String>> {
    match loose_get(map, &Loose::Int(label))? {
        Loose::Null => Some(None),
        Loose::Text(s) => Some(Some(s.clone())),
        _ => None,
    }
}

fn take_hex(s: &str, too_long: &'static str) -> Result<Vec<u8>, &'static str> {
    if utf16_len(s) > HEX_MAX {
        return Err(too_long);
    }
    if !utf16_len(s).is_multiple_of(2) {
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

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn safe_i64(v: &Value) -> Option<i64> {
    let n = v.as_i64()?;
    (-MAX_SAFE..=MAX_SAFE).contains(&n).then_some(n)
}

fn amount_ok(s: &str) -> bool {
    s == "0" || (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    Base64::decode_vec(s)
        .ok()
        .or_else(|| Base64Unpadded::decode_vec(s).ok())
}

fn anchored(body: &Value, signature: &str, der: &[u8]) -> Option<Vec<u8>> {
    let sig = decode_b64(signature)?;
    let mut node = Map::new();
    node.insert("body".into(), body.clone());
    node.insert("signature".into(), Value::String(Base64::encode_string(&sig)));
    node.insert("spki".into(), Value::String(Base64::encode_string(der)));
    Some(jcs(&Value::Object(node)).ok()?.into_bytes())
}

fn jcs(v: &Value) -> Result<String, &'static str> {
    match v {
        Value::Null => Ok("null".into()),
        Value::Bool(true) => Ok("true".into()),
        Value::Bool(false) => Ok("false".into()),
        Value::String(s) => Ok(jcs_string(s)),
        Value::Number(_) => {
            let n = safe_i64(v).ok_or("non-finite-number")?;
            Ok(n.to_string())
        }
        Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&jcs(item)?);
            }
            out.push(']');
            Ok(out)
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let mut out = String::from("{");
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&jcs_string(key));
                out.push(':');
                out.push_str(&jcs(&map[*key])?);
            }
            out.push('}');
            Ok(out)
        }
    }
}

fn jcs_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn strings(v: Option<&Value>) -> Option<Vec<String>> {
    v?.as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_string))
        .collect()
}

fn int_at(map: &Cbor, label: i64) -> Option<i64> {
    match map.get_int(label) {
        Some(Cbor::Int(n)) => Some(*n),
        _ => None,
    }
}

fn text_at(map: &Cbor, label: i64) -> Option<&str> {
    match map.get_int(label) {
        Some(Cbor::Text(s)) => Some(s),
        _ => None,
    }
}

fn bytes_at(map: &Cbor, label: i64) -> Option<&[u8]> {
    match map.get_int(label) {
        Some(Cbor::Bytes(b)) => Some(b),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Loose {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Loose>),
    Map(Vec<(Loose, Loose)>),
    Bool(bool),
    Null,
    Simple(u8),
}

fn loose_get<'a>(map: &'a Loose, key: &Loose) -> Option<&'a Loose> {
    match map {
        Loose::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn loose_has(map: &Loose, key: &Loose) -> bool {
    loose_get(map, key).is_some()
}

fn cbor_to_loose(v: &Cbor) -> Loose {
    match v {
        Cbor::Int(n) => Loose::Int(*n),
        Cbor::Bytes(b) => Loose::Bytes(b.clone()),
        Cbor::Text(s) => Loose::Text(s.clone()),
        Cbor::Array(items) => Loose::Array(items.iter().map(cbor_to_loose).collect()),
        Cbor::Map(pairs) => Loose::Map(cbor_map_to_loose(pairs)),
        Cbor::Bool(b) => Loose::Bool(*b),
        Cbor::Null => Loose::Null,
    }
}

fn cbor_map_to_loose(pairs: &[(Cbor, Cbor)]) -> Vec<(Loose, Loose)> {
    pairs
        .iter()
        .map(|(k, v)| (cbor_to_loose(k), cbor_to_loose(v)))
        .collect()
}

fn decode_loose(data: &[u8]) -> Result<Loose, &'static str> {
    if data.len() > 65536 {
        return Err("cbor-too-large");
    }
    let (v, end) = item_loose(data, 0, 0)?;
    if end != data.len() {
        return Err("cbor-trailing");
    }
    Ok(v)
}

fn argument_loose(data: &[u8], pos: usize, info: u8) -> Result<(u64, usize), &'static str> {
    if info < 24 {
        return Ok((info as u64, pos));
    }
    if info >= 28 {
        return Err("cbor-indefinite");
    }
    let width = match info {
        24 => 1,
        25 => 2,
        26 => 4,
        _ => 8,
    };
    if pos + width > data.len() {
        return Err("cbor-eof");
    }
    let v = data[pos..pos + width]
        .iter()
        .fold(0u64, |acc, b| acc << 8 | *b as u64);
    let floor = match info {
        24 => 24u64,
        25 => 0x100,
        26 => 0x10000,
        _ => 0x1_0000_0000,
    };
    if v < floor {
        return Err("cbor-non-deterministic");
    }
    Ok((v, pos + width))
}

fn item_loose(data: &[u8], pos: usize, depth: usize) -> Result<(Loose, usize), &'static str> {
    if depth > 16 {
        return Err("cbor-too-deep");
    }
    if pos >= data.len() {
        return Err("cbor-eof");
    }
    let head = data[pos];
    let (major, info) = (head >> 5, head & 0x1f);
    let pos = pos + 1;
    if major == 7 {
        return match info {
            20 => Ok((Loose::Bool(false), pos)),
            21 => Ok((Loose::Bool(true), pos)),
            22 => Ok((Loose::Null, pos)),
            24 => {
                if pos >= data.len() {
                    return Err("cbor-eof");
                }
                let v = data[pos];
                if v < 32 {
                    return Err("cbor-non-deterministic");
                }
                Ok((Loose::Simple(v), pos + 1))
            }
            _ => Err("cbor-unsupported"),
        };
    }
    if major == 6 {
        return Err("cbor-unsupported");
    }
    let (arg, mut pos) = argument_loose(data, pos, info)?;
    match major {
        0 => {
            if arg > (1u64 << 53) - 1 {
                return Err("cbor-too-large");
            }
            Ok((Loose::Int(arg as i64), pos))
        }
        1 => {
            if arg >= (1u64 << 53) - 1 {
                return Err("cbor-too-large");
            }
            Ok((Loose::Int(-1 - arg as i64), pos))
        }
        2 | 3 => {
            if arg > 16384 {
                return Err("cbor-too-large");
            }
            let n = arg as usize;
            if pos + n > data.len() {
                return Err("cbor-eof");
            }
            let raw = data[pos..pos + n].to_vec();
            pos += n;
            if major == 2 {
                Ok((Loose::Bytes(raw), pos))
            } else {
                match String::from_utf8(raw) {
                    Ok(s) => Ok((Loose::Text(s), pos)),
                    Err(_) => Err("cbor-invalid-text"),
                }
            }
        }
        4 => {
            if arg > 4096 {
                return Err("cbor-too-large");
            }
            let mut out = Vec::new();
            for _ in 0..arg {
                let (v, next) = item_loose(data, pos, depth + 1)?;
                pos = next;
                out.push(v);
            }
            Ok((Loose::Array(out), pos))
        }
        _ => {
            if arg > 4096 {
                return Err("cbor-too-large");
            }
            let mut out = Vec::new();
            let mut previous: Option<Vec<u8>> = None;
            for _ in 0..arg {
                let start = pos;
                let (k, next) = item_loose(data, pos, depth + 1)?;
                pos = next;
                let encoded = data[start..pos].to_vec();
                if let Some(prev) = &previous {
                    match encoded.as_slice().cmp(prev.as_slice()) {
                        std::cmp::Ordering::Equal => return Err("cbor-duplicate-key"),
                        std::cmp::Ordering::Less => return Err("cbor-non-deterministic"),
                        std::cmp::Ordering::Greater => {}
                    }
                }
                previous = Some(encoded);
                let (v, next) = item_loose(data, pos, depth + 1)?;
                pos = next;
                out.push((k, v));
            }
            Ok((Loose::Map(out), pos))
        }
    }
}
