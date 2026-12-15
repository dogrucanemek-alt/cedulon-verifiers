//! Dispute openings, disclosure records and retention statements.
//!
//! The functions under test take a case's inputs only. This file reads
//! vectors/dispute-v1.json and compares. The 45 main results and the 12 opening
//! chain reports are 57 comparisons.

use cedulon_verify::cbor::{Cbor, decode};
use cedulon_verify::dispute::{
    Report, Verdict, check_claims, check_name, claim_refusal, verify_disclosure, verify_dispute,
    verify_opening,
};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};
use std::path::Path;
use std::sync::OnceLock;

const CTY: &[u8] = b"application/cedulon-disclosure-record";

fn load() -> &'static Value {
    static FILE: OnceLock<Value> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("vectors")
            .join("dispute-v1.json");
        serde_json::from_str(&std::fs::read_to_string(path).expect("dispute vectors")).expect("dispute JSON")
    })
}

fn cases() -> &'static Vec<Value> {
    load()["cases"].as_array().expect("cases")
}

fn by_id(id: &str) -> Value {
    cases()
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .expect(id)
        .clone()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .map(|item| item.as_str().unwrap_or("").to_string())
        .collect()
}

fn multiset(v: &Value) -> Vec<String> {
    let mut out = strings(v);
    out.sort();
    out
}

fn call_main(case: &Value) -> (Option<Verdict>, Option<Report>) {
    let pins = &case["pins"];
    let held = &case["heldReceiptHashes"];
    match case["kind"].as_str().unwrap() {
        "opening" => (Some(verify_opening(&case["opening"], pins, held)), None),
        "disclosure" => (
            Some(verify_disclosure(
                &case["disclosure"],
                &case["opening"],
                &case["policy"],
                pins,
                held,
            )),
            None,
        ),
        _ => {
            let retention = case.get("retention");
            (
                None,
                Some(verify_dispute(
                    &case["opening"],
                    &case["disclosure"],
                    pins,
                    held,
                    &case["policy"],
                    retention,
                )),
            )
        }
    }
}

fn replace_once(hay: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    assert_eq!(old.len(), new.len());
    assert_ne!(old, new);
    let found = hay.windows(old.len()).position(|w| w == old).expect("pattern");
    assert!(
        hay[found + 1..].windows(old.len()).all(|w| w != old),
        "pattern count"
    );
    let mut out = hay.to_vec();
    out[found..found + new.len()].copy_from_slice(new);
    out
}

fn put(node: &mut Value, key: &str, value: Value) {
    node.as_object_mut()
        .expect("object")
        .insert(key.to_string(), value);
}

fn disclosure_code(case: &Value) -> String {
    let result = verify_disclosure(
        &case["disclosure"],
        &case["opening"],
        &case["policy"],
        &case["pins"],
        &case["heldReceiptHashes"],
    );
    assert!(!result.ok);
    result.code.expect("code")
}

#[test]
fn dispute_file_has_45_cases_and_12_openings() {
    assert_eq!(cases().len(), 45);
    assert_eq!(cases().iter().filter(|c| c["kind"] == "opening").count(), 12);
}

#[test]
fn dispute_vectors_compare_57() {
    let mut compared = 0;
    let mut failures = Vec::new();
    for case in cases() {
        let id = case["id"].as_str().unwrap();
        let (verdict, report) = call_main(case);
        compared += 1;
        if let Some(result) = verdict
            && (result.ok != case["expected"]["ok"].as_bool().unwrap()
                || (!result.ok && result.code.as_deref() != case["expected"]["code"].as_str())
                || (result.ok && result.code.is_some()))
        {
            failures.push(format!("{id}: ok {} code {:?}", result.ok, result.code));
        }
        if let Some(result) = report {
            let expected = &case["expected"];
            let mut got_f = result.findings.clone();
            let mut got_w = result.warnings.clone();
            got_f.sort();
            got_w.sort();
            let refused = expected.get("refused").and_then(Value::as_str);
            if result.ok != expected["ok"].as_bool().unwrap()
                || result.guarantee != expected["guarantee"].as_str().unwrap()
                || result.refused.as_deref() != refused
                || got_f != multiset(&expected["findings"])
                || got_w != multiset(&expected["warnings"])
            {
                failures.push(format!(
                    "{id}: ok {} guarantee {} refused {:?} findings {:?} warnings {:?}",
                    result.ok, result.guarantee, result.refused, result.findings, result.warnings
                ));
            }
        }
        if case["kind"] == "opening" {
            let chain = &case["chain"];
            let report = verify_dispute(
                &case["opening"],
                &chain["disclosure"],
                &case["pins"],
                &case["heldReceiptHashes"],
                &chain["policy"],
                None,
            );
            compared += 1;
            let expected = &chain["report"];
            let mut got_f = report.findings.clone();
            let mut got_w = report.warnings.clone();
            got_f.sort();
            got_w.sort();
            if report.ok != expected["ok"].as_bool().unwrap()
                || report.guarantee != expected["guarantee"].as_str().unwrap()
                || report.refused.as_deref() != expected.get("refused").and_then(Value::as_str)
                || got_f != multiset(&expected["findings"])
                || got_w != multiset(&expected["warnings"])
            {
                failures.push(format!("{id} chain: refused {:?}", report.refused));
            }
        }
    }
    assert_eq!(compared, 57, "comparisons");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn expected_claims() -> Vec<(&'static str, &'static [&'static str])> {
    vec![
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
    ]
}

#[test]
fn control_table() {
    let got = check_claims();
    let want = expected_claims();
    assert_eq!(got.len(), 39);
    assert_eq!(want.len(), 39);
    for (name, claims) in &want {
        let row = got
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(row.1, *claims, "{name}");
        assert_eq!(check_name(name), "ok");
    }
    for name in ["not-a-check", "__proto__", "constructor", "toString"] {
        assert_eq!(check_name(name), "unknown-check");
    }
    let req = |names: &[&str]| names.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    assert_eq!(
        claim_refusal("nonce", &req(&["nonce"]), &req(&["totals"])),
        Some("structural-claim")
    );
    assert_eq!(
        claim_refusal("amount", &req(&[]), &req(&["totals"])),
        Some("claim-not-requested")
    );
    assert_eq!(
        claim_refusal("payer", &req(&["payer"]), &req(&["totals"])),
        Some("claim-outside-check")
    );
    assert_eq!(
        claim_refusal("payer", &req(&["payer"]), &req(&["receipt-payload"])),
        None
    );
    assert_eq!(
        claim_refusal("amount", &req(&["amount"]), &req(&["totals"])),
        None
    );
    assert_eq!(
        claim_refusal("amount", &req(&["amount"]), &req(&["step-8-completeness"])),
        Some("claim-outside-check")
    );
    assert_eq!(
        claim_refusal(
            "x402PaymentRef",
            &req(&["x402PaymentRef"]),
            &req(&["step-8-completeness"])
        ),
        None
    );
    assert_eq!(
        claim_refusal("amount", &req(&["amount"]), &req(&["chain"])),
        Some("claim-outside-check")
    );
    for row in ["step-8-match", "repeated-ref", "boundary"] {
        assert_eq!(
            claim_refusal("currency", &req(&["currency"]), &req(&[row])),
            None,
            "{row}"
        );
        assert_eq!(
            claim_refusal(
                "amount",
                &req(&["amount", "currency", "x402PaymentRef"]),
                &req(&[row])
            ),
            None,
            "{row}"
        );
    }
    for row in ["ref-sieve", "duplicate-ref", "duplicate-nonce"] {
        assert_eq!(
            claim_refusal("x402PaymentRef", &req(&["x402PaymentRef"]), &req(&[row])),
            None,
            "{row}"
        );
    }
    for row in ["manifest-terms", "beneficiary", "countersign"] {
        assert_eq!(
            claim_refusal("payee", &req(&["payee"]), &req(&[row])),
            None,
            "{row}"
        );
    }
}

#[test]
fn both_signatures() {
    let mut classic = by_id("disclosure-accepted");
    let original = hex::decode(classic["disclosure"]["receipt"]["coseHex"].as_str().unwrap()).unwrap();
    let mut flipped = original.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let digest = Sha384::digest(&original);
    let rebound = Sha384::digest(&flipped);
    let pq = replace_once(
        &hex::decode(classic["disclosure"]["pqCoseHex"].as_str().unwrap()).unwrap(),
        &digest,
        &rebound,
    );
    put(
        &mut classic["disclosure"]["receipt"],
        "coseHex",
        Value::String(hex::encode(flipped)),
    );
    put(
        &mut classic["disclosure"],
        "pqCoseHex",
        Value::String(hex::encode(pq)),
    );
    let refused = verify_disclosure(
        &classic["disclosure"],
        &classic["opening"],
        &classic["policy"],
        &classic["pins"],
        &classic["heldReceiptHashes"],
    );
    assert!(!refused.ok && refused.code.as_deref() == Some("classic-signature-bad"));

    let mut post = by_id("disclosure-accepted");
    let mut pq_bytes = hex::decode(post["disclosure"]["pqCoseHex"].as_str().unwrap()).unwrap();
    let last = pq_bytes.len() - 1;
    pq_bytes[last] ^= 1;
    put(
        &mut post["disclosure"],
        "pqCoseHex",
        Value::String(hex::encode(pq_bytes)),
    );
    let refused = verify_disclosure(
        &post["disclosure"],
        &post["opening"],
        &post["policy"],
        &post["pins"],
        &post["heldReceiptHashes"],
    );
    assert!(!refused.ok && refused.code.as_deref() == Some("pq-signature-bad"));
}

#[test]
fn the_same_payload_under_both() {
    let mut case = by_id("disclosure-accepted");
    let raw = hex::decode(case["disclosure"]["pqCoseHex"].as_str().unwrap()).unwrap();
    let Cbor::Array(items) = decode(&raw).unwrap() else {
        panic!("sign1")
    };
    let Cbor::Bytes(payload) = &items[2] else {
        panic!("payload")
    };
    let mut changed = payload.clone();
    changed[0] ^= 1;
    put(
        &mut case["disclosure"],
        "pqCoseHex",
        Value::String(hex::encode(replace_once(&raw, payload, &changed))),
    );
    let result = verify_disclosure(
        &case["disclosure"],
        &case["opening"],
        &case["policy"],
        &case["pins"],
        &case["heldReceiptHashes"],
    );
    assert!(!result.ok && result.code.as_deref() == Some("pq-suite-mismatch"));
}

fn swap_content_type(hex_text: &str) -> String {
    let raw = hex::decode(hex_text).unwrap();
    let other = b"application/cedulon-disclosure-recorX";
    assert_eq!(other.len(), CTY.len());
    hex::encode(replace_once(&raw, CTY, other))
}

#[test]
fn disclosure_content_type() {
    let mut case = by_id("disclosure-accepted");
    let next = swap_content_type(case["disclosure"]["pqCoseHex"].as_str().unwrap());
    put(&mut case["disclosure"], "pqCoseHex", Value::String(next));
    assert_eq!(disclosure_code(&case), "pq-suite-mismatch");
}

#[test]
fn classic_content_type() {
    let mut case = by_id("disclosure-accepted");
    let next = swap_content_type(case["disclosure"]["receipt"]["coseHex"].as_str().unwrap());
    put(&mut case["disclosure"]["receipt"], "coseHex", Value::String(next));
    assert_eq!(disclosure_code(&case), "pq-suite-mismatch");
}

#[test]
fn claims_and_classic_content_type() {
    let mut case = by_id("disclosure-accepted");
    let next = swap_content_type(case["disclosure"]["receipt"]["coseHex"].as_str().unwrap());
    put(&mut case["disclosure"]["receipt"], "coseHex", Value::String(next));
    let id = case["disclosure"]["receipt"]["claims"]["disputeId"]
        .as_str()
        .unwrap()
        .to_string()
        + "x";
    put(
        &mut case["disclosure"]["receipt"]["claims"],
        "disputeId",
        Value::String(id),
    );
    assert_eq!(disclosure_code(&case), "pq-suite-mismatch");
}

#[test]
fn claim_and_pq_extra_digit() {
    let mut case = by_id("disclosure-accepted");
    let id = case["disclosure"]["receipt"]["claims"]["disputeId"]
        .as_str()
        .unwrap()
        .to_string()
        + "x";
    put(
        &mut case["disclosure"]["receipt"]["claims"],
        "disputeId",
        Value::String(id),
    );
    let pq = case["disclosure"]["pqCoseHex"].as_str().unwrap().to_string() + "0";
    put(&mut case["disclosure"], "pqCoseHex", Value::String(pq));
    assert_eq!(disclosure_code(&case), "pq-signature-bad");
}

#[test]
fn cedulon_pair() {
    let mut case = by_id("disclosure-accepted");
    let classic = hex::decode(case["disclosure"]["receipt"]["coseHex"].as_str().unwrap()).unwrap();
    let digest = Sha384::digest(&classic);
    let mut raw = hex::decode(case["disclosure"]["pqCoseHex"].as_str().unwrap()).unwrap();
    let found = raw
        .windows(digest.len())
        .position(|w| w == digest.as_slice())
        .unwrap();
    assert!(
        raw[found + 1..]
            .windows(digest.len())
            .all(|w| w != digest.as_slice())
    );
    raw[found] ^= 1;
    put(
        &mut case["disclosure"],
        "pqCoseHex",
        Value::String(hex::encode(raw)),
    );
    assert_eq!(disclosure_code(&case), "pq-suite-mismatch");
}

#[test]
fn configured_key_pair() {
    let mut case = by_id("disclosure-accepted");
    let other = by_id("unpinned-signer")["opening"]["publicKeyPem"]
        .as_str()
        .unwrap()
        .to_string();
    let mut pair = case["policy"]["receiptPairs"][0].clone();
    put(&mut pair, "ed25519Spki", Value::String(other));
    put(&mut case["policy"], "receiptPairs", Value::Array(vec![pair]));
    assert_eq!(disclosure_code(&case), "issuer-key-mismatch");
}

#[test]
fn absent_pq_cose_hex() {
    let mut case = by_id("disclosure-accepted");
    case["disclosure"].as_object_mut().unwrap().remove("pqCoseHex");
    assert_eq!(disclosure_code(&case), "dispute-shape");
}

#[test]
fn extra_member() {
    let mut case = by_id("dispute-accepted");
    put(
        &mut case["disclosure"],
        "displayName",
        Value::String("shown".into()),
    );
    let result = verify_disclosure(
        &case["disclosure"],
        &case["opening"],
        &case["policy"],
        &case["pins"],
        &case["heldReceiptHashes"],
    );
    assert!(!result.ok && result.code.as_deref() == Some("pq-suite-mismatch"));
    let report = verify_dispute(
        &case["opening"],
        &case["disclosure"],
        &case["pins"],
        &case["heldReceiptHashes"],
        &case["policy"],
        case.get("retention"),
    );
    assert!(!report.ok && report.refused.as_deref() == Some("pq-suite-mismatch"));
    assert_eq!(report.guarantee, "conditional");
    assert!(report.findings.is_empty() && report.warnings.is_empty());
}

#[test]
fn missing_member_and_extra_member() {
    let mut case = by_id("disclosure-accepted");
    case["disclosure"].as_object_mut().unwrap().remove("pqCoseHex");
    put(
        &mut case["disclosure"],
        "displayName",
        Value::String("shown".into()),
    );
    assert_eq!(disclosure_code(&case), "dispute-shape");
}

#[test]
fn wrapper_shape_before_extra_member() {
    type Edit = fn(&mut Value);
    let rows: [(&str, Edit, bool, &str); 7] = [
        (
            "hybrid 2 and an extra member",
            |r| put(r, "hybrid", Value::from(2)),
            true,
            "dispute-shape",
        ),
        (
            "pqCoseHex a number and an extra member",
            |r| put(r, "pqCoseHex", Value::from(7)),
            true,
            "dispute-shape",
        ),
        (
            "receipt without signature and an extra member",
            |r| {
                r["receipt"].as_object_mut().unwrap().remove("signature");
            },
            true,
            "dispute-shape",
        ),
        (
            "empty pqCoseHex",
            |r| put(r, "pqCoseHex", Value::String(String::new())),
            false,
            "pq-signature-missing",
        ),
        (
            "empty pqCoseHex and an extra member",
            |r| put(r, "pqCoseHex", Value::String(String::new())),
            true,
            "pq-suite-mismatch",
        ),
        (
            "claims an array and an extra member",
            |r| put(&mut r["receipt"], "claims", Value::Array(Vec::new())),
            true,
            "pq-suite-mismatch",
        ),
        (
            "claims an array",
            |r| put(&mut r["receipt"], "claims", Value::Array(Vec::new())),
            false,
            "pq-suite-mismatch",
        ),
    ];
    for (name, edit, extra, code) in rows {
        let mut case = by_id("disclosure-accepted");
        edit(&mut case["disclosure"]);
        if extra {
            put(
                &mut case["disclosure"],
                "displayName",
                Value::String("shown".into()),
            );
        }
        assert_eq!(disclosure_code(&case), code, "{name}");
    }
}

#[test]
fn record_hash_binding() {
    let bad = by_id("opening-unverified");
    let opening = verify_opening(&bad["opening"], &bad["pins"], &bad["heldReceiptHashes"]);
    assert!(opening.ok);
    let cose = hex::decode(bad["opening"]["coseHex"].as_str().unwrap()).unwrap();
    let digest = hex::encode(Sha256::digest(cose));
    assert_ne!(
        bad["disclosure"]["receipt"]["claims"]["openingHash"]
            .as_str()
            .unwrap(),
        digest
    );
    let result = verify_disclosure(
        &bad["disclosure"],
        &bad["opening"],
        &bad["policy"],
        &bad["pins"],
        &bad["heldReceiptHashes"],
    );
    assert!(!result.ok && result.code.as_deref() == Some("opening-unverified"));

    let good = by_id("dispute-accepted");
    let classic = hex::decode(good["disclosure"]["receipt"]["coseHex"].as_str().unwrap()).unwrap();
    assert_eq!(
        good["retention"]["claims"]["disclosureHash"].as_str().unwrap(),
        hex::encode(Sha256::digest(classic))
    );
    let hashed = by_id("retention-record-hash");
    let disclosed = verify_disclosure(
        &hashed["disclosure"],
        &hashed["opening"],
        &hashed["policy"],
        &hashed["pins"],
        &hashed["heldReceiptHashes"],
    );
    assert!(disclosed.ok, "{:?}", disclosed.code);
    let report = verify_dispute(
        &hashed["opening"],
        &hashed["disclosure"],
        &hashed["pins"],
        &hashed["heldReceiptHashes"],
        &hashed["policy"],
        hashed.get("retention"),
    );
    assert!(!report.ok && report.refused.as_deref() == Some("retention-record-hash"));
    assert_eq!(report.guarantee, "conditional");
    assert!(report.findings.is_empty() && report.warnings.is_empty());
}

#[test]
fn absent_retention_against_null() {
    let case = by_id("dispute-accepted");
    let absent = verify_dispute(
        &case["opening"],
        &case["disclosure"],
        &case["pins"],
        &case["heldReceiptHashes"],
        &case["policy"],
        None,
    );
    assert!(absent.ok && absent.guarantee == "conditional" && absent.refused.is_none());
    assert_eq!(absent.warnings, vec!["recipient-retention-unstated".to_string()]);
    let report = verify_dispute(
        &case["opening"],
        &case["disclosure"],
        &case["pins"],
        &case["heldReceiptHashes"],
        &case["policy"],
        Some(&Value::Null),
    );
    assert!(!report.ok && report.refused.as_deref() == Some("dispute-shape"));
    assert_eq!(report.guarantee, "conditional");
    assert!(report.findings.is_empty() && report.warnings.is_empty());
}

#[test]
fn recipient_claims_exceed_check() {
    let case = by_id("recipient-claims-exceed-check");
    let report = verify_dispute(
        &case["opening"],
        &case["disclosure"],
        &case["pins"],
        &case["heldReceiptHashes"],
        &case["policy"],
        case.get("retention"),
    );
    assert!(!report.ok && report.guarantee == "unconditional" && report.refused.is_none());
    let mut findings = report.findings.clone();
    findings.sort();
    assert_eq!(
        findings,
        vec![
            "recipient-claims-exceed-check".to_string(),
            "recipient-claims-exceed-check".to_string()
        ]
    );
    assert!(report.warnings.is_empty());
}

fn decoder_codes(cose_hex: &str, want: &str) {
    let mut opening = by_id("dispute-accepted");
    put(&mut opening["opening"], "coseHex", Value::String(cose_hex.into()));
    let opened = verify_opening(
        &opening["opening"],
        &opening["pins"],
        &opening["heldReceiptHashes"],
    );
    assert!(
        !opened.ok && opened.code.as_deref() == Some(want),
        "opening {cose_hex}: {:?}",
        opened.code
    );
    let mut chain = by_id("dispute-accepted");
    put(&mut chain["retention"], "coseHex", Value::String(cose_hex.into()));
    let report = verify_dispute(
        &chain["opening"],
        &chain["disclosure"],
        &chain["pins"],
        &chain["heldReceiptHashes"],
        &chain["policy"],
        chain.get("retention"),
    );
    assert!(
        !report.ok && report.refused.as_deref() == Some(want),
        "retention {cose_hex}: {:?}",
        report.refused
    );
    assert_eq!(report.guarantee, "conditional");
    assert!(report.findings.is_empty() && report.warnings.is_empty());
}

#[test]
fn cose_protected_header() {
    decoder_codes("8441a0a04040", "cose-protected-header");
}

#[test]
fn cbor_eof() {
    decoder_codes("8440a04040", "cbor-eof");
}

#[test]
fn cose_sign1_types() {
    decoder_codes("84a0a0f6f6", "cose-sign1-types");
}

fn pad_hex(text: &str, length: usize) -> String {
    assert!(text.len() <= length);
    format!("{text}{}", "0".repeat(length - text.len()))
}

#[test]
fn disclosure_hex_length() {
    let bound = 131072usize;
    let mut at_classic = by_id("disclosure-accepted");
    let padded = pad_hex(
        at_classic["disclosure"]["receipt"]["coseHex"].as_str().unwrap(),
        bound,
    );
    put(
        &mut at_classic["disclosure"]["receipt"],
        "coseHex",
        Value::String(padded),
    );
    assert_eq!(disclosure_code(&at_classic), "pq-suite-mismatch");

    let mut over_classic = by_id("disclosure-accepted");
    let padded = pad_hex(
        over_classic["disclosure"]["receipt"]["coseHex"].as_str().unwrap(),
        bound + 1,
    );
    put(
        &mut over_classic["disclosure"]["receipt"],
        "coseHex",
        Value::String(padded),
    );
    assert_eq!(disclosure_code(&over_classic), "pq-suite-mismatch");

    let mut at_pq = by_id("disclosure-accepted");
    put(
        &mut at_pq["disclosure"]["receipt"],
        "coseHex",
        Value::String(String::new()),
    );
    let padded = pad_hex(at_pq["disclosure"]["pqCoseHex"].as_str().unwrap(), bound);
    put(&mut at_pq["disclosure"], "pqCoseHex", Value::String(padded));
    assert_eq!(disclosure_code(&at_pq), "pq-suite-mismatch");

    let mut over_pq = by_id("disclosure-accepted");
    put(
        &mut over_pq["disclosure"]["receipt"],
        "coseHex",
        Value::String(String::new()),
    );
    let padded = pad_hex(over_pq["disclosure"]["pqCoseHex"].as_str().unwrap(), bound + 1);
    put(&mut over_pq["disclosure"], "pqCoseHex", Value::String(padded));
    assert_eq!(disclosure_code(&over_pq), "pq-signature-bad");
}

fn disclosure_pq(suffix: &str) -> String {
    let mut case = by_id("disclosure-accepted");
    put(
        &mut case["disclosure"]["receipt"],
        "coseHex",
        Value::String(String::new()),
    );
    put(
        &mut case["disclosure"],
        "pqCoseHex",
        Value::String(format!("{}{suffix}", "0".repeat(131071))),
    );
    disclosure_code(&case)
}

#[test]
fn pq_utf16_length() {
    assert_eq!(disclosure_pq("\u{00e9}"), "pq-suite-mismatch");
    assert_eq!(disclosure_pq("\u{1f600}"), "pq-signature-bad");
}

fn opening_and_retention(cose_hex: String, want: &str) {
    let mut opening = by_id("dispute-accepted");
    put(
        &mut opening["opening"],
        "coseHex",
        Value::String(cose_hex.clone()),
    );
    let opened = verify_opening(
        &opening["opening"],
        &opening["pins"],
        &opening["heldReceiptHashes"],
    );
    assert!(
        !opened.ok && opened.code.as_deref() == Some(want),
        "opening {:?}",
        opened.code
    );
    let mut chain = by_id("dispute-accepted");
    put(&mut chain["retention"], "coseHex", Value::String(cose_hex));
    let report = verify_dispute(
        &chain["opening"],
        &chain["disclosure"],
        &chain["pins"],
        &chain["heldReceiptHashes"],
        &chain["policy"],
        chain.get("retention"),
    );
    assert!(
        !report.ok && report.refused.as_deref() == Some(want),
        "retention {:?}",
        report.refused
    );
    assert_eq!(report.guarantee, "conditional", "retention guarantee");
    assert!(
        report.findings.is_empty() && report.warnings.is_empty(),
        "retention findings and warnings"
    );
}

#[test]
fn opening_and_retention_utf16_length() {
    opening_and_retention("\u{1f600}".into(), "hex-not-hex");
    opening_and_retention(format!("{}{}", "0".repeat(131071), "\u{1f600}"), "cbor-too-large");
}
