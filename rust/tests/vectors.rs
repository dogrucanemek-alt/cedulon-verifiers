//! The shared vectors: this verifier's verdict must equal the reference verdict on every case,
//! except the known splits, each of which must still be a split (so a fix on either side shows).

use cedulon_verify::cbor::Cbor;
use cedulon_verify::hybrid::labels_within;
use cedulon_verify::{erasure::verify, verify_checkpoint, verify_hybrid_receipt_json, verify_receipt};
use serde_json::Value;
use std::path::Path;

const KNOWN_SPLITS: [(&str, &str); 4] = [
    (
        "checkpoints/optional-retention",
        "no posted draft names retentionUntilMs or disputePeriodMs",
    ),
    (
        "checkpoints/optional-audience-public",
        "no posted draft names countAudience",
    ),
    (
        "checkpoints/optional-audience-unknown-unpresented",
        "the reference refuses a signed label checkpoint-02 ignores",
    ),
    (
        "checkpoints/optional-retention-unpresented",
        "the reference refuses a signed label checkpoint-02 ignores",
    ),
];

fn load(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("vector JSON")
}

/// The cases of a file, which must hold `expected` cases with distinct ids, so an empty or cut file fails.
fn cases(f: &Value, expected: usize) -> &Vec<Value> {
    let cases = f["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), expected, "case count");
    let mut ids: Vec<&str> = cases.iter().map(|c| c["id"].as_str().expect("id")).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), expected, "case ids are not distinct");
    cases
}

fn reference(c: &Value) -> bool {
    c["reference"]["ok"].as_bool().expect("reference verdict")
}

fn check(failures: &mut Vec<String>, id: &str, got: bool, want: bool, why: &str) {
    if let Some((_, split)) = KNOWN_SPLITS.iter().find(|(k, _)| *k == id) {
        if got == want {
            failures.push(format!("{id} is no longer a split: {split}"));
        }
        return;
    }
    if got != want {
        failures.push(format!("{id}: this verifier {got}, reference {want} ({why})"));
    }
}

fn pin<'a>(f: &'a Value, c: &Value) -> &'a str {
    f["keys"][c["pin"].as_str().expect("pin name")]
        .as_str()
        .expect("pin PEM")
}

#[test]
fn receipt_vectors() {
    let f = load("receipts-v1.json");
    let mut failures = Vec::new();
    for c in cases(&f, 155) {
        let r = verify_receipt(&c["presented"], pin(&f, c));
        let id = format!("receipts/{}", c["id"].as_str().unwrap());
        check(
            &mut failures,
            &id,
            r.ok,
            reference(c),
            &format!("{} / {}", c["note"], r.reason),
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn checkpoint_vectors() {
    let f = load("checkpoints-v1.json");
    let mut failures = Vec::new();
    let ids: Vec<String> = cases(&f, 133)
        .iter()
        .map(|c| format!("checkpoints/{}", c["id"].as_str().unwrap()))
        .collect();
    for (split, _) in KNOWN_SPLITS {
        assert!(
            ids.iter().any(|id| id == split),
            "known split {split} is not in the file"
        );
    }
    for c in cases(&f, 133) {
        let r = verify_checkpoint(&c["presented"], pin(&f, c));
        let id = format!("checkpoints/{}", c["id"].as_str().unwrap());
        check(
            &mut failures,
            &id,
            r.ok,
            reference(c),
            &format!("{} / {}", c["note"], r.reason),
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// 131071 ASCII zeros and a suffix, on the classic or the PQ half of basis-retention-ended; the codes are Cedulon 0.23.0's.
#[test]
fn erasure_hex_length_counts_utf16_units() {
    let rows = [
        ("classic", "\u{e9}", "erasure-shape"),
        ("classic", "\u{1f600}", "cbor-too-large"),
        ("classic", "0", "erasure-shape"),
        ("classic", "00", "cbor-too-large"),
        ("pq", "\u{e9}", "pq-signature-bad"),
        ("pq", "\u{1f600}", "pq-signature-bad"),
        ("pq", "0", "pq-signature-bad"),
        ("pq", "00", "pq-signature-bad"),
    ];
    let f = load("erasure-v1.json");
    for (half, suffix, code) in rows {
        let mut evidence = f["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "basis-retention-ended")
            .unwrap()["evidence"]
            .clone();
        let value = serde_json::Value::String(format!("{}{suffix}", "0".repeat(131071)));
        if half == "classic" {
            evidence["receipt"]["coseHex"] = value;
        } else {
            evidence["pqCoseHex"] = value;
        }
        let got = verify(&evidence, &f["keys"]["issuerPins"], &f["policy"]);
        assert_eq!(got, Err(code.to_string()), "{half} {suffix:?}");
    }
}

#[test]
fn erasure_vectors() {
    let f = load("erasure-v1.json");
    let mut failures = Vec::new();
    for c in cases(&f, 75) {
        let pins = c.get("pins").unwrap_or(&f["keys"]["issuerPins"]);
        let policy = c.get("policy").unwrap_or(&f["policy"]);
        let result = verify(&c["evidence"], pins, policy);
        let id = c["id"].as_str().unwrap();
        let want = reference(c);
        let (ok, code) = match &result {
            Ok(()) => (true, String::new()),
            Err(code) => (false, code.clone()),
        };
        if ok != want {
            failures.push(format!(
                "erasure/{id}: this verifier {ok} {code}, reference {want} ({})",
                c["note"]
            ));
        }
        if !want && c["reference"]["code"].as_str() != Some(code.as_str()) {
            failures.push(format!(
                "erasure/{id} code: {code}, reference {}",
                c["reference"]["code"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn hybrid_vectors() {
    let f = load("hybrid-v1.json");
    let named: Vec<&str> = f["draftNamedDetails"]
        .as_array()
        .expect("draftNamedDetails")
        .iter()
        .map(|d| d.as_str().expect("detail"))
        .collect();
    assert!(!named.is_empty(), "the vectors name no draft details");
    let mut failures = Vec::new();
    for c in cases(&f, 211) {
        // A case's own policy replaces the file's for that case.
        let policy = c.get("policy").unwrap_or(&f["policy"]);
        let r = verify_hybrid_receipt_json(&c["evidence"], &policy["receiptPairs"]);
        let id = format!("hybrid/{}", c["id"].as_str().unwrap());
        let (code, detail) = (c["reference"]["code"].as_str(), c["reference"]["detail"].as_str());
        let got = format!(
            "this verifier: {} {}; reference: {} {}",
            r.code,
            r.detail,
            code.unwrap_or(""),
            detail.unwrap_or("")
        );
        check(
            &mut failures,
            &id,
            r.ok,
            reference(c),
            &format!("{} / {got}", c["note"]),
        );
        if reference(c) {
            continue;
        }
        // The first failing step: the code always, the detail when pq-hybrid-01 names it.
        if Some(r.code) != code {
            failures.push(format!("{id} code: {got}"));
        }
        if let Some(d) = detail
            && named.contains(&d)
            && r.detail != d
        {
            failures.push(format!("{id} detail: {got}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A missing pair list is a refusal of the policy, not a panic.
#[test]
fn missing_pair_list_is_a_refusal() {
    let f = load("hybrid-v1.json");
    let r = verify_hybrid_receipt_json(&f["cases"][0]["evidence"], &Value::Null);
    assert_eq!(
        (r.ok, r.code, r.detail.as_str()),
        (false, "hybrid-pin-invalid", "pair-missing")
    );
}

/// A protected header key of a type that is neither an integer nor text is not a profile label:
/// it is refused, and it never takes the verifier down.
#[test]
fn labels_within_refuses_other_key_types() {
    for key in [
        Cbor::Bytes(vec![0]),
        Cbor::Array(vec![Cbor::Int(1)]),
        Cbor::Map(vec![]),
        Cbor::Bool(true),
        Cbor::Null,
    ] {
        let h = Cbor::Map(vec![(Cbor::Int(1), Cbor::Int(-50)), (key.clone(), Cbor::Int(1))]);
        assert!(
            !labels_within(&h, &[1], &["cedulon-pair"]),
            "key {key:?} was accepted"
        );
    }
    let own = Cbor::Map(vec![
        (Cbor::Int(1), Cbor::Int(-50)),
        (Cbor::Text("cedulon-pair".into()), Cbor::Array(vec![])),
    ]);
    assert!(
        labels_within(&own, &[1], &["cedulon-pair"]),
        "the profile's own labels were refused"
    );
}

/// The deterministic decoder reaches the reference decoder's result on every raw input.
#[test]
fn cbor_vectors() {
    let f = load("cbor-v1.json");
    let cases = f["cases"].as_array().expect("cases");
    assert!(!cases.is_empty(), "no cbor cases");
    let mut failures = Vec::new();
    for c in cases {
        let data = hex::decode(c["hex"].as_str().expect("hex")).expect("hex digits");
        let got = cedulon_verify::cbor::decode(&data).err();
        let ok = c["reference"]["ok"].as_bool().expect("ok");
        let name = c["reference"]["name"].as_str();
        if got.is_none() != ok || (!ok && got != name) {
            failures.push(format!(
                "cbor/{}: this decoder {got:?}, reference {}",
                c["id"], c["reference"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
