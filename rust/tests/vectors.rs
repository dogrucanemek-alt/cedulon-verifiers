//! The shared vectors: this verifier's verdict must equal the reference verdict on every case,
//! except the known splits, each of which must still be a split (so a fix on either side shows).

use cedulon_verify::cbor::Cbor;
use cedulon_verify::hybrid::labels_within;
use cedulon_verify::{HybridPair, verify_checkpoint, verify_hybrid_receipt, verify_receipt};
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

fn pairs_of(policy: &Value) -> Vec<HybridPair> {
    policy["receiptPairs"]
        .as_array()
        .expect("receipt pairs")
        .iter()
        .map(|p| HybridPair {
            ed25519_spki: p["ed25519Spki"].as_str().expect("ed25519Spki").into(),
            ml_dsa87_spki: p["mlDsa87Spki"].as_str().expect("mlDsa87Spki").into(),
        })
        .collect()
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
    for c in cases(&f, 51) {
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
    let ids: Vec<String> = cases(&f, 44)
        .iter()
        .map(|c| format!("checkpoints/{}", c["id"].as_str().unwrap()))
        .collect();
    for (split, _) in KNOWN_SPLITS {
        assert!(
            ids.iter().any(|id| id == split),
            "known split {split} is not in the file"
        );
    }
    for c in cases(&f, 44) {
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

#[test]
fn hybrid_vectors() {
    let f = load("hybrid-v1.json");
    let file_pairs = pairs_of(&f["policy"]);
    let mut failures = Vec::new();
    for c in cases(&f, 43) {
        // A case's own policy replaces the file's for that case.
        let own = c.get("policy").map(pairs_of);
        let r = verify_hybrid_receipt(&c["evidence"], own.as_deref().unwrap_or(&file_pairs));
        let id = format!("hybrid/{}", c["id"].as_str().unwrap());
        check(
            &mut failures,
            &id,
            r.ok,
            reference(c),
            &format!("{} / {} {}", c["note"], r.code, r.detail),
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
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
