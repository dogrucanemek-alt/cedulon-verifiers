//! The 116 hybrid-record cases. A changed expected result fails.

use cedulon_verify::dispute::Report;
use cedulon_verify::hybrid::HybridPair;
use cedulon_verify::hybrid_records::{Outcome, verify_hybrid_record};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

fn file() -> &'static Value {
    static FILE: OnceLock<Value> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("vectors")
            .join("hybrid-records-v1.json");
        serde_json::from_str(&std::fs::read_to_string(path).expect("hybrid-records vectors"))
            .expect("hybrid-records JSON")
    })
}

fn pins() -> HashMap<String, HybridPair> {
    file()["pins"]
        .as_object()
        .expect("pins")
        .iter()
        .map(|(name, item)| {
            (
                name.clone(),
                HybridPair {
                    ed25519_spki: item["ed25519SpkiPem"].as_str().expect("ed").to_string(),
                    ml_dsa87_spki: item["mlDsa87SpkiPem"].as_str().expect("pq").to_string(),
                },
            )
        })
        .collect()
}

fn mismatch(got: &Outcome, expected: &Value) -> String {
    let Some(obj) = expected.as_object() else {
        return "expected object".into();
    };
    if obj.contains_key("ok") {
        let Some(report) = &got.report else {
            return format!("expected a report, got {}/{}", got.result.code, got.result.detail);
        };
        return report_mismatch(report, obj);
    }
    if got.report.is_some() {
        return "unexpected dispute report".into();
    }
    let verdict = obj.get("verdict").and_then(Value::as_str).unwrap_or("");
    if verdict != "accepted" && verdict != "refused" {
        return format!("expected verdict {verdict}");
    }
    if got.result.ok != (verdict == "accepted") {
        return format!(
            "verdict {verdict}, got ok={} code={} detail={}",
            got.result.ok, got.result.code, got.result.detail
        );
    }
    if let Some(reason) = text_field(obj, "code", got.result.code) {
        return reason;
    }
    if let Some(reason) = detail_field(obj, &got.result) {
        return reason;
    }
    String::new()
}

/// A refusal carries `detail`, including an empty one. An acceptance does not.
fn detail_field(
    expected: &serde_json::Map<String, Value>,
    result: &cedulon_verify::hybrid::HybridResult,
) -> Option<String> {
    let has = !result.ok;
    match expected.get("detail") {
        None if has => Some(format!("detail {} was not in the expected object", result.detail)),
        None => None,
        Some(want) => {
            let text = want.as_str().unwrap_or("");
            if !has {
                Some(format!("detail absent want {text}"))
            } else if result.detail != text {
                Some(format!("detail {} want {text}", result.detail))
            } else {
                None
            }
        }
    }
}

fn text_field(expected: &serde_json::Map<String, Value>, key: &str, got: &str) -> Option<String> {
    match expected.get(key) {
        None if !got.is_empty() => Some(format!("{key} {got} was not in the expected object")),
        None => None,
        Some(want) => {
            let text = want.as_str().unwrap_or("");
            (got != text).then(|| format!("{key} {got} want {text}"))
        }
    }
}

fn report_mismatch(got: &Report, expected: &serde_json::Map<String, Value>) -> String {
    let ok = expected.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if got.ok != ok {
        return format!("ok {} want {ok} refused {:?}", got.ok, got.refused);
    }
    let guarantee = expected.get("guarantee").and_then(Value::as_str).unwrap_or("");
    if got.guarantee != guarantee {
        return format!("guarantee {} want {guarantee}", got.guarantee);
    }
    let refused = got.refused.as_deref().unwrap_or("");
    if let Some(reason) = text_field(expected, "refused", refused) {
        return reason;
    }
    if let Some(reason) = list_field(expected, "findings", &got.findings) {
        return reason;
    }
    if let Some(reason) = list_field(expected, "warnings", &got.warnings) {
        return reason;
    }
    String::new()
}

fn list_field(expected: &serde_json::Map<String, Value>, key: &str, got: &[String]) -> Option<String> {
    let Some(raw) = expected.get(key).and_then(Value::as_array) else {
        return Some(format!("missing {key}"));
    };
    let want: Vec<&str> = raw.iter().map(|item| item.as_str().unwrap_or("")).collect();
    let same = want.len() == got.len() && want.iter().zip(got).all(|(want, got)| *want == got.as_str());
    (!same).then(|| format!("{key} {got:?} want {want:?}"))
}

#[test]
fn hybrid_records() {
    let rows = file()["cases"].as_array().expect("cases");
    assert_eq!(rows.len(), 116);
    let named = pins();
    let mut seen = std::collections::HashSet::new();
    let mut failures = Vec::new();
    for row in rows {
        let id = row["id"].as_str().expect("id");
        assert!(seen.insert(id.to_string()), "duplicate {id}");
        let got = verify_hybrid_record(
            row["kind"].as_str().expect("kind"),
            &row["evidence"],
            &row["caller"],
            &named,
        );
        let reason = mismatch(&got, &row["expected"]);
        if !reason.is_empty() {
            failures.push(format!("{id}: {reason}"));
            if failures.len() >= 12 {
                break;
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(seen.len(), 116);
}

#[test]
fn expected_is_strict() {
    let accepted = Outcome {
        result: cedulon_verify::hybrid::HybridResult {
            ok: true,
            code: "",
            detail: String::new(),
        },
        report: None,
    };
    let flipped =
        serde_json::json!({"verdict": "refused", "code": "pq-signature-missing", "detail": "pq-absent"});
    assert!(!mismatch(&accepted, &flipped).is_empty());
    let refused = Outcome {
        result: cedulon_verify::hybrid::HybridResult {
            ok: false,
            code: "pq-signature-missing",
            detail: "pq-absent".into(),
        },
        report: None,
    };
    assert!(!mismatch(&refused, &serde_json::json!({"verdict": "accepted"})).is_empty());
    assert!(
        !mismatch(
            &refused,
            &serde_json::json!({"verdict": "refused", "code": "pq-signature-bad", "detail": "pq-absent"})
        )
        .is_empty()
    );
    assert!(
        !mismatch(
            &refused,
            &serde_json::json!({"verdict": "refused", "code": "pq-signature-missing", "detail": ""})
        )
        .is_empty()
    );
    let report = Outcome {
        result: cedulon_verify::hybrid::HybridResult {
            ok: true,
            code: "",
            detail: String::new(),
        },
        report: Some(Report {
            ok: true,
            guarantee: "unconditional".into(),
            refused: None,
            findings: Vec::new(),
            warnings: Vec::new(),
        }),
    };
    let changed = serde_json::json!({"ok": true, "guarantee": "conditional", "findings": [], "warnings": []});
    assert!(!mismatch(&report, &changed).is_empty());
}

fn load_order() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("vectors")
        .join("hybrid-records-unknown-order.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("unknown-order vectors"))
        .expect("unknown-order JSON")
}

fn pins_of(doc: &Value) -> HashMap<String, HybridPair> {
    doc["pins"]
        .as_object()
        .expect("pins")
        .iter()
        .map(|(name, item)| {
            (
                name.clone(),
                HybridPair {
                    ed25519_spki: item["ed25519SpkiPem"].as_str().expect("ed").to_string(),
                    ml_dsa87_spki: item["mlDsa87SpkiPem"].as_str().expect("pq").to_string(),
                },
            )
        })
        .collect()
}

#[test]
fn empty_detail_is_not_a_missing_detail() {
    let rows = file()["cases"].as_array().expect("cases");
    let empty = rows
        .iter()
        .find(|row| row["id"] == "dispute-opening/neg-opener")
        .expect("neg-opener");
    assert_eq!(empty["expected"]["detail"].as_str(), Some(""));
    let named = pins();
    let got = verify_hybrid_record(
        empty["kind"].as_str().unwrap(),
        &empty["evidence"],
        &empty["caller"],
        &named,
    );
    let mut missing = empty["expected"].as_object().unwrap().clone();
    missing.remove("detail");
    assert!(
        !mismatch(&got, &Value::Object(missing)).is_empty(),
        "missing detail matched an empty detail"
    );
    let accepted = rows
        .iter()
        .find(|row| row["expected"]["verdict"] == "accepted" && row["expected"].get("detail").is_none())
        .expect("accepted");
    let got_ok = verify_hybrid_record(
        accepted["kind"].as_str().unwrap(),
        &accepted["evidence"],
        &accepted["caller"],
        &named,
    );
    let mut added = accepted["expected"].as_object().unwrap().clone();
    added.insert("detail".into(), Value::String(String::new()));
    assert!(
        !mismatch(&got_ok, &Value::Object(added)).is_empty(),
        "an empty detail matched a missing detail"
    );
}

#[test]
fn unknown_member_order() {
    let doc = load_order();
    let named = pins_of(&doc);
    let mut failures = Vec::new();
    for row in doc["cases"].as_array().expect("cases") {
        let got = verify_hybrid_record(
            row["kind"].as_str().expect("kind"),
            &row["evidence"],
            &row["caller"],
            &named,
        );
        let reason = mismatch(&got, &row["expected"]);
        if !reason.is_empty() {
            failures.push(format!("{}: {reason}", row["id"].as_str().unwrap_or("")));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
