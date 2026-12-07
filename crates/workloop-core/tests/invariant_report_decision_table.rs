//! #660 bounded fix batch — the report-classification decision table.
//!
//! For an `invariant_check` report the supervisor, not the worker,
//! decides the classification: a judgment status (`success`,
//! `negative`, `inconclusive`) is only a claim until its
//! `invariant_items` verify against the approved set the request
//! bound. The table:
//!
//! | condition                                        | class       |
//! |--------------------------------------------------|-------------|
//! | valid complete coverage, all members `conforms`  | success     |
//! | valid complete coverage, `inconclusive` present  | unproven    |
//! | valid complete coverage, `violates` present      | negative    |
//! | missing / duplicate / unknown id, malformed      | invalid     |
//! | approved set unresolved / corrupt / mismatched   | invalid     |
//! | failure / unavailable statuses                   | recorded    |
//! | envelope identity/digest/role/reason mismatch    | invalid     |
//!
//! A violation claim inside an *incomplete* report is diagnostic
//! evidence only: it never mints the confirmed `negative` class, and
//! the incomplete report never publishes either.

use serde_json::json;
use workloop_core::domain::InvocationRole;
use workloop_core::worker_v2::{
    ReportBinding, ReportClassification, classify_report, report_canonical_body, report_v2_digest,
};

const REQUEST_DIGEST: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const SET: [&str; 2] = ["no-todo", "tests-pass"];

/// Serialize a report body carrying `status`/`reason`/`invariant_items`
/// under a verifying `report_digest` — the same helpers the fixture
/// worker's serializer uses.
fn report_bytes(status: &str, reason: &str, items: serde_json::Value) -> Vec<u8> {
    report_bytes_for_role("invariant_check", status, reason, items)
}

fn report_bytes_for_role(
    role: &str,
    status: &str,
    reason: &str,
    items: serde_json::Value,
) -> Vec<u8> {
    let mut report = json!({
        "format_version": "taisan.worker.report/2",
        "request_id": "e-7:inv:2",
        "invocation_id": "inv-42",
        "request_digest": REQUEST_DIGEST,
        "role": role,
        "status": status,
        "reason": {"code": reason},
        "claimed_head": null,
        "claimed_checks": [],
        "findings": [],
        "invariant_items": items,
        "continuation": {"workspace_commit": null, "report_refs": []},
        "runtime_usage": {"turns": 1, "elapsed_ms": 1, "runtime_product": "fixture-runtime"},
        "log": {"path": "runtime.log", "bytes": 4, "truncated": false, "digest": "ab"},
    });
    report["report_digest"] = json!(report_v2_digest(&report_canonical_body(&report)));
    serde_json::to_vec(&report).unwrap()
}

fn binding(role: InvocationRole, set: Option<&[String]>) -> ReportBinding<'_> {
    ReportBinding {
        request_id: "e-7:inv:2",
        invocation_id: "inv-42",
        request_digest: REQUEST_DIGEST,
        role,
        invariant_set: set,
    }
}

fn classify(bytes: &[u8], set: Option<&[String]>) -> ReportClassification {
    classify_report(
        bytes,
        &binding(InvocationRole::InvariantCheck, set),
        1_048_576,
    )
    .classification
}

fn items(entries: &[(&str, &str)]) -> serde_json::Value {
    json!(
        entries
            .iter()
            .map(|(id, verdict)| json!({"id": id, "verdict": verdict}))
            .collect::<Vec<_>>()
    )
}

#[test]
fn a_valid_complete_all_conforming_claim_is_success() {
    let bytes = report_bytes(
        "success",
        "completed",
        items(&[("no-todo", "conforms"), ("tests-pass", "conforms")]),
    );
    let set: Vec<String> = SET.iter().map(|s| s.to_string()).collect();
    assert_eq!(classify(&bytes, Some(&set)), ReportClassification::Success);
}

#[test]
fn a_valid_complete_claim_with_an_unproven_item_is_unproven() {
    let bytes = report_bytes(
        "inconclusive",
        "completed",
        items(&[("no-todo", "conforms"), ("tests-pass", "inconclusive")]),
    );
    let set: Vec<String> = SET.iter().map(|s| s.to_string()).collect();
    assert_eq!(classify(&bytes, Some(&set)), ReportClassification::Unproven);
}

#[test]
fn a_valid_complete_claim_with_a_violation_is_negative() {
    for status in ["negative", "inconclusive", "success"] {
        let bytes = report_bytes(
            status,
            if status == "negative" {
                "invariant_violated"
            } else {
                "completed"
            },
            items(&[("no-todo", "violates"), ("tests-pass", "conforms")]),
        );
        let set: Vec<String> = SET.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            classify(&bytes, Some(&set)),
            ReportClassification::Negative,
            "{status}: a verified violation member is the negative class"
        );
    }
}

/// The worker's `status` alone never certifies a judgment: `success`
/// with unproven or violating members, missing/unknown ids, malformed
/// members, or an unresolved set is never the positive class.
#[test]
fn a_success_status_never_certifies_a_member_claim_that_fails_verification() {
    let set: Vec<String> = SET.iter().map(|s| s.to_string()).collect();
    for (tag, items_json, want) in [
        (
            "inconclusive member",
            items(&[("no-todo", "conforms"), ("tests-pass", "inconclusive")]),
            "unproven",
        ),
        (
            "violates member",
            items(&[("no-todo", "violates"), ("tests-pass", "conforms")]),
            "negative",
        ),
        (
            "missing required id",
            items(&[("no-todo", "conforms")]),
            "invalid",
        ),
        (
            "unknown id",
            items(&[
                ("no-todo", "conforms"),
                ("tests-pass", "conforms"),
                ("bogus", "conforms"),
            ]),
            "invalid",
        ),
        (
            "duplicate id",
            items(&[
                ("no-todo", "conforms"),
                ("tests-pass", "conforms"),
                ("tests-pass", "conforms"),
            ]),
            "invalid",
        ),
        ("malformed member", json!([{"id": "no-todo"}]), "invalid"),
    ] {
        let bytes = report_bytes("success", "completed", items_json);
        let got = classify(&bytes, Some(&set));
        let ok = match want {
            "unproven" => got == ReportClassification::Unproven,
            "negative" => got == ReportClassification::Negative,
            _ => matches!(got, ReportClassification::Invalid { .. }),
        };
        assert!(ok, "success + {tag}: expected {want}, got {got:?}");
    }
}

/// A `violates` member inside an *incomplete* report is diagnostic
/// evidence only — it never mints the confirmed `negative` class that
/// owns `invariant_violation` dispositions, whatever the status says.
#[test]
fn a_violation_claim_in_an_incomplete_report_never_certifies_negative() {
    let set: Vec<String> = SET.iter().map(|s| s.to_string()).collect();
    for (status, reason) in [
        ("negative", "invariant_violated"),
        ("inconclusive", "completed"),
        ("success", "completed"),
    ] {
        // `tests-pass` is never claimed — coverage is incomplete.
        let bytes = report_bytes(status, reason, items(&[("no-todo", "violates")]));
        assert!(
            matches!(
                classify(&bytes, Some(&set)),
                ReportClassification::Invalid { .. }
            ),
            "{status} + violates + missing coverage: never a confirmed negative"
        );
    }
}

/// An unresolvable approved set makes every judgment status
/// unverifiable — but a processing failure stays recordable.
#[test]
fn an_unresolved_set_denies_judgment_but_records_failures() {
    for (status, reason) in [
        ("success", "completed"),
        ("negative", "invariant_violated"),
        ("inconclusive", "completed"),
    ] {
        let bytes = report_bytes(
            status,
            reason,
            items(&[("no-todo", "conforms"), ("tests-pass", "conforms")]),
        );
        assert!(
            matches!(classify(&bytes, None), ReportClassification::Invalid { .. }),
            "{status} + unresolved set: never a certified judgment"
        );
    }
    // Failure/Unavailable statuses are process records, not judgment
    // claims: they classify without any set resolution at all.
    for (status, reason, is_failure) in [
        ("failed", "internal_error", true),
        ("refused", "provider_refused", true),
        ("unavailable", "provider_unavailable", false),
    ] {
        let bytes = report_bytes(status, reason, json!([]));
        let got = classify(&bytes, None);
        let ok = if is_failure {
            matches!(got, ReportClassification::Failure { .. })
        } else {
            got == ReportClassification::Unavailable
        };
        assert!(ok, "{status} + unresolved set: recordable, got {got:?}");
    }
}

/// Judgment statuses on the *check* role are member-verified; a
/// non-check role's `success` keeps its status-level class — its
/// report carries no approved-set claim at all.
#[test]
fn a_non_check_success_is_unaffected() {
    let bytes = report_bytes_for_role("coding", "success", "completed", json!([]));
    let got =
        classify_report(&bytes, &binding(InvocationRole::Coding, None), 1_048_576).classification;
    assert_eq!(got, ReportClassification::Success);
}
