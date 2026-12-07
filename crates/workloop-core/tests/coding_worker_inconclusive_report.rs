//! Cross-component contract fixture (#660): `report.json` bytes
//! produced by the real managed-worker serializer
//! (`coding-worker`'s `writeReport`) for a completed-but-unproven
//! `invariant_check` assessment. The committed bytes verify end to
//! end: the `inconclusive` status parses, the `report_digest`
//! verifies, the classification lands `unproven` — and the
//! `invariant_items` members survive the closed gate grammar.

use workloop_core::domain::InvocationRole;
use workloop_core::worker_v2::{
    ReportBinding, ReportClassification, ReportInvariantItem, ReportItemVerdict, classify_report,
};

const CODING_WORKER_INCONCLUSIVE: &str = include_str!("coding_worker_inconclusive_report.json");

const REQUEST_DIGEST: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn binding(role: InvocationRole) -> ReportBinding<'static> {
    ReportBinding {
        request_id: "e-7:inv:2",
        invocation_id: "inv-42",
        request_digest: REQUEST_DIGEST,
        role,
        invariant_set: None,
    }
}

#[test]
fn a_coding_worker_inconclusive_report_classifies_unproven() {
    let classified = classify_report(
        CODING_WORKER_INCONCLUSIVE.as_bytes(),
        &binding(InvocationRole::InvariantCheck),
        1_048_576,
    );
    assert_eq!(
        classified.classification,
        ReportClassification::Unproven,
        "the managed worker's inconclusive/completed envelope is the \
         completed-but-unproven class"
    );
    let report = classified.report.expect("the report parses");
    assert_eq!(report.reason.code, "completed");
    assert_eq!(
        report
            .invariant_items
            .iter()
            .map(|m| {
                ReportInvariantItem::parse_member(m)
                    .expect("member under the closed grammar")
                    .verdict
            })
            .collect::<Vec<_>>(),
        vec![ReportItemVerdict::Conforms, ReportItemVerdict::Inconclusive],
        "per-item verdicts survive the gate grammar in declared order"
    );
}

#[test]
fn an_inconclusive_status_on_another_role_is_invalid() {
    let classified = classify_report(
        CODING_WORKER_INCONCLUSIVE.as_bytes(),
        &binding(InvocationRole::Coding),
        1_048_576,
    );
    match classified.classification {
        ReportClassification::Invalid { reasons } => {
            assert!(
                reasons.iter().any(|r| r == "report.wrong_role"),
                "{reasons:?}"
            )
        }
        other => panic!("expected invalid, got {other:?}"),
    }
}
