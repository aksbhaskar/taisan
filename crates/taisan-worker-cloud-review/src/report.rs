//! The `taisan.worker.report/2` writer — echoes the exact request
//! binding, carries only closed §6.2 status/reason codes, digests the
//! canonical body the same way the reference adapter does, and
//! degrades to a typed failure when the body would exceed
//! `max_report_bytes` rather than silently dropping members.

use std::{fs, path::Path};

use serde_json::{Value, json};
use workloop_core::{
    domain::{canonical_json, sha256_hex},
    worker_v2::{
        MAX_MEMBER_KEY, MAX_MEMBER_SUMMARY, MAX_MEMBER_TAG, MAX_REPORT_MEMBERS,
        WORKER_REPORT_V2_FORMAT, WorkerRequestV2, report_canonical_body, report_v2_digest,
    },
};

/// The invocation's bounded `runtime.log`: the shim's own submission
/// transcript (steps + bounded tool tails), digested the same way the
/// reference adapter digests its runtime capture.
pub struct RuntimeLog {
    lines: Vec<String>,
}

impl RuntimeLog {
    pub fn new() -> Self {
        Self { lines: Vec::new() }
    }

    pub fn note(&mut self, line: impl AsRef<str>) {
        self.lines.push(line.as_ref().to_string());
    }

    /// Write `runtime.log` under `cap` bytes and return the report's
    /// `log` descriptor. A write failure is a shim failure — the log
    /// is a declared output the collection expects.
    pub fn finish(&self, out_dir: &Path, cap: u64) -> Result<Value, String> {
        let mut body = self.lines.join("\n").into_bytes();
        let truncated = body.len() as u64 > cap;
        if truncated {
            body.truncate(cap as usize);
        }
        fs::write(out_dir.join("runtime.log"), &body).map_err(|e| format!("runtime.log: {e}"))?;
        Ok(json!({
            "path": "runtime.log",
            "bytes": body.len() as u64,
            "truncated": truncated,
            "digest": sha256_hex("worker-runtime-log-v1", &body),
        }))
    }
}

/// One mapped cloud finding → report `findings[]` member. Bounds are
/// enforced at construction: an over-bound field is truncated, never
/// dropped silently. `None` means the verdict member is malformed —
/// the caller refuses the verdict rather than degrading to a clean
/// completed outcome.
pub fn map_finding(f: &Value) -> Option<Value> {
    let path = f.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let line = f.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
    let category = f.get("category").and_then(|v| v.as_str()).unwrap_or("");
    let claim = f.get("claim").and_then(|v| v.as_str()).unwrap_or("");

    // A `finding` verdict member must carry its evidence — a member
    // missing path/category/claim is malformed cloud output, and the
    // caller fails closed rather than emitting a fabricated
    // `":0:"`-keyed member.
    if path.is_empty() || category.is_empty() || claim.is_empty() {
        return None;
    }

    // Source-stable key: the same claim at the same spot keys the same
    // across rounds; `:` separators keep it human-legible in the
    // sealed round's source_key.
    let key: String = format!("{path}:{line}:{category}")
        .chars()
        .take(MAX_MEMBER_KEY)
        .collect();
    let summary: String = claim.chars().take(MAX_MEMBER_SUMMARY).collect();
    let position = if path.is_empty() {
        None
    } else {
        Some(
            format!("{path}:{line}")
                .chars()
                .take(MAX_MEMBER_TAG)
                .collect::<String>(),
        )
    };
    let severity = if category.is_empty() {
        None
    } else {
        Some(category.chars().take(MAX_MEMBER_TAG).collect::<String>())
    };
    if key.is_empty() || summary.is_empty() {
        return None;
    }
    let mut member = json!({"key": key, "summary": summary});
    if let Some(s) = severity {
        member["severity"] = json!(s);
    }
    if let Some(p) = position {
        member["position"] = json!(p);
    }
    Some(member)
}

/// Write the terminal report: findings + usage + log descriptor on the
/// completed path; `report_digest` binds the canonical body the same
/// way the reference adapter computes it.
pub fn write_final(
    request: &WorkerRequestV2,
    out_dir: &Path,
    status: &str,
    reason: &str,
    findings: Vec<Value>,
    runtime_usage: Value,
    log: Value,
) -> Result<(), String> {
    let mut report = base_report(request, status, reason);
    report["findings"] = json!(findings);
    report["runtime_usage"] = runtime_usage;
    report["log"] = log;
    finalize(request, out_dir, &mut report)
}

/// A typed report with no runtime evidence — pre-submission refusals
/// and every unavailable/refused/failed mapping. Still echoes the
/// exact request binding.
pub fn write_typed(
    request: &WorkerRequestV2,
    out_dir: &Path,
    status: &str,
    reason: &str,
    log: Option<Value>,
) -> Result<(), String> {
    let mut report = base_report(request, status, reason);
    report["runtime_usage"] = Value::Null;
    report["log"] = log.unwrap_or(Value::Null);
    finalize(request, out_dir, &mut report)
}

fn base_report(request: &WorkerRequestV2, status: &str, reason: &str) -> Value {
    json!({
        "format_version": WORKER_REPORT_V2_FORMAT,
        "request_id": request.request_id,
        "invocation_id": request.invocation_id,
        "request_digest": request.request_digest,
        "role": request.role,
        "status": status,
        "reason": {"code": reason},
        "claimed_head": Value::Null,
        "claimed_checks": [],
        "findings": [],
        "invariant_items": [],
        "continuation": {"workspace_commit": Value::Null, "report_refs": []},
    })
}

fn finalize(request: &WorkerRequestV2, out_dir: &Path, report: &mut Value) -> Result<(), String> {
    report["report_digest"] = json!(report_v2_digest(&report_canonical_body(report)));
    let mut body = canonical_json(report);
    if body.len() as u64 > request.budget.max_report_bytes {
        // The member evidence does not fit the declared report bound.
        // Silently dropping members would falsify the claim; degrade
        // to a typed failure that fits — it still echoes the exact
        // request binding.
        report["status"] = json!("failed");
        report["reason"] = json!({"code": "internal_error"});
        report["findings"] = json!([]);
        report["invariant_items"] = json!([]);
        report["report_digest"] = json!(report_v2_digest(&report_canonical_body(report)));
        body = canonical_json(report);
        if body.len() as u64 > request.budget.max_report_bytes {
            // Even the minimal echo cannot fit the declared bound — no
            // schema-valid report exists under it. Refuse the write:
            // absent classifies honestly, while a knowingly oversized
            // file would be truncated into `invalid` and never parsed.
            return Err("report.json cannot fit the declared max_report_bytes bound".into());
        }
    }
    fs::write(out_dir.join("report.json"), &body).map_err(|e| format!("report.json: {e}"))?;
    Ok(())
}

/// Truncate a findings vec to the closed member bound. A verdict
/// carrying more than the bound is reported as truncated evidence —
/// the retained set keeps `MAX_REPORT_MEMBERS - 1` findings plus a
/// marker claim naming the drop, never a silent cut.
pub fn cap_findings(findings: Vec<Value>) -> Vec<Value> {
    if findings.len() <= MAX_REPORT_MEMBERS {
        return findings;
    }
    let total = findings.len();
    let keep = MAX_REPORT_MEMBERS - 1;
    let mut kept: Vec<Value> = findings.into_iter().take(keep).collect();
    kept.push(json!({
        "key": "cap:verdict-findings-truncated",
        "summary": format!(
            "verdict carried {total} findings; the report member bound retains \
             {keep} — {} findings dropped",
            total - keep
        ),
    }));
    kept
}

// ----------------------------------------------------------------------
// tests
// ----------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// FIND-035: a `finding` member missing path/category/claim is
    /// malformed, never a fabricated `":0:"` member.
    #[test]
    fn map_finding_refuses_evidenceless_members() {
        for f in [
            json!({"line": 1, "category": "bug", "claim": "x"}),
            json!({"path": "a.rs", "category": "bug"}),
            json!({"path": "a.rs", "claim": "x"}),
        ] {
            assert!(map_finding(&f).is_none());
        }
    }

    #[test]
    fn cap_findings_marks_a_truncated_set() {
        let big: Vec<Value> = (0..MAX_REPORT_MEMBERS + 5)
            .map(|i| json!({"key": format!("f{i}"), "summary": "s"}))
            .collect();
        let capped = cap_findings(big);
        assert_eq!(capped.len(), MAX_REPORT_MEMBERS);
        let marker = capped.last().unwrap();
        assert_eq!(marker["key"], "cap:verdict-findings-truncated");
        assert!(marker["summary"].as_str().unwrap().contains("dropped"));
        let small = vec![json!({"key": "a", "summary": "s"})];
        assert_eq!(cap_findings(small).len(), 1);
    }

    use workloop_core::worker_v2::WorkerRequestV2;

    fn parsed_request() -> WorkerRequestV2 {
        WorkerRequestV2::parse(&crate::tests::request_json(
            "review",
            crate::tests::review_task(),
        ))
        .unwrap()
    }

    #[test]
    fn map_finding_binds_the_report_member_shape() {
        let member = map_finding(&serde_json::json!({
            "path": "src/lib.rs", "line": 42, "category": "bug",
            "claim": "null deref", "disposition": "finding",
        }))
        .unwrap();
        assert_eq!(member["key"], "src/lib.rs:42:bug");
        assert_eq!(member["summary"], "null deref");
        assert_eq!(member["severity"], "bug");
        assert_eq!(member["position"], "src/lib.rs:42");
        // The emitted member parses under the closed finding schema.
        workloop_core::worker_v2::ReportFinding::parse_member(&member).unwrap();
    }

    #[test]
    fn typed_report_echoes_and_digests() {
        let req = parsed_request();
        let dir = std::env::temp_dir().join(format!("cr-rep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        write_typed(&req, &dir, "unavailable", "missing_required_input", None).unwrap();
        let report: Value =
            serde_json::from_slice(&fs::read(dir.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["request_id"], req.request_id);
        assert_eq!(report["invocation_id"], req.invocation_id);
        assert_eq!(report["request_digest"], req.request_digest);
        assert_eq!(report["status"], "unavailable");
        assert_eq!(report["reason"]["code"], "missing_required_input");
        // The digest is independently recomputable over the body minus it.
        let mut body = report.clone();
        let claimed = body["report_digest"].as_str().unwrap().to_string();
        body.as_object_mut().unwrap().remove("report_digest");
        assert_eq!(
            report_v2_digest(&workloop_core::domain::canonical_json(&body)),
            claimed
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversize_report_degrades_to_typed_failure() {
        let mut req = parsed_request();
        let dir = std::env::temp_dir().join(format!("cr-rep2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let findings = vec![
            map_finding(&serde_json::json!({
                "path": "a.rs", "line": 1, "category": "bug", "claim": "x".repeat(4000),
            }))
            .unwrap(),
        ];

        // Bound that fits the degraded echo but not the member claims:
        // a typed failure is written.
        req.budget.max_report_bytes = 1024;
        write_final(
            &req,
            &dir,
            "negative",
            "findings_reported",
            findings.clone(),
            serde_json::json!(null),
            serde_json::json!(null),
        )
        .unwrap();
        let report: Value =
            serde_json::from_slice(&fs::read(dir.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["status"], "failed");
        assert_eq!(report["reason"]["code"], "internal_error");
        assert_eq!(report["findings"].as_array().unwrap().len(), 0);

        // Bound smaller than even the minimal echo: refuse — a
        // knowingly oversized file classifies `invalid` and parses
        // nowhere.
        req.budget.max_report_bytes = 200;
        let err = write_final(
            &req,
            &dir,
            "negative",
            "findings_reported",
            findings,
            serde_json::json!(null),
            serde_json::json!(null),
        )
        .unwrap_err();
        assert!(err.contains("max_report_bytes"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_log_digest_matches_written_bytes() {
        let dir = std::env::temp_dir().join(format!("cr-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut log = RuntimeLog::new();
        log.note("step one");
        log.note("step two");
        let desc = log.finish(&dir, 1_000_000).unwrap();
        let bytes = fs::read(dir.join("runtime.log")).unwrap();
        assert_eq!(desc["bytes"], bytes.len() as u64);
        assert_eq!(desc["digest"], sha256_hex("worker-runtime-log-v1", &bytes));
        assert_eq!(desc["truncated"], false);
        // truncation
        let desc2 = log.finish(&dir, 8).unwrap();
        assert_eq!(desc2["truncated"], true);
        assert_eq!(desc2["bytes"], 8);
        let _ = fs::remove_dir_all(&dir);
    }
}
