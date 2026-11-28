//! Explicit escalation for a scoped permission that overlaps a global
//! forbidden rule.
//!
//! A scope may grant a path while an installation-wide rule forbids it.
//! Neither side can be silently weakened: the verifier must not retry the
//! same unchanging pair forever. This module records the conflict as one
//! deterministic escalation record so the operator decision is visible and
//! a re-observation deduplicates instead of re-waking the run.
//!
//! This module owns the record, not the matching. Path resolution —
//! lexical normalization, symlink resolution, glob support — lives in
//! `workloop-config`'s canonical scope matcher (`scope::evaluate_path`,
//! `PathScope`), which is the single resolver deciding whether a grant
//! and a forbidden rule both cover a path. A second lexical-only resolver
//! here would miss spellings the canonical matcher catches (a symlinked
//! prefix needs filesystem reads) and would derive a different
//! `escalation_id` for the same conflict, breaking re-observation
//! deduplication — so callers resolve through the canonical matcher and
//! only build the record here.

use serde::{Deserialize, Serialize};

use crate::domain::sha256_hex;

/// Schema version of the escalation record.
pub const POLICY_CONFLICT_SCHEMA_VERSION: u32 = 1;

/// One scoped grant: an operator (or an issue/request scope) permitted a
/// path that a global rule may also cover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedPermission {
    /// The scope that granted the permission (issue, request, role, ...).
    pub scope: String,
    /// The path or path rule the scope granted.
    pub allowed_path: String,
}

/// The explicit record for a scoped-permission/global-forbidden conflict.
/// `escalation_id` is deterministic over the pair, so observing the same
/// conflict again yields the same record rather than a fresh retry loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConflictEscalation {
    pub schema_version: u32,
    pub escalation_id: String,
    /// The normalized path the decision concerns.
    pub path: String,
    /// The scoped permission that matched.
    pub scoped_permission: String,
    /// The global forbidden rule that matched.
    pub global_forbidden: String,
    /// Human-facing explanation of why this needs an operator decision.
    pub reason: String,
    /// The decision the operator must make.
    pub decision_needed: String,
}

impl PolicyConflictEscalation {
    /// Build the deterministic record for one path/rule conflict.
    pub fn new(path: &str, scoped_permission: &str, global_forbidden: &str) -> Self {
        let escalation_id = sha256_hex(
            "policy-conflict-v1",
            format!("{path}\n{scoped_permission}\n{global_forbidden}").as_bytes(),
        );
        Self {
            schema_version: POLICY_CONFLICT_SCHEMA_VERSION,
            escalation_id,
            path: path.to_string(),
            scoped_permission: scoped_permission.to_string(),
            global_forbidden: global_forbidden.to_string(),
            reason: "the scoped permission grants a path that a global forbidden rule also \
                     covers; the pair cannot be retried to a different outcome"
                .to_string(),
            decision_needed: "decide whether to narrow the scoped permission or change the \
                              global forbidden rule"
                .to_string(),
        }
    }
}

/// Build the escalation record directly when the caller has already
/// established — through the canonical scope matcher — that both a
/// scoped grant and a global rule match.
pub fn escalation_for_conflict(
    path: &str,
    scoped_permission: &str,
    global_forbidden: &str,
) -> PolicyConflictEscalation {
    PolicyConflictEscalation::new(&normalize_text(path), scoped_permission, global_forbidden)
}

fn normalize_text(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let absolute = path.starts_with('/');
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_established_conflict_records_the_pair() {
        let record = escalation_for_conflict("secret/file", "secret", "secret/file");
        assert_eq!(record.path, "secret/file");
        assert_eq!(record.scoped_permission, "secret");
        assert_eq!(record.global_forbidden, "secret/file");
        assert!(!record.escalation_id.is_empty());
    }

    #[test]
    fn the_escalation_id_is_stable_for_the_same_pair() {
        let a = escalation_for_conflict("./secret/../secret/file", "secret", "secret/file");
        let b = escalation_for_conflict("secret/file", "secret", "secret/file");
        assert_eq!(a.escalation_id, b.escalation_id);
        assert_eq!(a.schema_version, POLICY_CONFLICT_SCHEMA_VERSION);
    }
}
