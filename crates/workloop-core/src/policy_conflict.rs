//! Explicit escalation for a scoped permission that overlaps a global
//! forbidden rule.
//!
//! A scope may grant a path while an installation-wide rule forbids it.
//! Neither side can be silently weakened: the verifier must not retry the
//! same unchanging pair forever. This module records the conflict as one
//! deterministic escalation record so the operator decision is visible and
//! a re-observation deduplicates instead of re-waking the run.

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

/// The result of resolving a path against a scoped allow-list and the
/// global forbidden rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyConflictResolution {
    /// The path matches the scope and no forbidden rule.
    Allowed,
    /// The path matches a forbidden rule with no overlapping scoped grant.
    Forbidden { rule: String },
    /// A scoped grant and a forbidden rule both match: escalate.
    Escalate(PolicyConflictEscalation),
}

impl PolicyConflictResolution {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    pub fn escalation(&self) -> Option<&PolicyConflictEscalation> {
        match self {
            Self::Escalate(record) => Some(record),
            _ => None,
        }
    }
}

/// Resolve `path` against scoped grants and global forbidden entries using
/// lexical path normalization (`.`/`..`/redundant separators folded).
///
/// A forbidden rule with no overlapping grant is a plain refusal; a
/// forbidden rule that also matches a scoped grant is an explicit
/// escalation. With no forbidden match the scope decides: a matching grant
/// (or no grants at all) allows, a non-empty grant list with no match is
/// allowed only when the caller's scope is closed — represented here as
/// `Allowed` because allow-list closure is enforced by the path matcher;
/// this function's question is only conflict resolution.
pub fn resolve_policy_conflict(
    path: &str,
    scoped_allowed: &[String],
    global_forbidden: &[String],
) -> PolicyConflictResolution {
    let normalized = normalize_text(path);
    let forbidden = global_forbidden
        .iter()
        .find(|entry| entry_matches(&normalized, entry));
    let allowed = scoped_allowed
        .iter()
        .find(|entry| entry_matches(&normalized, entry));
    match (forbidden, allowed) {
        (Some(forbidden), Some(allowed)) => PolicyConflictResolution::Escalate(
            PolicyConflictEscalation::new(&normalized, allowed, forbidden),
        ),
        (Some(forbidden), None) => PolicyConflictResolution::Forbidden {
            rule: forbidden.clone(),
        },
        (None, Some(_)) | (None, None) => PolicyConflictResolution::Allowed,
    }
}

/// Alias spelling used by scope-aware callers.
pub fn resolve_scope_conflict(
    path: &str,
    scoped_allowed: &[String],
    global_forbidden: &[String],
) -> PolicyConflictResolution {
    resolve_policy_conflict(path, scoped_allowed, global_forbidden)
}

/// Build the escalation record directly when the caller has already
/// established that both a scoped grant and a global rule match.
pub fn escalation_for_conflict(
    path: &str,
    scoped_permission: &str,
    global_forbidden: &str,
) -> PolicyConflictEscalation {
    PolicyConflictEscalation::new(&normalize_text(path), scoped_permission, global_forbidden)
}

/// Whether a path independently matches a configured entry.
pub fn path_matches_entry(path: &str, entry: &str) -> bool {
    entry_matches(&normalize_text(path), entry)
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

fn entry_matches(path: &str, entry: &str) -> bool {
    if entry.is_empty() {
        return false;
    }
    let rule = normalize_text(entry);
    if path == rule {
        return true;
    }
    let prefix = if rule.ends_with('/') {
        rule
    } else {
        format!("{rule}/")
    };
    path.starts_with(&prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_grant_and_forbidden_escalates() {
        let resolution = resolve_policy_conflict(
            "secret/file",
            &["secret".to_string()],
            &["secret/file".to_string()],
        );
        let record = resolution.escalation().expect("an escalation record");
        assert_eq!(record.path, "secret/file");
        assert_eq!(record.scoped_permission, "secret");
        assert_eq!(record.global_forbidden, "secret/file");
    }

    #[test]
    fn a_forbidden_rule_alone_is_a_plain_refusal() {
        assert!(matches!(
            resolve_policy_conflict("secret/file", &[], &["secret".to_string()]),
            PolicyConflictResolution::Forbidden { .. }
        ));
    }

    #[test]
    fn the_escalation_id_is_stable_for_the_same_pair() {
        let a = escalation_for_conflict("./secret/../secret/file", "secret", "secret/file");
        let b = escalation_for_conflict("secret/file", "secret", "secret/file");
        assert_eq!(a.escalation_id, b.escalation_id);
        assert_eq!(a.schema_version, POLICY_CONFLICT_SCHEMA_VERSION);
    }
}
