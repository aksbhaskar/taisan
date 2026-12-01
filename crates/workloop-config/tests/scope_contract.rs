use std::path::{Path, PathBuf};

use workloop_config::scope::{
    MAX_PATH_BYTES, MAX_PATH_ENTRIES, PathDecision, PathScope, allowed_forbidden_overlap,
    canonicalize_path, evaluate_path, normalize_path, path_allowed, path_forbidden,
    path_forbidden_rule, scope_entries_overlap,
};

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "workloop-scope-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("secret")).unwrap();
        std::fs::write(dir.join("secret/file"), "x").unwrap();
        std::fs::create_dir_all(dir.join("public")).unwrap();
        std::fs::write(dir.join("public/file"), "x").unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The closed bypass-spelling matrix from the issue body. Every spelling
/// must match the same denied path.
fn bypass_spellings(root: &Path) -> Vec<String> {
    let absolute = root.join("secret/file");
    vec![
        absolute.display().to_string(),
        "secret/file".to_string(),
        "./secret/file".to_string(),
        "sub/../secret/file".to_string(),
        format!("{}//secret/./file", root.display()),
        "link/file".to_string(),
    ]
}

#[test]
fn every_bypass_spelling_matches_the_denied_path() {
    let root = Root::new("matrix");
    std::os::unix::fs::symlink(root.path().join("secret"), root.path().join("link")).unwrap();
    let forbidden = vec!["secret".to_string()];
    for spelling in bypass_spellings(root.path()) {
        assert!(
            path_forbidden(root.path(), Path::new(&spelling), &forbidden),
            "spelling {spelling:?} bypassed the deny"
        );
        let rule = path_forbidden_rule(root.path(), Path::new(&spelling), &forbidden)
            .unwrap()
            .expect("a matching rule");
        assert_eq!(rule, "secret");
    }
}

#[test]
fn canonicalization_is_idempotent_and_prefix_safe() {
    let root = Root::new("canonical");
    // `sub` must exist for `sub/../secret` to reach `secret`: `..`
    // resolves against the physical parent, so an uncreated
    // intermediate keeps the path unresolved.
    std::fs::create_dir_all(root.path().join("sub")).unwrap();
    let absolute = canonicalize_path(root.path(), Path::new("secret/file"));
    assert_eq!(
        absolute,
        canonicalize_path(root.path(), Path::new("sub/../secret/file"))
    );
    assert_eq!(
        normalize_path(root.path(), Path::new("./secret//file")),
        root.path().join("secret/file")
    );
    assert!(!path_forbidden(
        root.path(),
        Path::new("secretive/file"),
        &["secret".to_string()]
    ));
}

#[test]
fn allow_list_matches_canonical_spellings_and_forbidden_still_wins() {
    let root = Root::new("allow");
    let allowed = vec!["public".to_string()];
    let forbidden = vec!["secret".to_string()];
    assert!(path_allowed(
        root.path(),
        Path::new("./public/file"),
        &allowed
    ));
    assert!(!path_allowed(
        root.path(),
        Path::new("secret/file"),
        &allowed
    ));
    assert!(path_forbidden(
        root.path(),
        Path::new("secret/file"),
        &forbidden
    ));
    assert!(!workloop_config::scope::path_permitted(
        root.path(),
        Path::new("secret/file"),
        &allowed,
        &forbidden
    ));
}

#[test]
fn allow_list_requires_physical_containment_not_a_lexical_spelling() {
    let root = Root::new("allow-escape");
    // A symlink inside the allowed tree pointing outside it: the
    // candidate's lexical spelling is under `public` while its
    // canonical path resolves into `outside`.
    std::fs::create_dir_all(root.path().join("outside")).unwrap();
    std::fs::write(root.path().join("outside/file"), "x").unwrap();
    std::os::unix::fs::symlink(
        root.path().join("outside"),
        root.path().join("public/escape"),
    )
    .unwrap();
    let allowed = vec!["public".to_string()];
    // A lexical-only match must not grant: the canonical path is what
    // the filesystem would actually resolve.
    assert!(!path_allowed(
        root.path(),
        Path::new("public/escape/file"),
        &allowed
    ));
    let decision =
        evaluate_path(root.path(), Path::new("public/escape/file"), &allowed, &[]).unwrap();
    assert_eq!(decision, PathDecision::NotAllowed);
    // Glob allow entries are canonical-only too.
    assert!(!path_allowed(
        root.path(),
        Path::new("public/escape/file"),
        &["public/**".to_string()]
    ));
    // The denied direction still resolves through a symlink: a path
    // spelled into `escape` reaches `outside` physically and matches a
    // forbidden entry on the target.
    assert!(path_forbidden(
        root.path(),
        Path::new("public/escape/file"),
        &["outside".to_string()]
    ));
    // A `..` after the symlink climbs the *resolved* parent: the kernel
    // reads `escape/../secret` as `outside/../secret` — `root/secret` —
    // so the forbidden tree is reached and must deny. Folding `..`
    // before resolution would hide this escape.
    assert!(path_forbidden(
        root.path(),
        Path::new("public/escape/../secret/file"),
        &["secret".to_string()]
    ));
    // The same physical climb is honest in the granting direction too:
    // `escape/../public` resolves back into the allowed tree, so it is
    // Allowed on its physical location, not its spelling.
    let decision = evaluate_path(
        root.path(),
        Path::new("public/escape/../public/file"),
        &allowed,
        &[],
    )
    .unwrap();
    assert_eq!(decision, PathDecision::Allowed);
}

#[test]
fn an_unresolved_parent_dir_climb_does_not_match_the_allow_list() {
    let root = Root::new("allow-dotdot");
    // `missing` does not exist at evaluation time, so `missing/../secret`
    // keeps its `..` unresolved: the spelling sits lexically under the
    // `missing` entry, but once `missing` exists the path resolves to
    // `root/secret` — outside it. The allow direction must not grant a
    // path whose physical target is undetermined.
    let allowed = vec!["missing".to_string()];
    assert!(!path_allowed(
        root.path(),
        Path::new("missing/../secret/file"),
        &allowed
    ));
    let decision = evaluate_path(
        root.path(),
        Path::new("missing/../secret/file"),
        &allowed,
        &[],
    )
    .unwrap();
    assert_eq!(decision, PathDecision::NotAllowed);
    // A glob allow entry must not match the unresolved spelling either.
    assert!(!path_allowed(
        root.path(),
        Path::new("missing/../secret/file"),
        &["missing/**".to_string()]
    ));
    // The deny direction still reasons about the folded spelling: the
    // lexical arm denies a `..` that would land on the forbidden tree.
    assert!(path_forbidden(
        root.path(),
        Path::new("missing/../secret/file"),
        &["secret".to_string()]
    ));
    // Pinned consequence: an unresolved `..` that lands on a forbidden
    // rule is Forbidden outright, not Escalate — the suppressed allow
    // match was unproven, so no scoped-permission conflict is recorded.
    let decision = evaluate_path(
        root.path(),
        Path::new("missing/../secret/file"),
        &allowed,
        &["secret".to_string()],
    )
    .unwrap();
    assert!(matches!(decision, PathDecision::Forbidden { .. }));
    // PathScope::evaluate takes the same suppression path.
    let scope = PathScope::new(root.path(), allowed.clone(), Vec::new());
    let decision = scope.evaluate("missing/../secret/file").unwrap();
    assert_eq!(decision, PathDecision::NotAllowed);
    // Once `missing` exists as a real directory the canonical resolution
    // is honest again: the path physically lands on `root/secret`, which
    // a `secret` allow entry covers.
    std::fs::create_dir_all(root.path().join("missing")).unwrap();
    assert!(path_allowed(
        root.path(),
        Path::new("missing/../secret/file"),
        &["secret".to_string()]
    ));
    // And a `..` spelling that stays resolvable — every component on its
    // left exists — still matches the same way it always did.
    let decision = evaluate_path(
        root.path(),
        Path::new("public/../public/file"),
        &["public".to_string()],
        &[],
    )
    .unwrap();
    assert_eq!(decision, PathDecision::Allowed);
}

#[test]
fn scoped_permission_overlapping_a_global_forbidden_rule_escalates() {
    let root = Root::new("conflict");
    let allowed = vec!["secret".to_string()];
    let forbidden = vec!["secret/file".to_string()];
    let decision = evaluate_path(
        root.path(),
        Path::new("./secret/file"),
        &allowed,
        &forbidden,
    )
    .expect("a decision");
    let PathDecision::Escalate(record) = decision else {
        panic!("expected an explicit escalation, got {decision:?}");
    };
    assert_eq!(record.path, "secret/file");
    assert_eq!(record.scoped_permission, "secret");
    assert_eq!(record.global_forbidden, "secret/file");
    assert!(!record.escalation_id.is_empty());
}

#[test]
fn the_same_conflict_yields_the_same_escalation_record() {
    let root = Root::new("conflict-stable");
    let allowed = vec!["secret".to_string()];
    let forbidden = vec!["secret/file".to_string()];
    let first = evaluate_path(root.path(), Path::new("secret/file"), &allowed, &forbidden).unwrap();
    let second = evaluate_path(
        root.path(),
        Path::new("./secret/../secret/file"),
        &allowed,
        &forbidden,
    )
    .unwrap();
    let PathDecision::Escalate(a) = first else {
        panic!("first decision must escalate");
    };
    let PathDecision::Escalate(b) = second else {
        panic!("second decision must escalate");
    };
    assert_eq!(a, b);
}

#[test]
fn path_forbidden_fails_closed_on_input_the_matcher_cannot_evaluate() {
    let root = Root::new("fail-closed");
    let forbidden = vec!["secret".to_string()];
    // A candidate over MAX_PATH_BYTES is refused evaluation: the deny
    // predicate must not report the unchecked path clear.
    let long = format!("secret/{}", "x".repeat(MAX_PATH_BYTES));
    assert!(path_forbidden(root.path(), Path::new(&long), &forbidden));
    // A NUL-carrying candidate is refused evaluation the same way.
    use std::os::unix::ffi::OsStrExt;
    let nul = Path::new(std::ffi::OsStr::from_bytes(b"secret/\0file"));
    assert!(path_forbidden(root.path(), nul, &forbidden));
    // An entry list over MAX_PATH_ENTRIES fails closed too: every
    // candidate is unevaluable, so every candidate reports forbidden.
    let over_bound = vec!["x".to_string(); MAX_PATH_ENTRIES + 1];
    assert!(path_forbidden(
        root.path(),
        Path::new("public/file"),
        &over_bound
    ));
    // Evaluable non-matching input still reports clear.
    assert!(!path_forbidden(
        root.path(),
        Path::new("public/file"),
        &forbidden
    ));
    // The Result-carrying API still surfaces the refusal honestly.
    assert!(path_forbidden_rule(root.path(), Path::new(&long), &forbidden).is_err());
}

#[test]
fn overlap_helpers_compare_canonical_entries_not_string_prefixes() {
    let root = Root::new("overlap");
    assert!(scope_entries_overlap(
        root.path(),
        &["secret".to_string()],
        &["./secret/file".to_string()]
    ));
    assert!(!scope_entries_overlap(
        root.path(),
        &["secret".to_string()],
        &["secretive".to_string()]
    ));
    assert!(allowed_forbidden_overlap(
        root.path(),
        &["secret".to_string()],
        &["secret/file".to_string()]
    ));
}

#[test]
fn path_scope_evaluates_the_same_matrix_and_reports_conflicts() {
    let root = Root::new("path-scope");
    std::os::unix::fs::symlink(root.path().join("secret"), root.path().join("link")).unwrap();
    // `sub` exists so `sub/../secret/file` physically resolves onto the
    // forbidden path; without it the spelling is an unresolved suffix.
    std::fs::create_dir_all(root.path().join("sub")).unwrap();
    let scope = PathScope::new(
        root.path(),
        vec!["secret".to_string()],
        vec!["secret/file".to_string()],
    );
    for spelling in bypass_spellings(root.path()) {
        let decision = scope.evaluate(&spelling).unwrap();
        assert!(
            decision.is_escalation(),
            "{spelling:?} did not escalate: {decision:?}"
        );
    }
    let blocked = PathScope::new(root.path(), Vec::new(), vec!["secret".to_string()]);
    assert!(matches!(
        blocked.evaluate("secret/file").unwrap(),
        PathDecision::Forbidden { .. }
    ));
}
