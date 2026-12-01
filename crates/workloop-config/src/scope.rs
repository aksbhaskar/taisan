//! Forbidden/allowed path matching for a Worker or operator scope.
//!
//! A path is matched after both lexical normalization (`.` / `..` /
//! redundant separators) and physical resolution of the longest existing
//! prefix (symlinked prefixes included). The same canonical form is used
//! for the candidate and every configured entry, so an equivalent spelling
//! cannot slip past a deny. A per-scope permission that overlaps a global
//! forbidden rule is not silently allowed or denied: it produces the
//! explicit [`PolicyConflictEscalation`](workloop_core::policy_conflict::PolicyConflictEscalation)
//! record owned by Core.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use workloop_core::policy_conflict::PolicyConflictEscalation;

/// The most path entries one scope may carry. A scope beyond the bound is
/// refused before any filesystem work, never evaluated partially.
pub const MAX_PATH_ENTRIES: usize = 1024;

/// The most bytes one configured path entry may carry.
pub const MAX_PATH_ENTRY_BYTES: usize = 4096;

/// The most bytes one candidate path may carry.
pub const MAX_PATH_BYTES: usize = 4096;

/// What evaluating one candidate path against a scope concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathDecision {
    /// The path is permitted (either no allow-list is configured or an
    /// allow entry matches) and no forbidden entry matches.
    Allowed,
    /// The path is not covered by the configured allow-list.
    NotAllowed,
    /// A global forbidden entry matches and no scoped permission overlaps.
    Forbidden { rule: String },
    /// A scoped permission and a global forbidden rule both match. The
    /// caller must record the escalation; it must not retry verification
    /// against the same unchanging pair.
    Escalate(PolicyConflictEscalation),
}

impl PathDecision {
    /// Whether the path may proceed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// Whether the decision requires an operator escalation record.
    pub fn is_escalation(&self) -> bool {
        matches!(self, Self::Escalate(_))
    }
}

/// A root-relative scope. `allowed` entries widen the scope; `forbidden`
/// entries are global and always dominate a matching `allowed` entry by
/// escalating the conflict to an operator decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathScope {
    root: PathBuf,
    allowed: Vec<String>,
    forbidden: Vec<String>,
}

impl PathScope {
    /// Build a scope rooted at `root`. An empty `allowed` list means the
    /// scope imposes no allow-list restriction; forbidden rules still
    /// apply. `root` is canonicalized best-effort so a symlinked checkout
    /// and its physical spelling compare as one tree.
    pub fn new(root: impl Into<PathBuf>, allowed: Vec<String>, forbidden: Vec<String>) -> Self {
        let root = absolute_root(&root.into());
        let root = root.canonicalize().unwrap_or(root);
        Self {
            root,
            allowed,
            forbidden,
        }
    }

    /// The canonical root this scope resolves relative paths against.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The configured allow-list, in declaration order.
    pub fn allowed(&self) -> &[String] {
        &self.allowed
    }

    /// The configured forbidden rules, in declaration order.
    pub fn forbidden(&self) -> &[String] {
        &self.forbidden
    }

    /// Evaluate one path. Bounds are checked before any filesystem work.
    pub fn evaluate(&self, path: impl AsRef<Path>) -> Result<PathDecision, String> {
        evaluate_path(&self.root, path.as_ref(), &self.allowed, &self.forbidden)
    }

    /// Whether the path is forbidden, regardless of any scoped permission.
    pub fn forbidden_rule(&self, path: impl AsRef<Path>) -> Result<Option<String>, String> {
        path_forbidden_rule(&self.root, path.as_ref(), &self.forbidden)
    }

    /// Whether the path matches an allow entry, regardless of forbidden
    /// rules.
    pub fn allowed_rule(&self, path: impl AsRef<Path>) -> Result<Option<String>, String> {
        path_allowed_rule(&self.root, path.as_ref(), &self.allowed)
    }
}

/// Evaluate `path` against `allowed` and `forbidden` under `root`.
///
/// Precedence: a forbidden match with no overlapping scoped permission is
/// [`PathDecision::Forbidden`]; a forbidden match that also matches a
/// scoped permission is [`PathDecision::Escalate`]; otherwise an allowed
/// match (or an empty allow-list) is [`PathDecision::Allowed`]. A non-empty
/// allow-list with no match is [`PathDecision::NotAllowed`].
pub fn evaluate_path(
    root: impl AsRef<Path>,
    path: impl AsRef<Path>,
    allowed: &[String],
    forbidden: &[String],
) -> Result<PathDecision, String> {
    let root = root.as_ref();
    let path = path.as_ref();
    check_entries(allowed, "allowed")?;
    check_entries(forbidden, "forbidden")?;
    check_candidate(path)?;

    let forbidden_rule = path_forbidden_rule(root, path, forbidden)?;
    let allowed_rule = path_allowed_rule(root, path, allowed)?;
    Ok(match (forbidden_rule, allowed_rule) {
        (Some(forbidden), Some(allowed)) => PathDecision::Escalate(PolicyConflictEscalation::new(
            &display_path(root, path),
            &allowed,
            &forbidden,
        )),
        (Some(rule), None) => PathDecision::Forbidden { rule },
        (None, Some(_)) => PathDecision::Allowed,
        (None, None) if allowed.is_empty() => PathDecision::Allowed,
        (None, None) => PathDecision::NotAllowed,
    })
}

/// Whether `path` matches any forbidden entry. Input the matcher cannot
/// evaluate — an over-bound or NUL-carrying candidate or entry list —
/// reports `true`: like [`path_allowed`] and [`path_permitted`], this
/// convenience predicate collapses a refusal into the deny direction so
/// an unchecked path is never reported clear.
pub fn path_forbidden(
    root: impl AsRef<Path>,
    path: impl AsRef<Path>,
    forbidden: &[String],
) -> bool {
    !matches!(path_forbidden_rule(root, path, forbidden), Ok(None))
}

/// Return the first forbidden entry matching `path`, in declaration order.
pub fn path_forbidden_rule(
    root: impl AsRef<Path>,
    path: impl AsRef<Path>,
    forbidden: &[String],
) -> Result<Option<String>, String> {
    let root = root.as_ref();
    let path = path.as_ref();
    check_entries(forbidden, "forbidden")?;
    check_candidate(path)?;
    Ok(first_match(root, path, forbidden, true))
}

/// Whether `path` matches any allow entry. An empty allow-list returns
/// `true` (no restriction).
pub fn path_allowed(root: impl AsRef<Path>, path: impl AsRef<Path>, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    path_allowed_rule(root, path, allowed)
        .ok()
        .flatten()
        .is_some()
}

/// Return the first allow entry matching `path`, in declaration order.
/// Matching is canonical only: a candidate whose lexical spelling sits
/// under an allow entry but whose resolved path escapes it (a symlink
/// inside the allowed tree pointing out) is not granted.
pub fn path_allowed_rule(
    root: impl AsRef<Path>,
    path: impl AsRef<Path>,
    allowed: &[String],
) -> Result<Option<String>, String> {
    let root = root.as_ref();
    let path = path.as_ref();
    check_entries(allowed, "allowed")?;
    check_candidate(path)?;
    Ok(first_match(root, path, allowed, false))
}

/// Forbidden wins over allowed; a conflict is denied. Callers that need
/// the explicit escalation record should use [`evaluate_path`].
pub fn path_permitted(
    root: impl AsRef<Path>,
    path: impl AsRef<Path>,
    allowed: &[String],
    forbidden: &[String],
) -> bool {
    matches!(
        evaluate_path(root, path, allowed, forbidden),
        Ok(PathDecision::Allowed)
    )
}

/// Whether two path-entry sets overlap: equal entries or one containing
/// the other, after canonicalization. Empty entries are ignored.
pub fn scope_entries_overlap(root: impl AsRef<Path>, first: &[String], second: &[String]) -> bool {
    let root = root.as_ref();
    let first = canonical_entries(root, first);
    let second = canonical_entries(root, second);
    first.iter().any(|a| {
        second
            .iter()
            .any(|b| is_same_or_under(a, b) || is_same_or_under(b, a))
    })
}

/// Whether any allowed entry overlaps any forbidden entry under `root`.
pub fn allowed_forbidden_overlap(
    root: impl AsRef<Path>,
    allowed: &[String],
    forbidden: &[String],
) -> bool {
    scope_entries_overlap(root, allowed, forbidden)
}

/// Lexically normalize `path` against `root`: make it absolute, fold `.`
/// and `..`, and collapse redundant separators. Never touches the
/// filesystem.
pub fn normalize_path(root: impl AsRef<Path>, path: impl AsRef<Path>) -> PathBuf {
    let root = absolute_root(root.as_ref());
    let path = path.as_ref();
    let mut out = PathBuf::new();
    if path.is_absolute() {
        // Preserve the filesystem root rather than inheriting `root`.
    } else {
        push_components(&mut out, &root);
    }
    push_components(&mut out, path);
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Canonicalize `path` against `root`: join onto `root` (making it
/// absolute) and resolve the longest existing prefix with
/// `fs::canonicalize`, appending the remaining components verbatim.
///
/// The join deliberately does not fold `..`: the kernel resolves `..`
/// against the *resolved* parent, so a symlink followed by `..` climbs
/// from the link's target rather than its lexical parent — folding
/// first would hide that physical escape from the matcher. Components
/// past a nonexistent intermediate keep their `..` verbatim, naming
/// exactly the access the filesystem could still perform.
pub fn canonicalize_path(root: impl AsRef<Path>, path: impl AsRef<Path>) -> PathBuf {
    let root = absolute_root(root.as_ref());
    let path = path.as_ref();
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    resolve_existing_prefix(&joined)
}

/// The display form used in diagnostics and escalation records: the
/// canonical path relative to `root` when it lies under the root, else the
/// canonical absolute path.
pub fn display_path(root: impl AsRef<Path>, path: impl AsRef<Path>) -> String {
    let root = root.as_ref();
    let path = path.as_ref();
    let canonical = canonicalize_path(root, path);
    let root = canonicalize_path(root, Path::new("."));
    match canonical.strip_prefix(&root) {
        Ok(relative) if !relative.as_os_str().is_empty() => relative.display().to_string(),
        _ => canonical.display().to_string(),
    }
}

fn check_entries(entries: &[String], kind: &str) -> Result<(), String> {
    if entries.len() > MAX_PATH_ENTRIES {
        return Err(format!(
            "{kind} path entries: {} exceeds the {MAX_PATH_ENTRIES} entry bound",
            entries.len()
        ));
    }
    for entry in entries {
        if entry.len() > MAX_PATH_ENTRY_BYTES {
            return Err(format!(
                "{kind} path entry exceeds the {MAX_PATH_ENTRY_BYTES} byte bound"
            ));
        }
        if entry.as_bytes().contains(&0) {
            return Err(format!("{kind} path entry contains a NUL byte"));
        }
    }
    Ok(())
}

fn check_candidate(path: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_PATH_BYTES {
        return Err(format!("path exceeds the {MAX_PATH_BYTES} byte bound"));
    }
    if bytes.contains(&0) {
        return Err("path contains a NUL byte".into());
    }
    Ok(())
}

fn absolute_root(root: &Path) -> PathBuf {
    if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(root))
            .unwrap_or_else(|_| root.to_path_buf())
    }
}

fn push_components(out: &mut PathBuf, path: &Path) {
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => {
                out.clear();
                out.push("/");
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    // Above the root remains the root; `..` from `/` is
                    // `/`, matching the kernel's normalization.
                    out.push("/");
                }
            }
            Component::Normal(name) => out.push(name),
        }
    }
}

fn resolve_existing_prefix(path: &Path) -> PathBuf {
    if let Ok(canonical) = path.canonicalize() {
        return canonical;
    }
    // Components are popped verbatim — `Path::iter`, unlike
    // `components()`, does not fold `.`/`..` — so resolution sees the
    // path exactly as spelled.
    let mut suffix: Vec<OsString> = Vec::new();
    let mut cursor = path.to_path_buf();
    loop {
        if let Ok(canonical) = cursor.canonicalize() {
            let mut result = canonical;
            for part in suffix.iter().rev() {
                result.push(part);
            }
            return result;
        }
        let mut parts = cursor.iter();
        let Some(name) = parts.next_back().map(|name| name.to_os_string()) else {
            return path.to_path_buf();
        };
        suffix.push(name);
        cursor = parts.as_path().to_path_buf();
    }
}

/// The lexical arm is deny-side hardening: it folds `..` naively, so a
/// spelling like `sub/../denied` still denies when `sub` does not exist
/// yet at evaluation time — the path could resolve there once created,
/// while physical resolution reports it only as an unresolved suffix.
/// The allow direction must not use it (`match_lexical: false`): a
/// lexical-only match proves nothing about the physical path — the
/// canonical form is what the filesystem actually resolves — and would
/// let a symlink inside an allowed tree grant paths outside it.
fn first_match(
    root: &Path,
    path: &Path,
    entries: &[String],
    match_lexical: bool,
) -> Option<String> {
    // Rules and candidates share one namespace: the canonical root. A
    // root reached through a symlink (like `/var` on macOS) would
    // otherwise leave the lexical fold and every canonical rule in two
    // different spellings of the same directory, and no comparison
    // across them could ever match.
    let canonical_root = canonicalize_path(root, Path::new("."));
    let canonical = canonicalize_path(&canonical_root, path);
    // A canonical form still carrying `..` is not resolved: resolution
    // stopped before a component that does not exist yet, so where the
    // `..` climbs is undetermined until that component exists — a later
    // `mkdir` resolves it as a plain directory, a planted symlink
    // resolves it somewhere else entirely. The deny direction keeps the
    // match: a spelling that might reach the rule still denies, and the
    // lexical arm sees the folded form too. The allow direction must
    // not grant a path whose physical target it cannot prove —
    // `missing/../x` would otherwise match an allow entry `missing`
    // while resolving to `x` once `missing` is created.
    if !match_lexical
        && canonical
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return None;
    }
    let lexical = match_lexical.then(|| normalize_path(&canonical_root, path));
    entries
        .iter()
        .filter(|entry| !entry.is_empty())
        .find(|entry| entry_matches(&canonical_root, &canonical, lexical.as_deref(), entry))
        .cloned()
}

fn entry_matches(root: &Path, canonical: &Path, lexical: Option<&Path>, entry: &str) -> bool {
    if has_glob(entry) {
        let pattern = canonicalize_pattern(root, entry);
        let pattern_text = pattern.to_string_lossy();
        return glob_match(&pattern_text, &canonical.to_string_lossy())
            || lexical
                .is_some_and(|lexical| glob_match(&pattern_text, &lexical.to_string_lossy()));
    }
    let rule = canonicalize_path(root, Path::new(entry));
    is_same_or_under(canonical, &rule)
        || lexical.is_some_and(|lexical| is_same_or_under(lexical, &rule))
}

fn canonical_entries(root: &Path, entries: &[String]) -> Vec<PathBuf> {
    let canonical_root = canonicalize_path(root, Path::new("."));
    entries
        .iter()
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            if has_glob(entry) {
                canonicalize_pattern(&canonical_root, entry)
            } else {
                canonicalize_path(&canonical_root, Path::new(entry))
            }
        })
        .collect()
}

fn has_glob(entry: &str) -> bool {
    entry.bytes().any(|b| matches!(b, b'*' | b'?' | b'['))
}

fn canonicalize_pattern(root: &Path, entry: &str) -> PathBuf {
    let pattern = Path::new(entry);
    let lexical = normalize_path(root, pattern);
    // Resolve only the components before the first wildcard; leave the
    // wildcard suffix intact for matching.
    let mut prefix = PathBuf::new();
    let mut suffix: Vec<OsString> = Vec::new();
    let mut wildcard_seen = false;
    for component in lexical.components() {
        let text = component.as_os_str().to_string_lossy();
        if !wildcard_seen && has_glob(&text) {
            wildcard_seen = true;
        }
        if wildcard_seen {
            match component {
                Component::RootDir => suffix.push(OsString::from("/")),
                Component::CurDir => {}
                Component::ParentDir => {
                    if suffix.pop().is_none() {
                        prefix.pop();
                    }
                }
                Component::Normal(name) => suffix.push(name.to_os_string()),
                Component::Prefix(p) => suffix.push(p.as_os_str().to_os_string()),
            }
        } else {
            prefix.push(component.as_os_str());
        }
    }
    let mut resolved = resolve_existing_prefix(&prefix);
    for part in suffix {
        resolved.push(part);
    }
    resolved
}

/// A small, bounded glob matcher over `/`-separated path text. `?` matches
/// one non-`/` character, `*` matches any run without `/`, `**` crosses
/// separators, and `[abc]`/`[a-z]` match one listed character.
///
/// Matching is Thompson-NFA simulation over pattern tokens: the active set
/// holds every pattern position the consumed text could still reach, with
/// star positions epsilon-closed past themselves (a star may always match
/// empty). Each text character advances the whole set in one O(|pattern|)
/// pass, so total work is O(|pattern| x |text|) with no backtracking —
/// a `**`-heavy pattern cannot blow up, and mixed `*`/`**` interleavings
/// still match the full documented language. Remembering only the most
/// recent star cannot express that language: when a non-crossing `*`
/// after a `**` hits `/`, the earlier `**` must remain resumable.
fn glob_match(pattern: &str, text: &str) -> bool {
    enum Token {
        Literal(char),
        /// `?` — one non-`/` character.
        AnyChar,
        /// `[abc]` / `[a-z]` — one listed character.
        Class(Vec<char>),
        /// `*` matches a run without `/`; `**` (`crosses`) also crosses
        /// separators. Both may match empty.
        Star {
            crosses: bool,
        },
    }

    let p: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '*' => {
                let crosses = p.get(i + 1) == Some(&'*');
                tokens.push(Token::Star { crosses });
                i += if crosses { 2 } else { 1 };
            }
            '?' => {
                tokens.push(Token::AnyChar);
                i += 1;
            }
            '[' => match p[i + 1..].iter().position(|&c| c == ']') {
                Some(offset) => {
                    let close = i + 1 + offset;
                    tokens.push(Token::Class(p[i + 1..close].to_vec()));
                    i = close + 1;
                }
                // An unclosed `[` is a literal character.
                None => {
                    tokens.push(Token::Literal('['));
                    i += 1;
                }
            },
            '\\' if i + 1 < p.len() => {
                tokens.push(Token::Literal(p[i + 1]));
                i += 2;
            }
            c => {
                tokens.push(Token::Literal(c));
                i += 1;
            }
        }
    }

    fn class_matches(class: &[char], tc: char) -> bool {
        let mut matched = false;
        let mut i = 0;
        while i < class.len() {
            if i + 2 < class.len() && class[i + 1] == '-' {
                let (lo, hi) = (class[i], class[i + 2]);
                if lo <= tc && tc <= hi {
                    matched = true;
                }
                i += 3;
            } else {
                if class[i] == tc {
                    matched = true;
                }
                i += 1;
            }
        }
        matched
    }

    let n = tokens.len();
    let mut active = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    // A `**` that is a whole path component (preceded by `/` or the
    // pattern start) and followed by `/` pairs with that `/` to form the
    // documented `**/` arm: it matches zero or more *complete* segments,
    // so `a/**/b` covers `a/b` and `**/x` covers `x` at the root. The
    // pair owns two NFA positions — the star is the segment boundary,
    // the `/` is the in-run state — so the run may only end at a
    // boundary: `xb` never matches `**/b`. A mid-component `**` or a
    // lone `*` is not a pair and cannot absorb a separator.
    let pair_star = |i: usize| {
        matches!(tokens[i], Token::Star { crosses: true })
            && (i == 0 || matches!(tokens[i - 1], Token::Literal('/')))
            && matches!(tokens.get(i + 1), Some(Token::Literal('/')))
    };
    let pair_slash = |i: usize| i > 0 && pair_star(i - 1);
    // Epsilon closure: an active star also activates the position past it,
    // since a star may stop matching at any point. Positions are scanned
    // in order, so one forward pass propagates through consecutive stars.
    // A `**/` pair activates the position past the pair instead: the arm
    // may end at a boundary with zero segments consumed, while the
    // in-run position is reachable only by consuming a character.
    let close = |set: &mut [bool]| {
        for i in 0..n {
            if !set[i] {
                continue;
            }
            if pair_star(i) {
                set[i + 2] = true;
            } else if let Token::Star { .. } = &tokens[i] {
                set[i + 1] = true;
            }
        }
    };
    active[0] = true;
    close(&mut active);
    for tc in text.chars() {
        next.fill(false);
        for i in 0..n {
            if !active[i] {
                continue;
            }
            if pair_slash(i) {
                // In-run position of a `**/` pair: `/` completes a
                // segment and returns to the boundary; anything else
                // continues the run.
                if tc == '/' {
                    next[i - 1] = true;
                } else {
                    next[i] = true;
                }
            } else if pair_star(i) {
                // Boundary position of a `**/` pair: `/` stays at the
                // boundary (covers a leading or repeated separator);
                // anything else opens a segment in the run position.
                if tc == '/' {
                    next[i] = true;
                } else {
                    next[i + 1] = true;
                }
            } else {
                let advance = match &tokens[i] {
                    // An absorbing star consumes the character and stays
                    // active; the position past it is already in the active
                    // set via closure and tries this character on its own.
                    Token::Star { crosses } if *crosses || tc != '/' => {
                        next[i] = true;
                        false
                    }
                    Token::Literal(c) => *c == tc,
                    Token::AnyChar => tc != '/',
                    Token::Class(class) => class_matches(class, tc),
                    Token::Star { .. } => false,
                };
                if advance {
                    next[i + 1] = true;
                }
            }
        }
        close(&mut next);
        std::mem::swap(&mut active, &mut next);
    }
    active[n]
}

fn is_same_or_under(candidate: &Path, rule: &Path) -> bool {
    candidate == rule || candidate.starts_with(rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_normalization_folds_dot_and_dotdot() {
        assert_eq!(
            normalize_path(Path::new("/repo"), Path::new("./a//b/../c")),
            PathBuf::from("/repo/a/c")
        );
    }

    #[test]
    fn a_bare_name_denies_its_descendants_but_not_shared_prefixes() {
        let entries = vec!["secret".to_string()];
        assert!(path_forbidden(
            Path::new("/repo"),
            Path::new("secret/file"),
            &entries
        ));
        assert!(!path_forbidden(
            Path::new("/repo"),
            Path::new("secretive/file"),
            &entries
        ));
    }

    #[test]
    fn glob_entries_match_canonical_and_lexical_spellings() {
        let entries = vec!["**/*.pem".to_string()];
        assert!(path_forbidden(
            Path::new("/repo"),
            Path::new("certs/key.pem"),
            &entries
        ));
        assert!(!path_forbidden(
            Path::new("/repo"),
            Path::new("certs/key.txt"),
            &entries
        ));
    }

    #[test]
    fn glob_semantics_hold_across_token_kinds() {
        assert!(glob_match("/a/b/c", "/a/b/c"));
        assert!(!glob_match("/a/*/c", "/a/b/x/c"));
        assert!(glob_match("/a/**/c", "/a/b/x/c"));
        assert!(glob_match("/a/?/c", "/a/b/c"));
        assert!(!glob_match("/a/?/c", "/a//c"));
        assert!(glob_match("/a/[xy]/c", "/a/x/c"));
        assert!(glob_match("/a/[a-z]/c", "/a/x/c"));
        assert!(!glob_match("/a/[xy]/c", "/a/z/c"));
        assert!(glob_match("/a/\\*/c", "/a/*/c"));
        assert!(!glob_match("/a/b/*", "/a/b/c/d"));
        assert!(glob_match("/x/**", "/x/"));
        assert!(!glob_match("/x/**", "/x"));
        assert!(glob_match("**/b", "/a/c/b"));
        assert!(!glob_match("**/b", "/a/c/bx"));
        assert!(glob_match("/a/[", "/a/["));
    }

    #[test]
    fn a_star_after_double_star_falls_back_to_the_crossing_star() {
        // `**/target/*` matches `a/target/x/target/y` with `**` covering
        // `a/target/x` and `*` covering `y`. A matcher that remembers only
        // the most recent star drops the `**` when the `*` starts, then
        // fails on the `/` after `x` — an under-match a deny rule cannot
        // afford.
        assert!(glob_match("**/target/*", "a/target/x/target/y"));
        assert!(!glob_match("**/target/*", "a/target/x/other/y"));
        // The same fallback through several segments.
        assert!(glob_match("**a*b", "za/zab"));
        assert!(!glob_match("**a*b", "xa/ya"));
        assert!(glob_match("*a**b", "xa/yb"));
        assert!(!glob_match("*a**b", "xaybx"));
        // `**` still crosses where a `*` cannot.
        assert!(glob_match("a**b", "aX/Yb"));
        assert!(glob_match("a**b", "ab"));
        assert!(!glob_match("a*b", "a/b"));
    }

    #[test]
    fn a_double_star_slash_arm_matches_empty_segments() {
        // A `**` that is a whole path component followed by `/` matches
        // zero or more segments — the same convention gitignore and
        // globset give `**/`. Without it `**/*.pem` misses `key.pem` at
        // the root and `a/**/b` misses `a/b`: a deny rule failing open
        // on exactly the spelling it was written to cover.
        assert!(glob_match("**/b", "b"));
        assert!(glob_match("/a/**/b", "/a/b"));
        assert!(glob_match("/a/**/b", "/a/x/b"));
        assert!(glob_match("/a/**/b", "/a/x/y/b"));
        assert!(glob_match("/repo/**/*.pem", "/repo/key.pem"));
        // The empty-segment arm needs a whole-component `**`: a `*` or a
        // mid-component `**` cannot skip the `/`.
        assert!(!glob_match("/a/*/b", "/a/b"));
        assert!(!glob_match("/a/*/b", "/a/x/y/b"));
        assert!(!glob_match("foo**/bar", "foobar"));
        // The `**/` run may only end at a segment boundary: the literal
        // after the pair still names a whole component, so `xb` is not
        // covered by `**/b` even though `**` could consume `x`.
        assert!(!glob_match("**/b", "xb"));
        assert!(!glob_match("**/b", "cb"));
        assert!(!glob_match("/a/**/b", "/a/xb"));
        assert!(!glob_match("/a/**/b", "/a/x/yb"));
        // `x/**` still requires the `/` — `**` alone does not absorb it.
        assert!(!glob_match("/x/**", "/x"));
    }

    #[test]
    fn a_double_star_allow_entry_covers_zero_segments() {
        // The shared matcher widens the allow direction identically:
        // a whole-component `**/` covers zero segments, so `src/**/x.rs`
        // grants `src/x.rs` as well as deeper spellings. Pinning the
        // intended boundary keeps a future relaxation — a skip that
        // leaks past the whole-component rule — from silently widening
        // grants.
        let allowed = vec!["src/**/x.rs".to_string()];
        assert!(path_allowed(
            Path::new("/repo"),
            Path::new("src/x.rs"),
            &allowed
        ));
        assert!(path_allowed(
            Path::new("/repo"),
            Path::new("src/a/x.rs"),
            &allowed
        ));
        let allowed = vec!["src/**/*.rs".to_string()];
        assert!(path_allowed(
            Path::new("/repo"),
            Path::new("src/x.rs"),
            &allowed
        ));
        // Outside the subtree stays ungranted.
        assert!(!path_allowed(
            Path::new("/repo"),
            Path::new("other/x.rs"),
            &allowed
        ));
        // A mid-component `**/` cannot skip the separator.
        let allowed = vec!["src**/x.rs".to_string()];
        assert!(!path_allowed(
            Path::new("/repo"),
            Path::new("srcx.rs"),
            &allowed
        ));
    }

    #[test]
    fn a_double_star_deny_rule_denies_root_level_files() {
        // The reported fail-open end to end: `**/*.pem` and `**/id_rsa`
        // cover the file at the scope root, not only under a directory.
        let entries = vec!["**/*.pem".to_string()];
        assert!(path_forbidden(
            Path::new("/repo"),
            Path::new("key.pem"),
            &entries
        ));
        let entries = vec!["**/id_rsa".to_string()];
        assert!(path_forbidden(
            Path::new("/repo"),
            Path::new("id_rsa"),
            &entries
        ));
    }

    #[test]
    fn a_mixed_glob_deny_rule_denies_through_canonicalization() {
        // The same fallback, end to end through the pattern
        // canonicalization the deny path actually runs.
        let entries = vec!["**/target/*".to_string()];
        assert!(path_forbidden(
            Path::new("/repo"),
            Path::new("a/target/x/target/y"),
            &entries
        ));
        assert!(!path_forbidden(
            Path::new("/repo"),
            Path::new("a/target/x/other/y"),
            &entries
        ));
    }

    #[test]
    fn a_mixed_glob_allow_entry_widens_to_the_documented_language() {
        // The matcher is shared with the allow arm: an allow entry whose
        // `*` follows a `**` now covers spellings the old matcher
        // under-matched. Forbidden rules still dominate via precedence.
        let allowed = vec!["src/**/test/*.rs".to_string()];
        assert!(path_allowed(
            Path::new("/repo"),
            Path::new("src/a/test/b/test/unit.rs"),
            &allowed
        ));
        assert!(!path_allowed(
            Path::new("/repo"),
            Path::new("src/a/test/b/prod/unit.rs"),
            &allowed
        ));
    }

    #[test]
    fn a_star_heavy_pattern_cannot_backtrack_without_bound() {
        // A `**`-heavy pattern against a long non-matching candidate:
        // the NFA simulation returns in bounded work where the old
        // recursive walk would backtrack exponentially.
        let entries = vec!["**/**/**/**/**/**/**/**/z".to_string()];
        let long = format!("{}b", "a/".repeat(1500));
        assert!(!path_forbidden(
            Path::new("/repo"),
            Path::new(&long),
            &entries
        ));
    }
}
