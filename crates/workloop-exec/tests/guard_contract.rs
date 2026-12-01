use std::path::{Path, PathBuf};

use workloop_config::scope::{MAX_PATH_BYTES, MAX_PATH_ENTRIES, MAX_PATH_ENTRY_BYTES};
use workloop_exec::guard::{
    GuardPolicy, MAX_COMMAND_BYTES, MAX_PIPELINE_SEGMENTS, MAX_TOKEN_BYTES, MAX_TOKENS,
    MAX_WRAPPER_DEPTH, NON_UNWRAPPABLE_EXECUTORS, RefusalReason, SHELL_COMMAND_SHELLS,
    UNWRAPPABLE_WRAPPERS, evaluate_argv, evaluate_command, is_allowed, is_denied,
};

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "workloop-guard-{tag}-{}-{}",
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

fn spellings(root: &Path) -> Vec<String> {
    vec![
        root.join("secret/file").display().to_string(),
        "secret/file".to_string(),
        "./secret/file".to_string(),
        "sub/../secret/file".to_string(),
        format!("{}//secret/./file", root.display()),
        "link/file".to_string(),
    ]
}

fn guard_policy(root: &Path, allowed: &[&str], forbidden: &[&str]) -> GuardPolicy {
    GuardPolicy::new(
        root,
        allowed.iter().map(|s| s.to_string()).collect(),
        forbidden.iter().map(|s| s.to_string()).collect(),
    )
}

/// Each wrapper spelling carries its own representative options and env
/// assignments; the inner argv must still be evaluated.
fn wrapped(wrapper: &str, inner: &str) -> String {
    match wrapper {
        "env" => format!("env FOO=1 {inner}"),
        "nohup" => format!("nohup {inner}"),
        "nice" => format!("nice -n 5 {inner}"),
        "ionice" => format!("ionice -c 3 {inner}"),
        "stdbuf" => format!("stdbuf -o0 {inner}"),
        "timeout" => format!("timeout 5 {inner}"),
        "time" => format!("time {inner}"),
        "setsid" => format!("setsid {inner}"),
        "sudo" => format!("sudo -u root {inner}"),
        "doas" => format!("doas -u root {inner}"),
        "command" => format!("command {inner}"),
        "builtin" => format!("builtin {inner}"),
        "exec" => format!("exec {inner}"),
        other => panic!("unknown wrapper {other}"),
    }
}

#[test]
fn wrapper_inventory_is_exactly_the_closed_list() {
    assert_eq!(
        UNWRAPPABLE_WRAPPERS,
        &[
            "env", "nohup", "nice", "ionice", "stdbuf", "timeout", "time", "setsid", "sudo",
            "doas", "command", "builtin", "exec",
        ]
    );
    assert_eq!(SHELL_COMMAND_SHELLS, &["sh", "bash", "dash", "zsh"]);
    assert!(NON_UNWRAPPABLE_EXECUTORS.contains(&"xargs"));
    assert!(NON_UNWRAPPABLE_EXECUTORS.contains(&"find"));
    assert!(NON_UNWRAPPABLE_EXECUTORS.contains(&"parallel"));
}

#[test]
fn every_spelling_and_every_unwrappable_wrapper_matches_the_deny() {
    let root = Root::new("matrix");
    std::os::unix::fs::symlink(root.path().join("secret"), root.path().join("link")).unwrap();
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    for spelling in spellings(root.path()) {
        let bare = format!("cat {spelling}");
        let refusal =
            evaluate_command(&bare, &policy).expect_err("the bare spelling must be denied");
        assert!(matches!(
            refusal.reason,
            RefusalReason::ForbiddenPath { .. }
        ));
        for wrapper in UNWRAPPABLE_WRAPPERS {
            let command = wrapped(wrapper, &format!("cat {spelling}"));
            let refusal = evaluate_command(&command, &policy)
                .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
            assert!(
                matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
                "{command:?} refused for the wrong reason: {:?}",
                refusal.reason
            );
        }
    }
}

trait UnwrapErrOrElse<T, E> {
    fn unwrap_err_or_else<F: FnOnce() -> E>(self, f: F) -> E;
}

impl<T, E> UnwrapErrOrElse<T, E> for Result<T, E> {
    fn unwrap_err_or_else<F: FnOnce() -> E>(self, f: F) -> E {
        match self {
            Ok(_) => f(),
            Err(e) => e,
        }
    }
}

#[test]
fn shell_c_strings_are_recursively_evaluated() {
    let root = Root::new("shell");
    std::os::unix::fs::symlink(root.path().join("secret"), root.path().join("link")).unwrap();
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    for shell in SHELL_COMMAND_SHELLS {
        for spelling in spellings(root.path()) {
            let command = format!("{shell} -c 'cat {spelling}'");
            let refusal = evaluate_command(&command, &policy)
                .unwrap_err_or_else(|| panic!("{command:?} bypassed the shell deny"));
            assert!(matches!(
                refusal.reason,
                RefusalReason::ForbiddenPath { .. }
            ));
        }
        let benign = format!("{shell} -c 'cat public/file'");
        assert!(evaluate_command(&benign, &policy).is_ok(), "{benign}");
    }
    // `-lc` style and `--command` are the same form.
    assert!(evaluate_command("bash -lc 'cat secret/file'", &policy).is_err());
    assert!(evaluate_command("bash --command='cat public/file'", &policy).is_ok());
}

#[test]
fn an_unparseable_shell_string_refuses_and_missing_inline_refuses() {
    let root = Root::new("shell-refuse");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    let refusal = evaluate_command("bash -c 'echo \"unterminated'", &policy)
        .expect_err("unbalanced inline quote must refuse");
    assert!(matches!(
        refusal.reason,
        RefusalReason::UnparseableShellCommand { .. }
    ));
    let refusal = evaluate_command("bash -c 'echo $(id)'", &policy)
        .expect_err("command substitution must not pass as an allowlisted shell");
    assert!(matches!(
        refusal.reason,
        RefusalReason::UnparseableShellCommand { .. }
    ));
    let refusal = evaluate_command("bash -c", &policy).expect_err("missing inline string");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ShellHasNoCommand { .. }
    ));
}

#[test]
fn wrapper_recursion_is_bounded_and_exceeding_it_refuses() {
    let root = Root::new("depth");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    let at_bound = format!("{}cat public/file", "env ".repeat(MAX_WRAPPER_DEPTH));
    assert!(evaluate_command(&at_bound, &policy).is_ok(), "at bound");
    let over_bound = format!("{}cat public/file", "env ".repeat(MAX_WRAPPER_DEPTH + 1));
    let refusal = evaluate_command(&over_bound, &policy).expect_err("over bound refuses");
    assert!(matches!(
        refusal.reason,
        RefusalReason::WrapperDepthExceeded { .. }
    ));
}

#[test]
fn a_wrapper_without_an_inner_command_refuses() {
    let root = Root::new("no-inner");
    let policy = guard_policy(root.path(), &["env"], &[]);
    let refusal = evaluate_command("env", &policy).expect_err("env alone has no command");
    assert!(matches!(
        refusal.reason,
        RefusalReason::WrapperHasNoCommand { .. }
    ));
}

#[test]
fn nested_wrappers_strip_options_and_env_assignments_recursively() {
    let root = Root::new("nested");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    let result = evaluate_command(
        "sudo env FOO=1 nice -n 2 timeout 5 stdbuf -o0 cat public/file",
        &policy,
    );
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn a_pipeline_is_allowed_when_every_segment_is_allowed() {
    let root = Root::new("pipeline-allow");
    let policy = guard_policy(root.path(), &["git grep", "awk", "head"], &["secret"]);
    assert!(is_allowed(
        "git grep needle | awk '{print $1}' | head -n 5",
        &policy
    ));
    assert!(is_denied("git grep needle | awk '{print $1}' | head -n 5", &policy).is_none());
}

#[test]
fn a_pipeline_names_the_denied_segment() {
    let root = Root::new("pipeline-deny");
    let policy = guard_policy(root.path(), &["git grep", "head"], &[]);
    let refusal = evaluate_command("git grep needle | awk | head", &policy)
        .expect_err("awk is not allowlisted");
    assert_eq!(refusal.segment_index, 2);
    assert!(refusal.segment.contains("awk"), "{refusal}");
    assert!(matches!(
        refusal.reason,
        RefusalReason::CommandNotAllowed { .. }
    ));

    let policy = guard_policy(root.path(), &["git grep", "rm", "head"], &["secret"]);
    let refusal = evaluate_command("git grep needle | rm secret/file | head", &policy)
        .expect_err("the middle segment is denied");
    assert_eq!(refusal.segment_index, 2);
    assert!(refusal.segment.contains("rm secret/file"), "{refusal}");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn composed_pipeline_with_a_wrapper_segment_is_evaluated_segmentwise() {
    let root = Root::new("pipeline-wrapper");
    let policy = guard_policy(root.path(), &["git grep", "awk", "head"], &[]);
    assert!(evaluate_command("git grep needle | env FOO=1 awk '{print}' | head", &policy).is_ok());
}

#[test]
fn non_unwrappable_executors_are_matched_on_their_own_identity_only() {
    let root = Root::new("executors");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    for executor in [
        "xargs cat public/file",
        "parallel cat public/file",
        "find . -exec cat public/file \\;",
    ] {
        let refusal = evaluate_command(executor, &policy)
            .expect_err("an unallowlisted executor is default-deny");
        assert!(matches!(
            refusal.reason,
            RefusalReason::ExecutorNotAllowed { .. }
        ));
    }
    let allowed = guard_policy(root.path(), &["xargs", "find", "parallel"], &[]);
    assert!(evaluate_command("xargs cat public/file", &allowed).is_ok());
    assert!(evaluate_command("parallel cat public/file", &allowed).is_ok());
    assert!(evaluate_command("find . -exec cat public/file \\;", &allowed).is_ok());
}

#[test]
fn only_the_closed_inventory_is_unwrapped() {
    let root = Root::new("not-wrapper");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    let refusal =
        evaluate_command("envoy cat public/file", &policy).expect_err("envoy is a command");
    assert!(matches!(
        refusal.reason,
        RefusalReason::CommandNotAllowed { .. }
    ));
}

#[test]
fn direct_argv_evaluation_uses_the_same_path_rules() {
    let root = Root::new("argv");
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    let refusal = workloop_exec::guard::evaluate_argv(
        &["cat".to_string(), "secret/file".to_string()],
        &policy,
    )
    .expect_err("direct argv path deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn an_empty_allowlist_is_default_deny_for_every_command() {
    let root = Root::new("empty-allow");
    let policy = guard_policy(root.path(), &[], &[]);
    let refusal = evaluate_command("cat public/file", &policy).expect_err("default deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::CommandNotAllowed { .. }
    ));
    assert!(evaluate_command("xargs cat public/file", &policy).is_err());
}

#[test]
fn empty_unparseable_and_over_segment_commands_refuse() {
    let root = Root::new("bounds");
    let policy = guard_policy(root.path(), &["cat", "echo", "head"], &[]);
    let refusal = evaluate_command("   ", &policy).expect_err("empty command");
    assert!(matches!(refusal.reason, RefusalReason::EmptyCommand));
    let refusal = evaluate_command("echo 'unterminated", &policy).expect_err("parse failure");
    assert!(matches!(refusal.reason, RefusalReason::Unparseable { .. }));
    let refusal =
        evaluate_command("echo ok | | head", &policy).expect_err("empty pipeline segment");
    assert!(matches!(refusal.reason, RefusalReason::Unparseable { .. }));
    let segments = vec!["cat public/file"; MAX_PIPELINE_SEGMENTS + 1].join(" | ");
    let refusal = evaluate_command(&segments, &policy).expect_err("segment bound");
    assert!(matches!(refusal.reason, RefusalReason::TooManySegments));
}

#[test]
fn redirection_targets_are_path_checked_too() {
    let root = Root::new("redirect");
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    let refusal = evaluate_command("cat public/file > secret/file", &policy)
        .expect_err("a redirection into a denied path must refuse");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn unexpanded_shell_constructs_are_refused_not_matched_literally() {
    let root = Root::new("expansion");
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    for command in [
        // A denied path delivered through expansion must not be matched
        // literally and passed.
        "cat secret/$D/file",
        "cat $HOME/file",
        "cat ${HOME}/file",
        "cat $HOME",
        "cat $9",
        "cat ${!ref}",
        "cat $'x'",
        "cat ~/file",
        "cat ~other/file",
        "cat DIR=~/file",
        "cat secret/*",
        "cat secret/f?le",
        "cat secret/[fg]ile",
        "cat \"public/$VAR\"",
        "cat \"`id`/file\"",
    ] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} passed an unevaluable expansion"));
        assert!(
            matches!(refusal.reason, RefusalReason::UnevaluableExpansion { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // A shell -c string carrying an expansion refuses the same way.
    let refusal = evaluate_command("bash -c 'cat secret/$P'", &policy)
        .expect_err("inline expansion must refuse");
    assert!(matches!(
        refusal.reason,
        RefusalReason::UnevaluableExpansion { .. }
    ));
    // Single quoting keeps `$`, `~`, and glob characters literal — the
    // literal spelling is matched like any other path.
    for benign in ["cat 'public/$D/file'", "cat '~/file'", "cat 'public/*'"] {
        assert!(
            evaluate_command(benign, &policy).is_ok(),
            "{benign:?} is literal"
        );
    }
    // A quoted expansion char under a denied prefix still denies — the
    // literal spelling is checked, not the expansion.
    let refusal = evaluate_command("cat 'secret/$D/file'", &policy)
        .expect_err("a literal path inside a denied prefix");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // A `$`/`~` that cannot start an expansion stays literal.
    assert!(evaluate_command("cat file$", &policy).is_ok());
    assert!(evaluate_command("cat file~", &policy).is_ok());
    assert!(evaluate_command("cat a~b", &policy).is_ok());
}

#[test]
fn root_shifting_wrapper_options_refuse_in_every_spelling() {
    let root = Root::new("root-shift");
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    for command in [
        "env -C public cat public/file",
        "env -Cpublic cat public/file",
        "env --chdir public cat public/file",
        "env --chdir=public cat public/file",
        "sudo -D public cat public/file",
        "sudo -Dpublic cat public/file",
        "sudo --chdir public cat public/file",
        "sudo --chdir=public cat public/file",
        "sudo -R public cat public/file",
        "sudo --chroot public cat public/file",
        "sudo --chroot=public cat public/file",
    ] {
        evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} shifted the resolution root"));
    }
    // A root-shifting spelling whose value is itself forbidden names the
    // forbidden path.
    let refusal = evaluate_command("env --chdir=secret cat public/file", &policy)
        .expect_err("forbidden chdir value");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn attached_path_valued_wrapper_options_are_deny_checked() {
    let root = Root::new("attached-operand");
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    for command in [
        "doas -Csecret/cfg cat public/file",
        "time -osecret/log cat public/file",
        "time --output=secret/log cat public/file",
        "sudo -Dsecret cat public/file",
    ] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The split spellings deny on the bare value token, as before.
    let refusal = evaluate_command("doas -C secret/cfg cat public/file", &policy)
        .expect_err("split form denied on the value token");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn unknown_wrapper_options_refuse_instead_of_silently_stripping() {
    let root = Root::new("unknown-option");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    // `-S`/`--split-string` lets env construct argv the evaluator cannot
    // see; an option the inventory does not name is refused.
    for command in [
        "env -S 'cat public/file'",
        "env --split-string='cat public/file'",
        "env --bogus cat public/file",
        "sudo -E cat public/file",
        "sudo -n cat public/file",
        "nice --bogus cat public/file",
    ] {
        evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} silently stripped an unknown option"));
    }
}

#[test]
fn dash_prefixed_operands_after_end_of_options_are_checked() {
    let root = Root::new("dash-operands");
    let policy = guard_policy(root.path(), &["cat"], &["-secret", "FOO=bar"]);
    for command in ["cat -- -secret", "cat -- FOO=bar"] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The same spelling before `--` is an option token, not a path, and a
    // `-`-prefixed entry that never matches an operand does not deny.
    assert!(evaluate_command("cat -secret", &policy).is_ok());
    let policy = guard_policy(root.path(), &["cat"], &["-secret"]);
    assert!(evaluate_command("cat -- public/file", &policy).is_ok());
    let refusal = evaluate_command(
        "cat -- secret/file",
        &guard_policy(root.path(), &["cat"], &["secret"]),
    )
    .expect_err("a denied operand after -- still refuses");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn backslash_newline_is_a_line_continuation_not_a_literal() {
    let root = Root::new("line-continuation");
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    // A shell removes `\<newline>`: `sec\<NL>ret/file` is `secret/file`
    // to the shell and must deny, not analyze a literal newline word.
    let refusal = evaluate_command("cat sec\\\nret/file", &policy)
        .expect_err("a line continuation must not bypass the deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // The same continuation applies inside double quotes.
    let refusal = evaluate_command("cat \"sec\\\nret/file\"", &policy)
        .expect_err("a quoted line continuation must not bypass the deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // A benign continuation still joins the word and stays allowed.
    assert!(evaluate_command("cat public/fi\\\nle", &policy).is_ok());
    // Inside double quotes a backslash before a non-escapable char is
    // literal: `"se\cret/file"` is the path `se\cret/file`, not
    // `secret/file` — the shell never produces the stripped spelling.
    assert!(evaluate_command("cat \"se\\cret/file\"", &policy).is_ok());
}

#[test]
fn unquoted_newline_splits_segments() {
    let root = Root::new("newline-segments");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    // A newline runs a second command: `cat ok\nevil args` must not
    // pass on cat's allowlist entry alone.
    let refusal = evaluate_command("cat public/file\nevil args", &policy)
        .expect_err("a newline must not smuggle a second command");
    assert_eq!(refusal.segment_index, 2);
    assert!(matches!(
        refusal.reason,
        RefusalReason::CommandNotAllowed { .. }
    ));
    // The second segment's operands are path-checked too.
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    let refusal = evaluate_command("cat public/file\ncat secret/file", &policy)
        .expect_err("the second line must still deny");
    assert_eq!(refusal.segment_index, 2);
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // Blank lines and a newline after `|` produce no phantom segment.
    let policy = guard_policy(root.path(), &["cat", "head"], &[]);
    assert!(evaluate_command("cat public/file\n\ncat public/file", &policy).is_ok());
    assert!(evaluate_command("cat public/file |\nhead", &policy).is_ok());
    // `cmd\n;cmd` remains a refusal, as the shell itself rejects it.
    assert!(evaluate_command("cat public/file\n;cat public/file", &policy).is_err());
}

#[test]
fn a_dotdot_after_a_symlink_cannot_reach_forbidden_paths() {
    let root = Root::new("dotdot-symlink");
    std::fs::create_dir_all(root.path().join("outside")).unwrap();
    // `public/link` escapes the workspace subtree; `link/..` climbs the
    // *resolved* parent, so the kernel reads `link/../secret` as
    // `outside/../secret` — `root/secret`, a forbidden path.
    std::os::unix::fs::symlink(root.path().join("outside"), root.path().join("public/link"))
        .unwrap();
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    let refusal = evaluate_command("cat public/link/../secret/file", &policy)
        .expect_err("a `..` climb through a symlink must not escape the deny");
    assert!(
        matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
        "expected ForbiddenPath, got {:?}",
        refusal
    );
    assert_eq!(refusal.command, "cat".to_string());
    assert!(matches!(
        &refusal.reason,
        RefusalReason::ForbiddenPath { path, rule }
            if path.contains("secret/file") && rule == "secret"
    ));
    let refusal = evaluate_argv(
        &["cat".into(), "public/link/../secret/file".into()],
        &policy,
    )
    .expect_err("the same climb must be denied on the exec vector too");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn a_wildcard_entry_does_not_admit_a_path_qualified_program() {
    let root = Root::new("wildcard-path");
    let policy = guard_policy(root.path(), &["cat*"], &[]);
    // `cat*` names PATH-resolved programs starting with `cat`; it must
    // not stretch to a path-qualified program that merely shares the
    // prefix — only the literal spelling or a `/`-bearing entry may.
    let refusal = evaluate_command("cat/evil public/file", &policy)
        .expect_err("a name prefix must not admit a path-qualified program");
    assert!(
        matches!(refusal.reason, RefusalReason::CommandNotAllowed { .. }),
        "expected CommandNotAllowed, got {:?}",
        refusal
    );
    // A path-bearing prefix still covers its subtree literally.
    let policy = guard_policy(root.path(), &["tools/*"], &[]);
    evaluate_command("tools/cat public/file", &policy)
        .expect("a `/`-bearing wildcard admits a program under its prefix");
}

#[test]
fn a_many_line_command_refuses_at_the_segment_bound() {
    let root = Root::new("newline-bound");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    // Newlines are segment separators now, so a many-line command hits
    // the same bound as `;`-chained commands.
    let many = vec!["cat public/file"; MAX_PIPELINE_SEGMENTS + 1].join("\n");
    let refusal = evaluate_command(&many, &policy)
        .expect_err("a many-line command must hit the segment bound");
    assert!(matches!(refusal.reason, RefusalReason::TooManySegments));
    // `;` and `\n` count together: separators are interchangeable.
    let mixed = vec!["cat public/file"; MAX_PIPELINE_SEGMENTS + 1]
        .chunks(2)
        .map(|pair| pair.join(";"))
        .collect::<Vec<_>>()
        .join("\n");
    let refusal = evaluate_command(&mixed, &policy)
        .expect_err("mixed separators count toward the same bound");
    assert!(matches!(refusal.reason, RefusalReason::TooManySegments));
}

#[test]
fn a_path_qualified_program_needs_a_literal_allowlist_entry() {
    let root = Root::new("qualified-program");
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    // The program word itself is deny-checked: `./secret/tool`
    // executes inside the forbidden tree.
    let refusal = evaluate_command("./secret/tool public/file", &policy)
        .expect_err("a path-qualified program must clear the path deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // An absolute spelling denies identically.
    let absolute = format!("{} public/file", root.path().join("secret/tool").display());
    let refusal = evaluate_command(&absolute, &policy)
        .expect_err("an absolute program path must clear the path deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // A path-qualified program does not satisfy a basename entry:
    // `tools/cat` is not the allowlisted `cat`.
    let refusal = evaluate_command("tools/cat public/file", &policy)
        .expect_err("a basename must not satisfy the allowlist");
    assert!(matches!(
        refusal.reason,
        RefusalReason::CommandNotAllowed { .. }
    ));
    // A literal entry admits the same spelling.
    let policy = guard_policy(root.path(), &["tools/cat"], &[]);
    assert!(evaluate_command("tools/cat public/file", &policy).is_ok());
    // A path-qualified shell is not unwrapped on its basename.
    let policy = guard_policy(root.path(), &["cat"], &[]);
    let refusal = evaluate_command("tools/sh -c 'cat public/file'", &policy)
        .expect_err("a path-qualified shell name is not the shell inventory");
    assert!(matches!(
        refusal.reason,
        RefusalReason::CommandNotAllowed { .. }
    ));
}

#[test]
fn an_env_assignment_prefix_is_not_a_program_identity() {
    let root = Root::new("env-prefix");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    // `X=cat evil` reads `cat` from the assignment's basename while the
    // shell runs `evil` — the prefix is not a program identity and the
    // segment refuses rather than match on the wrong name.
    for command in ["X=cat evil", "X=./cat evil", "FOO=1 cat public/file"] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} matched on the wrong identity"));
        assert!(
            matches!(refusal.reason, RefusalReason::EnvAssignmentPrefix { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The env wrapper remains the sanctioned spelling.
    assert!(evaluate_command("env X=cat cat public/file", &policy).is_ok());
}

#[test]
fn evaluate_argv_enforces_the_same_bounds_as_evaluate_command() {
    let root = Root::new("argv-bounds");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    let refusal = evaluate_argv(&vec!["cat".to_string(); MAX_TOKENS + 1], &policy)
        .expect_err("token count bound");
    assert!(matches!(refusal.reason, RefusalReason::OverBound { .. }));
    let refusal = evaluate_argv(
        &["cat".to_string(), "x".repeat(MAX_TOKEN_BYTES + 1)],
        &policy,
    )
    .expect_err("token byte bound");
    assert!(matches!(refusal.reason, RefusalReason::OverBound { .. }));
    let refusal = evaluate_argv(
        &vec!["x".repeat(MAX_TOKEN_BYTES / 2); MAX_COMMAND_BYTES / (MAX_TOKEN_BYTES / 2) + 2],
        &policy,
    )
    .expect_err("command byte bound");
    assert!(matches!(refusal.reason, RefusalReason::OverBound { .. }));
    // A literal `$`/`~` in an exec vector is not a shell expansion — the
    // vector is already split, no shell runs on it.
    assert!(evaluate_argv(&["cat".to_string(), "$HOME".to_string()], &policy).is_ok());
}

#[test]
fn an_unevaluable_path_token_or_entry_list_refuses_rather_than_passing_the_deny() {
    let root = Root::new("path-refuse");
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    // A token may reach MAX_TOKEN_BYTES while the matcher bounds a
    // candidate at MAX_PATH_BYTES: the matcher refuses to evaluate it,
    // so the deny must refuse too rather than report the path clear.
    let long = format!("secret/{}", "x".repeat(MAX_PATH_BYTES));
    let refusal = evaluate_command(&format!("cat {long}"), &policy)
        .expect_err("an over-bound candidate must not bypass the deny");
    assert!(
        matches!(refusal.reason, RefusalReason::PathMatchRefused { .. }),
        "refused for the wrong reason: {:?}",
        refusal.reason
    );
    // The same applies through every candidate source: a redirect target
    // over the bound is refused, not silently allowed.
    let refusal = evaluate_command(&format!("cat public/file > {long}"), &policy)
        .expect_err("an over-bound redirect target must not bypass the deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::PathMatchRefused { .. }
    ));
    // A forbidden list over MAX_PATH_ENTRIES makes every candidate
    // unevaluable: the policy defaults to deny rather than dropping the
    // list. A single over-bound entry fails closed the same way.
    let over_bound = vec!["x".to_string(); MAX_PATH_ENTRIES + 1];
    let policy = GuardPolicy::new(root.path(), vec!["cat".to_string()], over_bound);
    let refusal = evaluate_command("cat public/file", &policy)
        .expect_err("an over-bound forbidden list must refuse, not allow");
    assert!(matches!(
        refusal.reason,
        RefusalReason::PathMatchRefused { .. }
    ));
    let over_bound = vec!["x".repeat(MAX_PATH_ENTRY_BYTES + 1)];
    let policy = GuardPolicy::new(root.path(), vec!["cat".to_string()], over_bound);
    let refusal = evaluate_command("cat public/file", &policy)
        .expect_err("an over-bound forbidden entry must refuse, not allow");
    assert!(matches!(
        refusal.reason,
        RefusalReason::PathMatchRefused { .. }
    ));
}

#[test]
fn a_redirect_only_segment_refuses_including_after_a_separator() {
    let root = Root::new("redirect-only");
    let policy = guard_policy(root.path(), &["cat"], &[]);
    // A redirect-only command is legal shell — the null command still
    // performs the redirection — so the evaluator cannot drop it: every
    // position refuses as unparseable rather than letting the target
    // escape the path deny.
    for command in [
        "> public/out",
        "cat public/file && > public/out",
        "cat public/file ; > public/out",
        "cat public/file | > public/out",
        "cat public/file\n> public/out",
        "cat public/file && &> public/out",
        "cat public/file && > secret/file",
    ] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} dropped a redirect-only segment"));
        assert!(
            matches!(refusal.reason, RefusalReason::Unparseable { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // A redirect missing its target refuses the same way at end of
    // input, `&>` included.
    for command in ["cat public/file && >", "cat public/file && &>"] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} allowed a targetless redirect"));
        assert!(
            matches!(refusal.reason, RefusalReason::Unparseable { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // An attached redirect on a real command is still checked, not refused.
    assert!(evaluate_command("cat public/file > public/out", &policy).is_ok());
    let refusal = evaluate_command(
        "cat public/file > secret/file",
        &guard_policy(root.path(), &["cat"], &["secret"]),
    )
    .expect_err("a redirect into a denied path still refuses");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn option_attached_values_are_deny_checked() {
    let root = Root::new("option-value");
    let policy = guard_policy(root.path(), &["git", "cat"], &["secret"]);
    // `=`-attached option values carry an operand the evaluator cannot
    // attribute to a known option, so the value is a deny candidate for
    // every command — `git --git-dir=secret` style spellings must not
    // bypass the forbidden rules.
    for command in [
        "git --git-dir=secret status",
        "cat --file=secret/file",
        // Short forms intentionally split at `=`: the tool's real
        // optarg is `=value`, so this check is over-deny on purpose —
        // both spellings are candidates, pinned below.
        "cat -f=secret/file",
        "cat --file=./secret/file",
        "cat --file=sub/../secret/file",
    ] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The exec vector takes the same path.
    let refusal = evaluate_argv(
        &[
            "git".to_string(),
            "--git-dir=secret".to_string(),
            "status".to_string(),
        ],
        &policy,
    )
    .expect_err("the argv form must deny the same way");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // The split spelling was already denied on the bare value token.
    let refusal = evaluate_command("cat --file secret/file", &policy)
        .expect_err("the split form still denies on the operand");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // A value that lands nowhere forbidden stays allowed, and an empty
    // value contributes no candidate.
    assert!(evaluate_command("cat --file=public/file", &policy).is_ok());
    assert!(evaluate_command("cat --format=plain", &policy).is_ok());
    assert!(evaluate_command("cat --file=", &policy).is_ok());
    // The `=` rule normalizes the wrapper attached-value spellings too:
    // `time -o=secret/log` denies on `secret`, same as `-osecret/log` —
    // one extraction rule for every `=` form, wrappers included.
    let refusal = evaluate_command(
        "time -o=secret/log cat public/file",
        &guard_policy(root.path(), &["cat"], &["secret"]),
    )
    .expect_err("the `=`-attached wrapper value must deny the same way");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // Post `--`, an `=`-carrying token is a literal operand filename,
    // not an option: `--file=secret` names `root/--file=secret` and is
    // checked whole, so it does not deny under the `secret` rule.
    assert!(evaluate_command("cat -- --file=secret", &policy).is_ok());
    let refusal = evaluate_command("cat -- secret", &policy)
        .expect_err("a literal denied operand after -- still refuses");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // The un-stripped remainder is a candidate too: a short-option
    // optarg keeps the `=` (`-o=path` hands the tool `=path`), so a
    // rule naming a leading-`=` path still denies.
    let policy = guard_policy(root.path(), &["cat", "time"], &["=secret"]);
    let refusal = evaluate_command("time -o=secret cat public/file", &policy)
        .expect_err("a leading-= rule must match the un-stripped optarg");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // An option value the matcher cannot evaluate fails closed like any
    // other candidate.
    let long = format!("--file=secret/{}", "x".repeat(MAX_PATH_BYTES));
    let refusal = evaluate_command(&format!("cat {long}"), &policy)
        .expect_err("an over-bound option value must refuse");
    assert!(matches!(
        refusal.reason,
        RefusalReason::PathMatchRefused { .. }
    ));
}

#[test]
fn attached_short_option_values_are_deny_checked() {
    let root = Root::new("short-option-value");
    let policy = guard_policy(root.path(), &["curl", "ssh", "git", "cat"], &["secret"]);
    // A short option takes its operand glued on (`-opath`, `-Fpath`,
    // `-Cpath`, `-ipath`) for every command, not only the wrapper
    // inventory — the evaluator cannot tell a cluster (`-xvf`) from an
    // option-with-value, so the tail past the first option letter is a
    // deny candidate the same way `=` values are.
    for command in [
        "curl -osecret/log",
        "ssh -Fsecret/config example",
        "git -Csecret status",
        "ssh -isecret/key example",
    ] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The option name is not always one char — `-MF`, `-include`,
    // `-classpath` spellings glue their value past a multi-char name.
    // The evaluator cannot know the name's length, so every suffix in
    // the option-name region (before the first `/`) is a candidate.
    let policy = guard_policy(root.path(), &["gcc", "java", "cat"], &["secret"]);
    for command in [
        "gcc -MFsecret/dep.d -c x.c",
        "gcc -includesecret/h -c x.c",
        "gcc -isystemsecret/inc -c x.c",
        "java -classpathsecret/dir Main",
    ] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The exec vector takes the same path.
    let refusal = evaluate_argv(
        &["curl".to_string(), "-osecret/log".to_string()],
        &guard_policy(root.path(), &["curl"], &["secret"]),
    )
    .expect_err("the argv form must deny the same way");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // The inner segment of a wrapper or a `sh -c` string is the same
    // check_paths path: the attached value cannot hide there either.
    let policy = guard_policy(root.path(), &["sudo", "bash", "curl"], &["secret"]);
    for command in ["sudo curl -osecret/log", "bash -c 'curl -osecret/log'"] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // A non-ASCII option letter cannot panic the suffix scan: `-ésecret`
    // is option `é` plus value `secret`.
    let refusal = evaluate_command(
        "cat -ésecret",
        &guard_policy(root.path(), &["cat"], &["secret"]),
    )
    .expect_err("a non-ASCII option letter still yields its tail");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // An attached value naming nothing forbidden stays allowed, and a
    // tail that only shares a component prefix is not a match.
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    assert!(evaluate_command("cat -opublic/log", &policy).is_ok());
    assert!(evaluate_command("cat -osecret2", &policy).is_ok());
    // A suffix deeper than the first `/` is inside the path, not an
    // option tail: `-Ia/secret` is `a/secret` (allowed under `secret`),
    // and a rule is never consulted on `secret` alone here.
    assert!(evaluate_command("cat -Ia/secret", &policy).is_ok());
    // `-` alone and a bare option letter carry no tail.
    assert!(evaluate_command("cat - -n public/file", &policy).is_ok());
    // `=`-spellings and the wrapper inventory still take their own arms.
    let refusal = evaluate_command("cat --file=secret/file", &policy)
        .expect_err("the `=` arm still denies on the value");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // A `--` long-option name is never a path candidate: `--secret` is
    // an option spelling, not the file `secret`.
    assert!(evaluate_command("cat --secret", &policy).is_ok());
    // Post-`--`, `-`-spellings are literal operands checked whole —
    // `-osecret` names `root/-osecret`, not `root/secret`.
    assert!(evaluate_command("cat -- -osecret", &policy).is_ok());
    // An attached value the matcher cannot evaluate fails closed.
    let long = format!("-osecret/{}", "x".repeat(MAX_PATH_BYTES));
    let refusal = evaluate_command(&format!("cat {long}"), &policy)
        .expect_err("an over-bound attached value must refuse");
    assert!(matches!(
        refusal.reason,
        RefusalReason::PathMatchRefused { .. }
    ));
    // The suffix scan is bounded at 32 candidates, but the bound fails
    // closed: a value glued past an option-name run the scan cannot
    // reach is never reported clear — a value-taking option letter can
    // sit at any position in the cluster (`ssh -<flags>Fpath`), so an
    // unchecked tail refuses rather than allowing.
    let at_bound = format!("cat -{}secret", "a".repeat(32));
    let refusal = evaluate_command(&at_bound, &policy)
        .expect_err("a value at the suffix bound must still deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    for name_len in [33usize, 64] {
        let glued = format!("cat -{}secret", "a".repeat(name_len));
        let refusal = evaluate_command(&glued, &policy)
            .expect_err("a glued value past the scan bound must refuse");
        assert!(
            matches!(refusal.reason, RefusalReason::PathMatchRefused { .. }),
            "{glued:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The same fail-closed bound applies when the path arrives
    // slash-bearing deep in a cluster: the unchecked tail refuses
    // before the segment can report allowed.
    let deep = format!("ssh -{}Fsecret/config example", "v".repeat(64));
    let refusal = evaluate_command(&deep, &guard_policy(root.path(), &["ssh"], &["secret"]))
        .expect_err("a glued value deep in a cluster must refuse");
    assert!(matches!(
        refusal.reason,
        RefusalReason::PathMatchRefused { .. }
    ));
    // A `/`-starting suffix ends the option-name region even past the
    // suffix bound: a region that fits the scan clears, and a clean
    // tail stays allowed.
    let fits = format!("cat -{}a/public", "a".repeat(32));
    assert!(evaluate_command(&fits, &policy).is_ok());
    // Cluster tails that hit nothing forbidden stay allowed — the
    // candidates are deny-only, so `-Wunused` does not trip a `secret`
    // rule on its `sed`/`ed`/`d` tails.
    assert!(
        evaluate_command(
            "gcc -Wunused -c x.c",
            &guard_policy(root.path(), &["gcc"], &["secret"],)
        )
        .is_ok()
    );
    // The over-deny posture is intentional and pinned: a rule naming a
    // cluster tail (`f` for `rm -rf`) denies the whole command, the
    // same fail-closed trade the `=` arm makes on un-stripped
    // remainders.
    let refusal = evaluate_command("rm -rf public", &guard_policy(root.path(), &["rm"], &["f"]))
        .expect_err("a cluster tail matching a rule must deny");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
}

#[test]
fn response_file_operands_are_deny_checked() {
    let root = Root::new("response-file-operand");
    // Many tools read a response file through a `@`-prefixed operand
    // (`gcc @rsp`, `javac @args`, `curl -d @data`): the path the tool
    // opens is the `@`-stripped name, which is a deny candidate the
    // same way `=` operand values are — the whole spelling is checked
    // too, so a `@`-literal filename keeps its existing verdict.
    let policy = guard_policy(root.path(), &["gcc", "javac", "curl", "cat"], &["secret"]);
    for command in [
        "gcc @secret/rsp -c x.c",
        "javac @secret/args",
        "curl -d @secret/data host",
        "cat @secret",
    ] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The argv form and the inner segment of a wrapper take the same
    // check_paths path.
    let refusal = evaluate_argv(
        &["gcc".to_string(), "@secret/rsp".to_string()],
        &guard_policy(root.path(), &["gcc"], &["secret"]),
    )
    .expect_err("the argv form must deny the same way");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    let refusal = evaluate_command(
        "sudo gcc @secret/rsp",
        &guard_policy(root.path(), &["sudo", "gcc"], &["secret"]),
    )
    .expect_err("a wrapper's inner segment must deny the same way");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // A `@`-name naming nothing forbidden stays allowed; a bare `@`
    // has no stripped name and keeps the whole-spelling check.
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    assert!(evaluate_command("cat @public/rsp", &policy).is_ok());
    assert!(evaluate_command("cat @", &policy).is_ok());
    // The `=` arm still wins for `@x=y` spellings; the file `x=y` is
    // covered by the whole-spelling candidate.
    assert!(evaluate_command("cat @x=y", &policy).is_ok());
    // Post-`--`, a `@`-spelling is a literal operand checked whole:
    // `@secret` names `root/@secret`, not `root/secret`.
    assert!(evaluate_command("cat -- @secret", &policy).is_ok());
}

#[test]
fn name_value_operands_are_checked_as_paths_and_values() {
    let root = Root::new("name-value-operand");
    // `NAME=value` is an env assignment only in command-word position;
    // after the program word the shell hands it to the command verbatim.
    // A file literally named `p=q` is a valid operand — `cat p=q` opens
    // it, and a symlink under that spelling must not skip the deny.
    std::os::unix::fs::symlink(root.path().join("secret/file"), root.path().join("p=q")).unwrap();
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    let refusal = evaluate_command("cat p=q", &policy)
        .expect_err("a NAME=value operand is a literal path to cat");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // The exec vector takes the same path.
    let refusal = evaluate_argv(&["cat".to_string(), "p=q".to_string()], &policy)
        .expect_err("the argv form must deny the same way");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // `key=value` operand grammars carry the path in the value — the
    // `dd if=`/`of=` spelling denies on the value even though the whole
    // token names a different (nonexistent) literal path.
    let policy = guard_policy(root.path(), &["dd"], &["secret"]);
    for command in ["dd of=secret/file", "dd if=secret/file of=public/out"] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // A `key=value` name need not be a shell identifier: `git -c` takes
    // dotted config keys whose values can name executables and paths,
    // and `k=v` grammars the evaluator cannot attribute are checked on
    // the value the same way.
    let policy = guard_policy(root.path(), &["git", "dd", "cat"], &["secret"]);
    for command in [
        "git -c core.sshCommand=secret/evil status",
        "git -c core.pager=secret/evil log",
        "cat notanenv=secret/file",
        "dd of=secret/x=y",
    ] {
        let refusal = evaluate_command(command, &policy)
            .unwrap_err_or_else(|| panic!("{command:?} bypassed the deny"));
        assert!(
            matches!(refusal.reason, RefusalReason::ForbiddenPath { .. }),
            "{command:?} refused for the wrong reason: {:?}",
            refusal.reason
        );
    }
    // The value splits on the FIRST `=`: `of=b=secret` hands dd the
    // value `b=secret` — not `secret` — so it stays allowed; splitting
    // on the last `=` would over-deny here and must not regress.
    assert!(evaluate_command("dd of=b=secret", &policy).is_ok());
    // The same operand rule reaches shell `-c` recursion.
    let policy = guard_policy(root.path(), &["bash", "dd"], &["secret"]);
    let refusal = evaluate_command("bash -c 'dd of=secret/file'", &policy)
        .expect_err("the -c recursion must deny the same way");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // Wrapper env-assignment operands are checked the same way: an env
    // value naming a forbidden path can redirect the inner command's
    // file resolution (`GIT_DIR`, `LD_PRELOAD`), so it fails closed.
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    let refusal = evaluate_command("env GIT_DIR=secret cat public/file", &policy)
        .expect_err("an env value naming a forbidden path fails closed");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // `env -- FOO=x cmd` puts the assignment after `--`: the outer
    // operand loop treats it as a literal operand (whole spelling only),
    // and unwrap hands it to the inner segment where it lands in
    // command-word position — EnvAssignmentPrefix refuses there. The
    // deny stays closed through that second path; pin the dependency so
    // teaching unwrap to strip post-`--` assignments cannot silently
    // reopen the value bypass.
    let refusal = evaluate_command("env -- GIT_DIR=secret cat public/file", &policy)
        .expect_err("a post-`--` env assignment refuses as an inner prefix");
    assert!(matches!(
        refusal.reason,
        RefusalReason::EnvAssignmentPrefix { .. }
    ));
    // Benign assignment-shaped operands stay allowed, and a rule that
    // literally names the `NAME=value` spelling still denies on the
    // whole token — a file with that name is a real operand path.
    assert!(evaluate_command("env FOO=bar cat public/file", &policy).is_ok());
    assert!(evaluate_command("cat FOO=bar", &policy).is_ok());
    let policy = guard_policy(root.path(), &["cat"], &["FOO=bar"]);
    let refusal = evaluate_command("cat FOO=bar", &policy)
        .expect_err("a rule naming the literal spelling still denies");
    assert!(matches!(
        refusal.reason,
        RefusalReason::ForbiddenPath { .. }
    ));
    // An operand the matcher cannot evaluate fails closed like any
    // other candidate — the whole `NAME=value` spelling is checked
    // first, so an over-bound token refuses there.
    let policy = guard_policy(root.path(), &["cat"], &["secret"]);
    let long = format!("A=secret/{}", "x".repeat(MAX_PATH_BYTES));
    let refusal = evaluate_command(&format!("cat {long}"), &policy)
        .expect_err("an over-bound operand must refuse");
    assert!(matches!(
        refusal.reason,
        RefusalReason::PathMatchRefused { .. }
    ));
}

#[test]
fn a_long_operand_refuses_under_a_configured_forbidden_list() {
    let root = Root::new("long-operand");
    // The evaluator cannot tell a data argument from a path spelling —
    // every operand is a candidate, and a candidate over the matcher's
    // bound cannot be cleared. Under a configured forbidden list a long
    // operand therefore refuses even when it names no denied path:
    // fail-closed over-refusal, pinned deliberately.
    let policy = guard_policy(root.path(), &["echo"], &["secret"]);
    let message = "x".repeat(MAX_PATH_BYTES + 1);
    let refusal = evaluate_command(&format!("echo {message}"), &policy)
        .expect_err("an over-bound operand must refuse under a forbidden list");
    assert!(matches!(
        refusal.reason,
        RefusalReason::PathMatchRefused { .. }
    ));
    // With no forbidden list there is nothing to match against: the
    // early return skips the candidate bound check entirely and the
    // same operand is allowed.
    let open = guard_policy(root.path(), &["echo"], &[]);
    assert!(evaluate_command(&format!("echo {message}"), &open).is_ok());
}
