//! Guarded command evaluation: per-segment pipeline allowlisting plus
//! canonical path deny matching through a closed wrapper inventory.
//!
//! This evaluator never executes anything. Given a shell-style command
//! string it parses segments, strips exactly the wrappers named in the
//! closed inventory (recursively and with a fixed depth), recursively
//! evaluates `sh`/`bash`/`dash`/`zsh -c` strings, and applies the path
//! matcher to every path-like argv token before a segment can be allowed.
//! Non-unwrappable executors (`xargs`, `find -exec`/`-execdir`,
//! `parallel`, ...) are matched on their own identity only: their argv is
//! constructed at runtime, so the evaluator never pretends to see inside.
//!
//! Anything the evaluator cannot statically evaluate is refused rather
//! than passed through: shell expansions (`$VAR`, `${...}`, `~`, glob
//! characters, brace expansion, command substitution inside double
//! quotes), wrapper options
//! that shift the inner command's resolution root (`env -C`, `sudo -D`,
//! `sudo -R`, `--chdir`, `--chroot`), and wrapper options outside the
//! closed per-wrapper inventory.
//!
//! This evaluator is not wired to a production call site in this
//! repository: the supervised seams spawn declared argv — the
//! operator-configured worker argv and the request-declared
//! `verification_argv` — behind the environment allowlist and, for
//! profiles carrying a sandbox primitive, namespace containment, so
//! the exec boundary here is that isolation rather than a per-command
//! gate. The evaluator exists for the boundary that owns
//! command-proposal evaluation: in the source deployment that is the
//! tool-call hook on the operations lane, which
//! `docs/source-workflow-audit.md` maps to a hooks.v1 stdin-boundary
//! checker. Choosing an in-repo seam — and the source a
//! `GuardPolicy`'s `allowed_commands` and `forbidden_paths` would be
//! built from — is an open integration decision, not a property of
//! this module.

use std::fmt;
use std::path::{Path, PathBuf};

use workloop_config::scope::{canonicalize_path, path_forbidden_rule};

/// The maximum number of wrappers one segment may nest. A wrapper found
/// at this depth is refused rather than passed through.
pub const MAX_WRAPPER_DEPTH: usize = 8;

/// The maximum number of pipeline/sequence segments one command may
/// carry. The whole command is refused before it is evaluated beyond the
/// bound.
pub const MAX_PIPELINE_SEGMENTS: usize = 128;

/// The maximum number of tokens one command string may produce.
pub const MAX_TOKENS: usize = 4096;

/// The maximum byte length of one command string (including shell `-c`
/// strings, which are separately bounded by the same value).
pub const MAX_COMMAND_BYTES: usize = 64 * 1024;

/// The maximum byte length of one token.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// The most attached-value suffixes one `-`-form option token yields as
/// deny candidates. A plausible glued option name is short (getopt uses
/// one char; `-MF`, `-include`, `-classpath` stay under ~16), so the
/// scan covers that region; an option-name region that runs past the
/// bound cannot be cleared — the token refuses rather than reporting
/// the unchecked tail not-forbidden.
const MAX_GLUED_OPTION_SUFFIXES: usize = 32;

/// The closed set of wrappers whose options and env assignments are
/// stripped before the inner argv is evaluated under the same rules.
pub const UNWRAPPABLE_WRAPPERS: &[&str] = &[
    "env", "nohup", "nice", "ionice", "stdbuf", "timeout", "time", "setsid", "sudo", "doas",
    "command", "builtin", "exec",
];

/// Shells whose `-c`/`--command` inline string is recursively evaluated
/// under the same allowlist and pipeline rules.
pub const SHELL_COMMAND_SHELLS: &[&str] = &["sh", "bash", "dash", "zsh"];

/// Executors that construct argv from input the evaluator cannot
/// statically see. They are never unwrapped; only their own identity is
/// eligible for an allowlist entry, and an empty allowlist denies them.
pub const NON_UNWRAPPABLE_EXECUTORS: &[&str] = &["xargs", "find", "parallel"];

/// Why a guarded command was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalReason {
    /// The command was empty or produced no segment.
    EmptyCommand,
    /// The command or one of its tokens exceeded a byte bound.
    OverBound { kind: &'static str },
    /// The command string could not be parsed into segments.
    Unparseable { detail: String },
    /// The command's segment count exceeded [`MAX_PIPELINE_SEGMENTS`].
    TooManySegments,
    /// A segment's command is not in the allowlist.
    CommandNotAllowed { command: String },
    /// A path-like token matched a global forbidden rule.
    ForbiddenPath { path: String, rule: String },
    /// The forbidden-path matcher refused to evaluate a path token: an
    /// over-bound or NUL-carrying candidate, or an entry list over its
    /// own bound. A path that cannot be checked is refused rather than
    /// allowed — reporting it clear would fail open on exactly the
    /// inputs the matcher's bounds reject.
    PathMatchRefused { path: String, detail: String },
    /// An argv word or redirect target carries a shell expansion
    /// (`$VAR`, `${...}`, `~`, a glob character, a brace `{a,b}`/`{a..b}`,
    /// or backticks inside double quotes) the evaluator cannot statically
    /// evaluate. The word is refused rather than matched literally, so a
    /// denied path cannot be delivered through an expansion.
    UnevaluableExpansion { token: String },
    /// A wrapper nested beyond [`MAX_WRAPPER_DEPTH`].
    WrapperDepthExceeded { wrapper: String, depth: usize },
    /// A wrapper had no inner command to evaluate.
    WrapperHasNoCommand { wrapper: String },
    /// A shell `-c` string could not be parsed.
    UnparseableShellCommand { shell: String, detail: String },
    /// A shell `-c`/`--command` form carried no inline command.
    ShellHasNoCommand { shell: String },
    /// A non-unwrappable executor was used without an allowlist entry for
    /// its own identity.
    ExecutorNotAllowed { executor: String },
    /// The program word is a `NAME=value` environment-assignment prefix:
    /// the shell would run the following word while the assignment's
    /// basename names a different command. Ambient env prefixes are not
    /// modeled — the `env` wrapper is the sanctioned spelling — so the
    /// segment refuses rather than match on the wrong identity.
    EnvAssignmentPrefix { token: String },
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCommand => f.write_str("empty command"),
            Self::OverBound { kind } => write!(f, "{kind} exceeds its bound"),
            Self::Unparseable { detail } => write!(f, "unparseable command: {detail}"),
            Self::TooManySegments => write!(
                f,
                "command has more than {MAX_PIPELINE_SEGMENTS} pipeline segments"
            ),
            Self::CommandNotAllowed { command } => {
                write!(f, "command '{command}' is not in the allowlist")
            }
            Self::ForbiddenPath { path, rule } => {
                write!(f, "path '{path}' matches forbidden rule '{rule}'")
            }
            Self::PathMatchRefused { path, detail } => {
                write!(f, "path '{path}' cannot be checked: {detail}")
            }
            Self::UnevaluableExpansion { token } => write!(
                f,
                "token '{token}' carries a shell expansion the evaluator cannot statically evaluate"
            ),
            Self::WrapperDepthExceeded { wrapper, depth } => write!(
                f,
                "wrapper '{wrapper}' exceeds the {MAX_WRAPPER_DEPTH} wrapper depth bound (at {depth})"
            ),
            Self::WrapperHasNoCommand { wrapper } => {
                write!(f, "wrapper '{wrapper}' has no inner command")
            }
            Self::UnparseableShellCommand { shell, detail } => {
                write!(f, "shell '{shell}' -c string is unparseable: {detail}")
            }
            Self::ShellHasNoCommand { shell } => {
                write!(f, "shell '{shell}' -c form has no inline command")
            }
            Self::ExecutorNotAllowed { executor } => write!(
                f,
                "non-unwrappable executor '{executor}' is not in the allowlist (default deny)"
            ),
            Self::EnvAssignmentPrefix { token } => write!(
                f,
                "environment-assignment prefix '{token}' is not statically evaluable; use the env wrapper"
            ),
        }
    }
}

/// One refused segment. The rendered segment is the string the refusal
/// names, so a pipeline refusal identifies the segment that failed rather
/// than the whole composed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRefusal {
    /// 1-based segment position in the outer command.
    pub segment_index: usize,
    /// The rendered denied segment.
    pub segment: String,
    /// The command identity the refusal concerns (wrapper-inner when the
    /// failing command was unwrapped).
    pub command: String,
    /// The typed reason.
    pub reason: RefusalReason,
}

impl fmt::Display for CommandRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "segment {} '{}' refused: {}",
            self.segment_index, self.segment, self.reason
        )
    }
}

impl std::error::Error for CommandRefusal {}

/// The policy a guarded command is evaluated under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardPolicy {
    /// Root that relative path arguments resolve against.
    pub root: PathBuf,
    /// Allowlist entries. A single token matches a command name; an entry
    /// with multiple tokens matches an argv prefix. An empty allowlist
    /// denies every command: an unknown command is never admitted by
    /// omission.
    pub allowed_commands: Vec<String>,
    /// Global forbidden path entries, matched after canonicalization.
    pub forbidden_paths: Vec<String>,
    /// Per-policy wrapper depth bound. Defaults to
    /// [`MAX_WRAPPER_DEPTH`]; a larger value is clamped to keep the
    /// evaluator bounded.
    pub max_wrapper_depth: usize,
}

/// Alias kept alongside the policy's more descriptive name.
pub type CommandPolicy = GuardPolicy;

impl GuardPolicy {
    /// Build a policy. An empty allowlist denies every command.
    pub fn new(
        root: impl Into<PathBuf>,
        allowed_commands: Vec<String>,
        forbidden_paths: Vec<String>,
    ) -> Self {
        Self {
            root: root.into(),
            allowed_commands,
            forbidden_paths,
            max_wrapper_depth: MAX_WRAPPER_DEPTH,
        }
    }

    /// Build a closed policy. Identical to [`Self::new`]: an empty
    /// allowlist is already default-deny.
    pub fn deny_all(
        root: impl Into<PathBuf>,
        allowed_commands: Vec<String>,
        forbidden_paths: Vec<String>,
    ) -> Self {
        Self::new(root, allowed_commands, forbidden_paths)
    }

    /// Evaluate `command` under this policy.
    pub fn evaluate(&self, command: &str) -> Result<(), CommandRefusal> {
        evaluate_command(command, self)
    }

    /// The effective wrapper depth bound, clamped at the hard maximum.
    pub fn wrapper_depth(&self) -> usize {
        self.max_wrapper_depth.min(MAX_WRAPPER_DEPTH)
    }
}

/// Evaluate `command` under `policy`.
pub fn evaluate_command(command: &str, policy: &GuardPolicy) -> Result<(), CommandRefusal> {
    if command.len() > MAX_COMMAND_BYTES {
        return Err(CommandRefusal {
            segment_index: 0,
            segment: String::new(),
            command: String::new(),
            reason: RefusalReason::OverBound {
                kind: "command string",
            },
        });
    }
    let (segments, _operators) = parse_command(command).map_err(|detail| CommandRefusal {
        segment_index: 0,
        segment: command.trim().to_string(),
        command: String::new(),
        reason: RefusalReason::Unparseable { detail },
    })?;
    if segments.is_empty() {
        return Err(CommandRefusal {
            segment_index: 0,
            segment: String::new(),
            command: String::new(),
            reason: RefusalReason::EmptyCommand,
        });
    }
    if segments.len() > MAX_PIPELINE_SEGMENTS {
        return Err(CommandRefusal {
            segment_index: 0,
            segment: String::new(),
            command: String::new(),
            reason: RefusalReason::TooManySegments,
        });
    }
    for (index, segment) in segments.iter().enumerate() {
        evaluate_segment(segment, index + 1, 0, policy)?;
    }
    Ok(())
}

/// Convenience predicate: `true` only when the command is allowed.
pub fn is_allowed(command: &str, policy: &GuardPolicy) -> bool {
    evaluate_command(command, policy).is_ok()
}

/// Convenience predicate: the refusal when the command is denied.
pub fn is_denied(command: &str, policy: &GuardPolicy) -> Option<CommandRefusal> {
    evaluate_command(command, policy).err()
}

/// Evaluate one argv vector (already split, no shell operators) under
/// `policy`. Useful for callers that receive a direct exec vector rather
/// than a command string. The same token, byte, and count bounds
/// [`evaluate_command`] enforces apply here: a direct exec vector is not
/// a way around the resource bounds. Tokens are literal argv — no shell
/// expansion runs on an exec vector — so they are matched as written.
pub fn evaluate_argv(argv: &[String], policy: &GuardPolicy) -> Result<(), CommandRefusal> {
    if argv.is_empty() {
        return Err(CommandRefusal {
            segment_index: 0,
            segment: String::new(),
            command: String::new(),
            reason: RefusalReason::EmptyCommand,
        });
    }
    let over_bound = |kind: &'static str| CommandRefusal {
        segment_index: 0,
        segment: String::new(),
        command: String::new(),
        reason: RefusalReason::OverBound { kind },
    };
    if argv.len() > MAX_TOKENS {
        return Err(over_bound("argv token count"));
    }
    for token in argv {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(over_bound("argv token"));
        }
    }
    let rendered = argv.join(" ");
    if rendered.len() > MAX_COMMAND_BYTES {
        return Err(over_bound("command string"));
    }
    let segment = Segment {
        argv: argv.to_vec(),
        redirects: Vec::new(),
        rendered,
        unevaluable: None,
    };
    evaluate_segment(&segment, 1, 0, policy)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Segment {
    argv: Vec<String>,
    redirects: Vec<String>,
    rendered: String,
    /// The first argv word or redirect target carrying a shell expansion
    /// the evaluator cannot statically evaluate, if any. Set only by the
    /// command-string tokenizer: a direct exec vector is already literal.
    unevaluable: Option<String>,
}

/// One tokenized argv word. `expandable` marks a word carrying a shell
/// expansion the evaluator cannot statically evaluate — parameter
/// expansion (`$VAR`, `${...}`, `$'...'`, `$"..."`, `$((...))`), tilde
/// expansion in expandable position, glob characters (`*`, `?`, `[`),
/// brace expansion (`{a,b}`, `{a..b}`), or command substitution inside
/// double quotes. Quoting is honored: `'$VAR'` is literal and stays
/// unmarked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Word {
    text: String,
    expandable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(Word),
    Separator,
    Redirect,
}

fn parse_command(command: &str) -> Result<(Vec<Segment>, usize), String> {
    let tokens = tokenize(command)?;
    build_segments(tokens)
}

fn tokenize(command: &str) -> Result<Vec<Token>, String> {
    if command.len() > MAX_COMMAND_BYTES {
        return Err("command string exceeds its bound".into());
    }
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut expandable = false;
    // Whether the current word has begun — an empty quoted pair `''`/`""`
    // leaves the buffer empty but still starts a word, so a `#` after it
    // is a literal character for the shell, not a comment.
    let mut word_begun = false;
    let mut chars = command.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    fn flush(
        tokens: &mut Vec<Token>,
        word: &mut String,
        expandable: &mut bool,
        word_begun: &mut bool,
    ) -> Result<(), String> {
        if !word.is_empty() {
            if word.len() > MAX_TOKEN_BYTES {
                return Err("token exceeds its byte bound".into());
            }
            tokens.push(Token::Word(Word {
                text: std::mem::take(word),
                expandable: std::mem::take(expandable),
            }));
            if tokens.len() > MAX_TOKENS {
                return Err("command has too many tokens".into());
            }
        }
        *expandable = false;
        *word_begun = false;
        Ok(())
    }

    /// Whether the character after a `$` starts an expansion the
    /// evaluator cannot statically evaluate: parameter expansion
    /// (`$VAR`, `${...}`, positional and special parameters), command
    /// substitution `$(...`, arithmetic `$((...`, or the `$'...'`/`$"..."`
    /// quoting forms. Inside double quotes only expansion forms are
    /// unevaluable — `$'`/`$"` are literal there.
    fn expansion_follows(
        chars: &mut std::iter::Peekable<std::str::Chars>,
        in_quotes: bool,
    ) -> bool {
        let Some(&c) = chars.peek() else {
            return false;
        };
        matches!(c, '{' | '(' | '@' | '*' | '#' | '?' | '$' | '!' | '-')
            || c.is_ascii_alphanumeric()
            || c == '_'
            || (!in_quotes && matches!(c, '\'' | '"'))
    }

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                word.push(c);
            }
            continue;
        }
        if in_double {
            match c {
                '"' => in_double = false,
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err("unterminated escape in double quotes".into());
                    };
                    match next {
                        // Backslash-newline is a line continuation even
                        // inside quotes: the pair is removed.
                        '\n' => {}
                        '$' | '`' | '"' | '\\' => word.push(next),
                        // Before any other character the backslash is
                        // literal — the word keeps both characters.
                        other => {
                            word.push('\\');
                            word.push(other);
                        }
                    }
                }
                // Command substitution and parameter expansion still
                // expand inside double quotes; they cannot be evaluated.
                '`' => {
                    expandable = true;
                    word.push(c);
                }
                '$' if expansion_follows(&mut chars, true) => {
                    expandable = true;
                    word.push(c);
                }
                _ => word.push(c),
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                word_begun = true;
            }
            '"' => {
                in_double = true;
                word_begun = true;
            }
            '\\' => {
                let Some(next) = chars.next() else {
                    return Err("unterminated escape".into());
                };
                // A shell removes backslash-newline as a line
                // continuation; every other escaped character is a
                // literal part of the word.
                if next != '\n' {
                    word.push(next);
                }
            }
            '(' | ')' => {
                return Err("shell grouping/substitution is not statically evaluable".into());
            }
            '`' => {
                return Err("command substitution is not statically evaluable".into());
            }
            // Parameter, command-substitution, and quoting expansions:
            // the evaluator sees the token, not its value.
            '$' if expansion_follows(&mut chars, false) => {
                expandable = true;
                word.push(c);
            }
            // Tilde expansion applies at word start and (in assignment
            // context) after `=` or `:`; other positions are literal.
            '~' if word.is_empty() || word.ends_with('=') || word.ends_with(':') => {
                expandable = true;
                word.push(c);
            }
            // Filename globbing expands against the live directory; the
            // evaluator cannot know which paths it produces.
            '*' | '?' | '[' => {
                expandable = true;
                word.push(c);
            }
            // Brace expansion (`{a,b}`, `{a..b}`) expands an unquoted
            // word into several argv words; the evaluator cannot
            // enumerate them, so the word is refused like a glob.
            '{' | '}' => {
                expandable = true;
                word.push(c);
            }
            '#' if word.is_empty() && !word_begun => {
                // A shell comment runs to the end of the line — but only
                // at a true word start: after an empty quoted pair `''`
                // the `#` is a literal word character to the shell.
                for next in chars.by_ref() {
                    if next == '\n' {
                        flush(&mut tokens, &mut word, &mut expandable, &mut word_begun)?;
                        tokens.push(Token::Separator);
                        break;
                    }
                }
            }
            '|' => {
                flush(&mut tokens, &mut word, &mut expandable, &mut word_begun)?;
                if chars.peek() == Some(&'|') {
                    chars.next();
                }
                tokens.push(Token::Separator);
            }
            '&' => {
                flush(&mut tokens, &mut word, &mut expandable, &mut word_begun)?;
                if chars.peek() == Some(&'&') {
                    chars.next();
                } else if chars.peek() == Some(&'>') {
                    // `&>` is a redirection; consume the `>` and treat the
                    // next word as a redirect target.
                    chars.next();
                    tokens.push(Token::Redirect);
                    continue;
                }
                tokens.push(Token::Separator);
            }
            ';' => {
                flush(&mut tokens, &mut word, &mut expandable, &mut word_begun)?;
                tokens.push(Token::Separator);
            }
            '<' | '>' => {
                flush(&mut tokens, &mut word, &mut expandable, &mut word_begun)?;
                // Consume the remaining redirection punctuation (`>>`,
                // `>&`, `<>`, ...). The target is the next word.
                while matches!(chars.peek(), Some('<') | Some('>') | Some('&')) {
                    chars.next();
                }
                tokens.push(Token::Redirect);
            }
            '\n' => {
                // An unquoted newline separates commands like `;`. A
                // run of newlines — or one adjacent to an explicit
                // operator — is one boundary, not an empty segment:
                // `a |\nb` is a shell line continuation, `a\n;b` stays
                // a refusal at segment build.
                let had_word = !word.is_empty();
                flush(&mut tokens, &mut word, &mut expandable, &mut word_begun)?;
                if had_word || !matches!(tokens.last(), Some(Token::Separator)) {
                    tokens.push(Token::Separator);
                }
            }
            c if c.is_whitespace() => {
                flush(&mut tokens, &mut word, &mut expandable, &mut word_begun)?;
            }
            _ => word.push(c),
        }
    }
    if in_single || in_double {
        return Err("unterminated quote".into());
    }
    flush(&mut tokens, &mut word, &mut expandable, &mut word_begun)?;
    Ok(tokens)
}

fn build_segments(tokens: Vec<Token>) -> Result<(Vec<Segment>, usize), String> {
    let mut segments = Vec::new();
    let mut argv: Vec<String> = Vec::new();
    let mut redirects: Vec<String> = Vec::new();
    let mut unevaluable: Option<String> = None;
    let mut expect_redirect = false;
    let mut separators = 0usize;
    let mut ended_on_separator = false;

    fn finish(
        segments: &mut Vec<Segment>,
        argv: &mut Vec<String>,
        redirects: &mut Vec<String>,
        unevaluable: &mut Option<String>,
        ended_on_separator: &mut bool,
    ) {
        if !argv.is_empty() {
            let rendered = render_segment(argv, redirects);
            segments.push(Segment {
                argv: std::mem::take(argv),
                redirects: std::mem::take(redirects),
                rendered,
                unevaluable: unevaluable.take(),
            });
            *ended_on_separator = false;
        }
    }

    for token in tokens {
        match token {
            Token::Word(word) => {
                if word.expandable && unevaluable.is_none() {
                    unevaluable = Some(word.text.clone());
                }
                if expect_redirect {
                    redirects.push(word.text);
                    expect_redirect = false;
                } else {
                    argv.push(word.text);
                }
            }
            Token::Redirect => {
                if expect_redirect {
                    return Err("redirection has no target".into());
                }
                expect_redirect = true;
            }
            Token::Separator => {
                if expect_redirect {
                    return Err("redirection has no target".into());
                }
                if argv.is_empty() && !redirects.is_empty() {
                    return Err("redirection has no command".into());
                }
                if argv.is_empty() && ended_on_separator {
                    // Repeated `;;` is not a segment the evaluator can
                    // reason about; refuse rather than drop it.
                    return Err("empty pipeline segment".into());
                }
                finish(
                    &mut segments,
                    &mut argv,
                    &mut redirects,
                    &mut unevaluable,
                    &mut ended_on_separator,
                );
                separators += 1;
                ended_on_separator = true;
            }
        }
    }
    if expect_redirect {
        return Err("redirection has no target".into());
    }
    if argv.is_empty() && !redirects.is_empty() {
        // The same refusal the Separator arm applies mid-command: a
        // redirect-only trailing segment is legal shell (the null
        // command still performs the redirection), so it cannot be
        // dropped — its target must never escape the path deny.
        return Err("redirection has no command".into());
    }
    finish(
        &mut segments,
        &mut argv,
        &mut redirects,
        &mut unevaluable,
        &mut ended_on_separator,
    );
    Ok((segments, separators))
}

fn render_segment(argv: &[String], redirects: &[String]) -> String {
    let mut rendered = argv.join(" ");
    for target in redirects {
        if !rendered.is_empty() {
            rendered.push(' ');
        }
        rendered.push_str("> ");
        rendered.push_str(target);
    }
    rendered
}

fn evaluate_segment(
    segment: &Segment,
    segment_index: usize,
    depth: usize,
    policy: &GuardPolicy,
) -> Result<(), CommandRefusal> {
    // A word carrying a shell expansion is refused before any matching:
    // the evaluator cannot know which path it resolves to, so matching
    // it literally would let a denied path pass through an expansion.
    if let Some(token) = &segment.unevaluable {
        return Err(refusal(
            segment,
            segment_index,
            segment.argv.first().cloned().unwrap_or_default(),
            RefusalReason::UnevaluableExpansion {
                token: token.clone(),
            },
        ));
    }
    check_paths(segment, segment_index, policy)?;
    let Some(program) = segment.argv.first() else {
        return Err(refusal(
            segment,
            segment_index,
            String::new(),
            RefusalReason::EmptyCommand,
        ));
    };
    // A leading `NAME=value` word is an environment-assignment prefix,
    // not the program: the shell would run the following word while the
    // assignment's basename names a different command. The evaluator
    // does not model ambient env prefixes — refuse rather than match on
    // the wrong identity.
    if is_env_assignment(program) {
        return Err(refusal(
            segment,
            segment_index,
            program.clone(),
            RefusalReason::EnvAssignmentPrefix {
                token: program.clone(),
            },
        ));
    }
    let name = program_name(program);
    // A path-qualified program word (`./tool`, `/abs/tool`) resolves
    // the file directly — it never goes through PATH — so it is neither
    // unwrapped nor allowlisted on its basename: only a literal
    // allowlist entry admits it.
    let path_qualified = program.contains('/');

    if !path_qualified && SHELL_COMMAND_SHELLS.contains(&name.as_str()) {
        match shell_inline_command(&segment.argv[1..]) {
            ShellCommand::NotRequested => {
                return evaluate_allowlist(segment, segment_index, &name, policy);
            }
            ShellCommand::Missing => {
                return Err(refusal(
                    segment,
                    segment_index,
                    name.clone(),
                    RefusalReason::ShellHasNoCommand { shell: name },
                ));
            }
            ShellCommand::Inline(inline) => {
                if inline.len() > MAX_COMMAND_BYTES {
                    return Err(refusal(
                        segment,
                        segment_index,
                        inline.to_string(),
                        RefusalReason::OverBound {
                            kind: "shell -c string",
                        },
                    ));
                }
                if depth >= policy.wrapper_depth() {
                    return Err(refusal(
                        segment,
                        segment_index,
                        name.clone(),
                        RefusalReason::WrapperDepthExceeded {
                            wrapper: name.clone(),
                            depth,
                        },
                    ));
                }
                let (inner, _) = parse_command(inline).map_err(|detail| {
                    refusal(
                        segment,
                        segment_index,
                        name.clone(),
                        RefusalReason::UnparseableShellCommand {
                            shell: name.clone(),
                            detail,
                        },
                    )
                })?;
                if inner.is_empty() {
                    return Err(refusal(
                        segment,
                        segment_index,
                        name.clone(),
                        RefusalReason::ShellHasNoCommand {
                            shell: name.clone(),
                        },
                    ));
                }
                if inner.len() > MAX_PIPELINE_SEGMENTS {
                    return Err(refusal(
                        segment,
                        segment_index,
                        name.clone(),
                        RefusalReason::TooManySegments,
                    ));
                }
                for inner_segment in &inner {
                    evaluate_segment(inner_segment, segment_index, depth + 1, policy)?;
                }
                return Ok(());
            }
        }
    }

    if !path_qualified && UNWRAPPABLE_WRAPPERS.contains(&name.as_str()) {
        if depth >= policy.wrapper_depth() {
            return Err(refusal(
                segment,
                segment_index,
                name.clone(),
                RefusalReason::WrapperDepthExceeded {
                    wrapper: name.clone(),
                    depth,
                },
            ));
        }
        let inner_argv = unwrap(&name, &segment.argv).map_err(|detail| {
            refusal(
                segment,
                segment_index,
                name.clone(),
                RefusalReason::Unparseable { detail },
            )
        })?;
        let Some(inner_argv) = inner_argv else {
            return Err(refusal(
                segment,
                segment_index,
                name.clone(),
                RefusalReason::WrapperHasNoCommand {
                    wrapper: name.clone(),
                },
            ));
        };
        let rendered = inner_argv.join(" ");
        let inner = Segment {
            argv: inner_argv,
            redirects: Vec::new(),
            rendered,
            // An expandable word would already have refused this segment
            // above; the inner argv shares the same words.
            unevaluable: None,
        };
        return evaluate_segment(&inner, segment_index, depth + 1, policy);
    }

    evaluate_allowlist(segment, segment_index, &name, policy)
}

fn evaluate_allowlist(
    segment: &Segment,
    segment_index: usize,
    name: &str,
    policy: &GuardPolicy,
) -> Result<(), CommandRefusal> {
    if NON_UNWRAPPABLE_EXECUTORS.contains(&name) {
        // Matched on its own identity only; never unwrapped.
        if !allowlist_matches(segment, name, &policy.allowed_commands) {
            return Err(refusal(
                segment,
                segment_index,
                name.to_string(),
                RefusalReason::ExecutorNotAllowed {
                    executor: name.to_string(),
                },
            ));
        }
        return Ok(());
    }
    if allowlist_matches(segment, name, &policy.allowed_commands) {
        return Ok(());
    }
    Err(refusal(
        segment,
        segment_index,
        name.to_string(),
        RefusalReason::CommandNotAllowed {
            command: name.to_string(),
        },
    ))
}

fn allowlist_matches(segment: &Segment, name: &str, allowed: &[String]) -> bool {
    let program = segment.argv[0].as_str();
    // A path-qualified program word is admitted only by a literal
    // entry: basename matching models PATH resolution, which a
    // `/`-carrying spelling never goes through.
    let path_qualified = program.contains('/');
    allowed.iter().any(|entry| {
        let entry = entry.trim();
        if entry.is_empty() {
            return false;
        }
        if entry.contains(char::is_whitespace) {
            let Ok(pattern) = tokenize(entry) else {
                return false;
            };
            let pattern: Vec<String> = pattern
                .into_iter()
                .filter_map(|token| match token {
                    Token::Word(word) => Some(word.text),
                    _ => None,
                })
                .collect();
            return !pattern.is_empty()
                && pattern.len() <= segment.argv.len()
                && pattern
                    .iter()
                    .zip(segment.argv.iter())
                    .all(|(want, have)| want == have);
        }
        if let Some(prefix) = entry.strip_suffix('*') {
            if path_qualified {
                // A name-only prefix describes PATH entries; only a
                // path-bearing prefix may admit a `/`-spelled program.
                return prefix.contains('/') && program.starts_with(prefix);
            }
            return name.starts_with(prefix) || segment.rendered.starts_with(prefix);
        }
        if path_qualified {
            return entry == program;
        }
        let entry_name = program_name(entry);
        entry_name == name || entry == program
    })
}

fn check_paths(
    segment: &Segment,
    segment_index: usize,
    policy: &GuardPolicy,
) -> Result<(), CommandRefusal> {
    if policy.forbidden_paths.is_empty() {
        return Ok(());
    }
    let name = program_name(segment.argv.first().map(String::as_str).unwrap_or_default());
    let deny = |candidate: &str| -> Result<(), CommandRefusal> {
        let candidate_path = Path::new(candidate);
        match path_forbidden_rule(&policy.root, candidate_path, &policy.forbidden_paths) {
            Ok(Some(rule)) => {
                let display = canonicalize_path(&policy.root, candidate_path)
                    .display()
                    .to_string();
                Err(refusal(
                    segment,
                    segment_index,
                    segment.argv.first().cloned().unwrap_or_default(),
                    RefusalReason::ForbiddenPath {
                        path: display,
                        rule,
                    },
                ))
            }
            Ok(None) => Ok(()),
            // A candidate the matcher refuses to evaluate (over the path
            // byte bound or NUL-carrying) — or an entry list over its own
            // bound — cannot be cleared, so the segment refuses rather
            // than reporting the path not-forbidden. Every operand is a
            // candidate, so an over-bound data argument refuses the same
            // way: the evaluator cannot tell it apart from a path.
            Err(detail) => Err(refusal(
                segment,
                segment_index,
                segment.argv.first().cloned().unwrap_or_default(),
                RefusalReason::PathMatchRefused {
                    path: candidate.to_string(),
                    detail,
                },
            )),
        }
    };
    // The program word itself is a path when it carries a separator:
    // `./secret/tool` resolves the file directly, never via PATH, so it
    // must clear the same deny as any operand. A bare name is a PATH
    // lookup, not a root-relative path, and is not checked here.
    if let Some(program) = segment.argv.first()
        && program.contains('/')
    {
        deny(program)?;
    }
    let mut operands = false;
    for token in segment.argv.iter().skip(1).map(String::as_str) {
        if token == "--" {
            operands = true;
            continue;
        }
        if operands {
            // Past the end-of-options marker every token is an operand:
            // a `-`-prefixed or `NAME=value` spelling is a literal path
            // here, not an option.
            if token != "-" {
                deny(token)?;
            }
            continue;
        }
        // An `=`-attached option value (`--opt=value`, `-o=value`)
        // carries an operand for every command, not only the wrapper
        // inventory — the evaluator cannot attribute it to a known
        // option, so the value is checked more aggressively than a
        // bare operand. It denies only when it lands on a forbidden
        // rule; an empty value contributes nothing.
        if token.starts_with('-')
            && let Some((head, value)) = token.split_once('=')
            && !value.is_empty()
        {
            deny(value)?;
            // A short-option optarg keeps the `=` (`-o=path` hands the
            // tool `=path` literally), so the un-stripped remainder is
            // a candidate too — a rule may name a leading-`=` path.
            deny(&token[head.len()..])?;
            continue;
        }
        // A `=` in a non-dash operand may carry a path the command
        // resolves: `key=value` operand grammars (`dd of=`, `git -c`
        // config values), env data that redirects the inner command's
        // resolution (`env GIT_DIR=`), and spellings like `NAME=value`
        // that are env assignments only in command-word position —
        // after the program word the shell hands them to the command
        // verbatim (`cat p=q` opens a file named `p=q`). The evaluator
        // cannot attribute the value to a known grammar, so both the
        // whole spelling and a non-empty value are candidates — the
        // same posture as `=`-attached option values above.
        if let Some((_, value)) = token.split_once('=') {
            deny(token)?;
            if !value.is_empty() {
                deny(value)?;
            }
            continue;
        }
        // A path operand attached to a `-`-form wrapper option
        // (`doas -C/path`, `time -o/path`, `env -C/path`) is checked on
        // its value; the option's own spelling is not a path. The
        // `=`-spellings are already handled above.
        if let Some(value) = attached_path_operand(&name, token) {
            deny(value)?;
            continue;
        }
        // A single-dash token may carry an attached option value
        // (`-opath`, `-Ipath`, `-Cpath`), and the option name is not
        // always one char (`-MFdep`, `-include`, `-classpath`). The
        // evaluator cannot distinguish a cluster (`-xvf`) from an
        // option-with-value, so every suffix beginning inside the
        // option-name region — the run between `-` and the first `/`,
        // since option names carry no separator — is a deny candidate,
        // the same aggressive posture as `=` values: a suffix denies
        // only when it lands on a forbidden rule. The scan is bounded at
        // MAX_GLUED_OPTION_SUFFIXES, but a value-taking option letter
        // can sit at any position in the cluster (`ssh -<flags>Fpath`),
        // so an option-name region that runs past the bound leaves the
        // tail unchecked — the token refuses rather than reporting it
        // not-forbidden. `-` and a bare `-x` carry no tail;
        // `--`-spellings take their value by `=` (handled above) or as
        // the next operand. Suffixes past the first `/` sit inside the
        // path itself and would over-deny (`-Ia/secret` is `a/secret`,
        // not `secret`), so the scan ends at the first `/`-starting
        // suffix.
        if token.starts_with('-') && !token.starts_with("--") {
            let mut emitted = false;
            for (scanned, (index, _)) in token.char_indices().skip(2).enumerate() {
                if token.as_bytes()[index] == b'/' {
                    // The `/`-starting suffix ends the option-name
                    // region even past the suffix bound: the region was
                    // fully scanned, so nothing is left unchecked.
                    deny(&token[index..])?;
                    emitted = true;
                    break;
                }
                if scanned >= MAX_GLUED_OPTION_SUFFIXES {
                    return Err(refusal(
                        segment,
                        segment_index,
                        segment.argv.first().cloned().unwrap_or_default(),
                        RefusalReason::PathMatchRefused {
                            path: token.to_string(),
                            detail: format!(
                                "option tail exceeds the {MAX_GLUED_OPTION_SUFFIXES} glued-suffix bound"
                            ),
                        },
                    ));
                }
                deny(&token[index..])?;
                emitted = true;
            }
            if emitted {
                continue;
            }
        }
        // A `@`-prefixed operand names a response file in tool grammars
        // that support it (`gcc @rsp`, `javac @args`, `curl -d @data`):
        // the tool opens the path after the `@`, which stays a literal
        // component of the spelling (`@secret` never matches a `secret`
        // rule). Both the whole spelling and the `@`-stripped name are
        // candidates — the same posture as `=` operands above.
        if let Some(file) = token.strip_prefix('@')
            && !file.is_empty()
        {
            deny(token)?;
            deny(file)?;
            continue;
        }
        if !path_candidate(token) {
            continue;
        }
        deny(token)?;
    }
    for token in segment.redirects.iter().map(String::as_str) {
        deny(token)?;
    }
    Ok(())
}

/// The path operand attached to a `-`-form wrapper option, when the
/// option is known to take a path value: `env -CPATH`,
/// `sudo -DPATH`/`-RPATH`, `doas -CPATH` (config file), and
/// `time -oPATH` (output file). The value is matched against the
/// forbidden rules even though unwrap refuses the resolution-root-
/// shifting options outright — a forbidden value names the better
/// refusal reason, and a path that stays (`doas -C`, `time -o`) is
/// checked rather than silently skipped. `=`-spellings with a non-empty
/// value are handled by the generic `=`-check above; an empty one
/// (`-C=`, `-o=`) still reaches here and yields `"="` as the candidate.
fn attached_path_operand<'a>(name: &str, token: &'a str) -> Option<&'a str> {
    let value = match name {
        "env" => token.strip_prefix("-C"),
        "sudo" => token
            .strip_prefix("-D")
            .or_else(|| token.strip_prefix("-R")),
        "doas" => token.strip_prefix("-C"),
        "time" => token.strip_prefix("-o"),
        _ => None,
    }?;
    // A bare option token (`-C`, `-o`) takes its value from the next
    // token, which is already an ordinary candidate.
    if value.is_empty() {
        return None;
    }
    Some(value)
}

fn path_candidate(token: &str) -> bool {
    if token.is_empty() || token == "-" {
        return false;
    }
    if token.starts_with('-') && token != "-" {
        return false;
    }
    // Path-like spellings the deny matcher must always inspect. Bare
    // names are also inspected: a configured bare rule is a valid
    // relative path and must not be bypassed by omitting `./`.
    // `=`-carrying operands never reach here — they are checked on the
    // whole spelling and the value before this gate.
    true
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn refusal(
    segment: &Segment,
    segment_index: usize,
    command: String,
    reason: RefusalReason,
) -> CommandRefusal {
    CommandRefusal {
        segment_index,
        segment: segment.rendered.clone(),
        command,
        reason,
    }
}

fn program_name(program: &str) -> String {
    let trimmed = program.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

enum ShellCommand<'a> {
    NotRequested,
    Missing,
    Inline(&'a str),
}

fn shell_inline_command(args: &[String]) -> ShellCommand<'_> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            return ShellCommand::NotRequested;
        }
        if arg == "-c" || arg == "--command" {
            return match args.get(index + 1) {
                Some(inline) => ShellCommand::Inline(inline),
                None => ShellCommand::Missing,
            };
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('c') {
            return match args.get(index + 1) {
                Some(inline) => ShellCommand::Inline(inline),
                None => ShellCommand::Missing,
            };
        }
        if let Some(inline) = arg.strip_prefix("--command=") {
            return ShellCommand::Inline(inline);
        }
        index += 1;
    }
    ShellCommand::NotRequested
}

/// Strip a wrapper's own options and env assignments, returning the inner
/// argv. `Ok(None)` means the wrapper had no inner command.
fn unwrap(name: &str, argv: &[String]) -> Result<Option<Vec<String>>, String> {
    let mut index = 1;
    while index < argv.len() {
        let arg = &argv[index];
        if arg == "--" {
            index += 1;
            break;
        }
        if is_env_assignment(arg) {
            index += 1;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            if name == "timeout" {
                // The first non-option after timeout's own options is the
                // required duration; skip it, then the next non-option is
                // the inner command.
                index += 1;
            }
            break;
        }
        let consumed = wrapper_option(name, argv, index)?;
        match consumed {
            OptionValue::None => index += 1,
            OptionValue::Next => {
                if index + 1 >= argv.len() {
                    return Err(format!("wrapper '{name}' option '{arg}' has no value"));
                }
                index += 2;
            }
            OptionValue::NoCommand => return Ok(None),
        }
    }
    if index >= argv.len() {
        return Ok(None);
    }
    Ok(Some(argv[index..].to_vec()))
}

enum OptionValue {
    None,
    Next,
    NoCommand,
}

/// Options that change the resolution root the inner command's relative
/// paths resolve against are refused in every spelling (split, attached,
/// `=`-attached): the evaluator models exactly one root, so an option
/// that silently shifts it would leave inner relative paths resolved
/// under a root the deny matcher never sees.
fn root_shifting(name: &str, arg: &str) -> Result<OptionValue, String> {
    Err(format!(
        "wrapper '{name}' option '{arg}' shifts the inner command's resolution root and is not statically evaluable"
    ))
}

fn unknown_option(name: &str, arg: &str) -> Result<OptionValue, String> {
    Err(format!("wrapper '{name}' has unknown option '{arg}'"))
}

fn wrapper_option(name: &str, argv: &[String], index: usize) -> Result<OptionValue, String> {
    let arg = argv[index].as_str();
    let next_arg = argv.get(index + 1).map(String::as_str);
    let takes_next = |value: Option<&str>| -> Result<OptionValue, String> {
        value
            .map(|_| OptionValue::Next)
            .ok_or_else(|| format!("wrapper '{name}' option '{arg}' has no value"))
    };
    match name {
        "env" => {
            if matches!(
                arg,
                "-i" | "-0" | "-v" | "--ignore-environment" | "--null" | "--debug"
            ) {
                return Ok(OptionValue::None);
            }
            if arg == "-u" || arg == "--unset" {
                return takes_next(next_arg);
            }
            if arg.starts_with("-C") || arg == "--chdir" || arg.starts_with("--chdir=") {
                return root_shifting(name, arg);
            }
            if arg.starts_with("--unset=") || arg.starts_with("-u") {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "nohup" => {
            if matches!(arg, "--help" | "--version") {
                Ok(OptionValue::None)
            } else {
                unknown_option(name, arg)
            }
        }
        "nice" => {
            if matches!(arg, "--adjustment" | "-n") {
                return takes_next(next_arg);
            }
            if arg.starts_with("--adjustment=")
                || arg.starts_with("-n")
                || (arg.starts_with('-') && arg[1..].chars().all(|c| c.is_ascii_digit()))
                || matches!(arg, "--help" | "--version")
            {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "ionice" => {
            if matches!(arg, "-c" | "-n" | "--class" | "--classdata") {
                return takes_next(next_arg);
            }
            if matches!(arg, "-p" | "--pid") {
                // Operating on an existing PID has no inner argv.
                return Ok(OptionValue::NoCommand);
            }
            if arg.starts_with("--class=")
                || arg.starts_with("--classdata=")
                || arg.starts_with("--pid=")
                || arg.starts_with("-c")
                || arg.starts_with("-n")
            {
                return Ok(OptionValue::None);
            }
            if arg.starts_with("-p") {
                return Ok(OptionValue::NoCommand);
            }
            unknown_option(name, arg)
        }
        "stdbuf" => {
            if matches!(arg, "-i" | "-o" | "-e" | "--input" | "--output" | "--error") {
                return takes_next(next_arg);
            }
            if arg.starts_with("-i")
                || arg.starts_with("-o")
                || arg.starts_with("-e")
                || arg.starts_with("--input=")
                || arg.starts_with("--output=")
                || arg.starts_with("--error=")
            {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "timeout" => {
            if matches!(arg, "-s" | "--signal" | "-k" | "--kill-after") {
                return takes_next(next_arg);
            }
            if arg.starts_with("--signal=")
                || arg.starts_with("--kill-after=")
                || arg.starts_with("-s")
                || arg.starts_with("-k")
                || matches!(
                    arg,
                    "--foreground" | "--preserve-status" | "-v" | "--verbose"
                )
            {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "time" => {
            if matches!(arg, "-o" | "--output" | "-f" | "--format") {
                return takes_next(next_arg);
            }
            if arg.starts_with("--output=")
                || arg.starts_with("--format=")
                || arg.starts_with("-o")
                || arg.starts_with("-f")
                || matches!(
                    arg,
                    "-p" | "-v" | "-a" | "-q" | "--append" | "--verbose" | "--quiet"
                )
            {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "setsid" => {
            if matches!(
                arg,
                "-c" | "--ctty" | "-f" | "--fork" | "-w" | "--wait" | "-V" | "--version" | "--help"
            ) {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "sudo" => {
            if matches!(
                arg,
                "-u" | "-g"
                    | "-h"
                    | "-p"
                    | "-C"
                    | "-T"
                    | "-r"
                    | "-t"
                    | "-U"
                    | "--user"
                    | "--group"
                    | "--host"
                    | "--prompt"
                    | "--close-from"
                    | "--command-timeout"
                    | "--role"
                    | "--type"
                    | "--other-user"
            ) {
                return takes_next(next_arg);
            }
            if arg.starts_with("-D")
                || arg.starts_with("-R")
                || arg == "--chdir"
                || arg == "--chroot"
                || arg.starts_with("--chdir=")
                || arg.starts_with("--chroot=")
            {
                return root_shifting(name, arg);
            }
            if arg.starts_with("--user=")
                || arg.starts_with("--group=")
                || arg.starts_with("--host=")
                || arg.starts_with("--prompt=")
                || arg.starts_with("--close-from=")
                || arg.starts_with("--command-timeout=")
                || arg.starts_with("--role=")
                || arg.starts_with("--type=")
                || arg.starts_with("--other-user=")
                || ["-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U"]
                    .iter()
                    .any(|option| arg.starts_with(option) && arg.len() > option.len())
            {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "doas" => {
            if matches!(arg, "-u" | "-C" | "-a") {
                return takes_next(next_arg);
            }
            if arg.starts_with("-u") || arg.starts_with("-C") || arg.starts_with("-a") {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "command" => {
            if matches!(arg, "-p" | "-v" | "-V") {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        "builtin" => unknown_option(name, arg),
        "exec" => {
            if arg == "-a" {
                return takes_next(next_arg);
            }
            if arg.starts_with("-a") {
                return Ok(OptionValue::None);
            }
            unknown_option(name, arg)
        }
        _ => Err(format!("'{name}' is not in the closed wrapper inventory")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_refuses_unbalanced_quotes() {
        assert!(tokenize("echo 'unterminated").is_err());
    }

    #[test]
    fn pipeline_segments_are_split_independently() {
        let (segments, _) = parse_command("git grep x | awk '{print}' | head").unwrap();
        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0].argv, vec!["git", "grep", "x"]);
        assert_eq!(segments[1].argv, vec!["awk", "{print}"]);
        assert_eq!(segments[2].argv, vec!["head"]);
    }

    #[test]
    fn wrapper_options_and_env_assignments_are_stripped_recursively() {
        let policy = GuardPolicy::new(std::env::temp_dir(), vec!["cat".to_string()], Vec::new());
        assert!(evaluate_command("sudo env FOO=1 nice -n 2 timeout 5 cat ok", &policy).is_ok());
    }

    #[test]
    fn a_hash_after_an_empty_quote_is_a_word_character_not_a_comment() {
        // `cat ''#;rm -rf secret/file`: the `''` pair starts a word, so
        // the shell reads `#` literally and the `;` still separates —
        // argv `cat #` then `rm -rf secret/file`. Treating `#` as a
        // comment would hide the second segment from evaluation.
        let root = std::env::temp_dir();
        let policy = GuardPolicy::new(
            root.clone(),
            vec!["cat".to_string()],
            vec!["secret".to_string()],
        );
        let refusal = evaluate_command("cat ''#;rm -rf secret/file", &policy)
            .expect_err("the segment after ';' must be evaluated");
        assert_eq!(refusal.segment_index, 2);
        // An empty double-quoted pair behaves the same way.
        let refusal = evaluate_command("cat \"\"#;rm -rf secret/file", &policy)
            .expect_err("the segment after ';' must be evaluated");
        assert_eq!(refusal.segment_index, 2);
        // A `#` at a real word start is still a comment.
        assert!(evaluate_command("cat ok # comment", &policy).is_ok());
        assert!(evaluate_command("cat ''#literal", &policy).is_ok());
    }

    #[test]
    fn brace_expansion_is_refused_as_unevaluable() {
        // `cat {secret,public}/file` expands to `cat secret/file
        // public/file` in the shell — matching the literal token would
        // leave the forbidden path unchecked.
        let root = std::env::temp_dir();
        let policy = GuardPolicy::new(
            root.clone(),
            vec!["cat".to_string()],
            vec!["secret".to_string()],
        );
        let refusal = evaluate_command("cat {secret,public}/file", &policy)
            .expect_err("brace expansion is refused");
        assert!(matches!(
            refusal.reason,
            RefusalReason::UnevaluableExpansion { .. }
        ));
        // A range form expands the same way.
        assert!(evaluate_command("cat {1..9}/file", &policy).is_err());
        // Quoted braces are literal and stay evaluable.
        assert!(evaluate_command("cat '{a,b}'", &policy).is_ok());
        assert!(evaluate_command("cat \"{a,b}\"", &policy).is_ok());
    }

    #[test]
    fn unquoted_braces_are_refused_even_inside_executor_argv() {
        // `find -exec ... {}` uses `{}` as find's own replacement string —
        // the shell passes it literally — but the evaluator refuses every
        // unquoted brace spelling the same way it refuses an unclosed `[`
        // (fail-closed). Quoting `'{}'` keeps the idiom usable.
        let root = std::env::temp_dir();
        let policy = GuardPolicy::new(
            root.clone(),
            vec!["find".to_string()],
            vec!["secret".to_string()],
        );
        assert!(evaluate_command("find . -exec cat '{}' \\;", &policy).is_ok());
        let refusal = evaluate_command("find . -exec cat {} \\;", &policy)
            .expect_err("unquoted braces are refused");
        assert!(matches!(
            refusal.reason,
            RefusalReason::UnevaluableExpansion { .. }
        ));
    }

    #[test]
    fn non_unwrappable_executors_are_default_deny() {
        let root = std::env::temp_dir();
        let policy = GuardPolicy::new(root, Vec::new(), Vec::new());
        assert!(evaluate_command("xargs rm", &policy).is_err());
        let policy = GuardPolicy::new(std::env::temp_dir(), vec!["xargs".to_string()], Vec::new());
        assert!(evaluate_command("xargs rm", &policy).is_ok());
    }
}
