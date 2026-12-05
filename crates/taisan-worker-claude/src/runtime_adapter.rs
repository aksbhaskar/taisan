//! The neutral shim↔runtime boundary
//! (`docs/runtime-adapter-contract.md`).
//!
//! The shim owns everything mechanical about an Invocation: request
//! parsing, the workspace and credential mounts, the deadline and the
//! bounded `runtime.log`, the declared verification argv, and
//! `report.json`. What a *runtime* needs to be launched — its flag
//! spelling, its credential and endpoint environment mapping, and the
//! dialect its stdout speaks — lives behind this trait so a second
//! runtime can be added without touching shim code. `--adapter <name>`
//! selects from the closed [`AdapterKind`] registry; `claude` is the
//! default and preserves the shim's historical behavior exactly.

use std::path::Path;

use crate::ProviderConfig;

pub(crate) mod claude;

/// The neutral inputs an adapter needs to spell the runtime's argv
/// tail. Everything here is already bound or validated by the shim;
/// the adapter translates, it does not re-decide.
pub(crate) struct LaunchSpec<'a> {
    /// The request's workspace grant — read-only roles get the
    /// runtime's own no-edit posture where one exists.
    pub read_only: bool,
    /// `request.budget.max_turns`, spelled however the runtime names
    /// its turn bound.
    pub max_turns: u64,
    /// The provider contract's `model`, when configured.
    pub model: Option<&'a str>,
    /// The shim's commit helper spelled as an argv prefix — the only
    /// git-write surface a writer runtime may be granted.
    pub produce_commit: &'a str,
    /// The Invocation's out dir: the only writable place an adapter
    /// may stage runtime config files.
    pub out_dir: &'a Path,
}

/// The neutral result an adapter extracts from the runtime's output
/// stream — the runtime's self-report, which the shim records as
/// `runtime_usage` and consults for the max-turns reason. Claims the
/// shim mechanically owns — exit status, the produced `HEAD`, check
/// outcomes, the bounded log — never come from this struct.
#[derive(Default)]
pub(crate) struct AdapterResult {
    /// The runtime's own outcome label (`success`,
    /// `error_max_turns`, ...) when its dialect carries one.
    pub subtype: Option<String>,
    /// The runtime's own error verdict.
    pub is_error: bool,
    /// The runtime's final text — the only place a `taisan-result`
    /// block may live.
    pub result_text: String,
    pub turns: Option<u64>,
    pub elapsed_ms: Option<u64>,
}

/// One runtime adapter: the per-runtime translation behind the
/// neutral boundary. Stateful across a run — `observe_stdout_line`
/// accumulates what `result` later reports — so each `run` holds its
/// own instance.
pub(crate) trait RuntimeAdapter {
    /// The `--adapter` selector; also the `<name>` in the shim's
    /// declared worker identity `taisan-worker-<name>`.
    fn name(&self) -> &'static str;
    /// The runtime product label for the declaration's
    /// `runtime.product` and the report's
    /// `runtime_usage.runtime_product`.
    fn product(&self) -> &'static str;
    /// argv0 used when `worker_argv` names no `--runtime`.
    fn default_runtime(&self) -> &'static str;
    /// The probe argv appended to `runtime_argv` for `describe` and
    /// the supervisor's `--version` preflight.
    fn version_args(&self) -> &'static [&'static str] {
        &["--version"]
    }
    /// Translate the invocation into the argv tail appended after
    /// `runtime_argv`. May stage adapter-owned config files under
    /// `spec.out_dir`; nothing else may be written.
    fn launch_argv(&self, spec: &LaunchSpec) -> Result<Vec<String>, String>;
    /// Map the staged credential and the provider contract onto the
    /// runtime child's environment. `env` is the shim's own filtered
    /// environment — publication credentials already stripped — and
    /// the adapter edits it in place: add, replace, or remove pairs.
    fn environment(
        &self,
        env: &mut Vec<(String, String)>,
        credential: Option<&str>,
        provider: &ProviderConfig,
    );
    /// Env names the adapter may set that carry the runtime
    /// credential. Verification commands never receive them.
    fn credential_env_names(&self) -> &'static [&'static str];
    /// Consume one bounded stdout line — at most `MAX_STREAM_LINE`
    /// bytes, newline included. Lines arrive in order; stderr never
    /// reaches this hook.
    fn observe_stdout_line(&mut self, line: &[u8]);
    /// The result the adapter extracted — called once, after the
    /// runtime exits and the stream drains.
    fn result(&self) -> AdapterResult;
    /// Whether a runtime-reported `subtype` means the runtime stopped
    /// on its own turn bound — the shim reports it as the neutral
    /// `max_turns_reached` reason.
    fn maps_max_turns(&self, subtype: &str) -> bool;
}

/// The worker identity the declaration and the workspace manifest
/// carry: the shim's own name for the bound runtime adapter.
pub(crate) fn worker_id(adapter: &dyn RuntimeAdapter) -> String {
    format!("taisan-worker-{}", adapter.name())
}

/// The closed adapter registry. A name absent here is a parse-time
/// refusal — a mistyped selector must never silently reshape the
/// launch, the same rule every `worker_argv` flag already obeys.
#[derive(Clone, Copy, Default)]
pub(crate) enum AdapterKind {
    #[default]
    Claude,
}

impl AdapterKind {
    pub(crate) fn select(name: &str) -> Result<Self, String> {
        match name {
            "claude" => Ok(Self::Claude),
            other => Err(format!("unknown adapter '{other}' (supported: claude)")),
        }
    }

    pub(crate) fn instance(self) -> Box<dyn RuntimeAdapter> {
        match self {
            Self::Claude => Box::new(claude::Claude::default()),
        }
    }
}
