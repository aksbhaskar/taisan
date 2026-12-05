//! The `claude` adapter: the Claude Code CLI in headless mode
//! (`claude -p --output-format stream-json`). This is the shim's
//! historical runtime surface extracted behind [`RuntimeAdapter`]
//! unchanged — same flags, same environment mapping, same stream-json
//! result scan.

use std::fs;

use serde_json::Value;

use crate::{
    ProviderConfig,
    runtime_adapter::{AdapterResult, LaunchSpec, RuntimeAdapter},
};

#[derive(Default)]
pub(crate) struct Claude {
    /// The most recent `{"type":"result"}` event seen on stdout —
    /// claude emits its terminal state as stream-json, and a later
    /// result supersedes an earlier one.
    last_result: Option<Value>,
}

impl RuntimeAdapter for Claude {
    fn name(&self) -> &'static str {
        "claude"
    }

    fn product(&self) -> &'static str {
        "claude-code"
    }

    fn default_runtime(&self) -> &'static str {
        "claude"
    }

    fn launch_argv(&self, spec: &LaunchSpec) -> Result<Vec<String>, String> {
        // Claude Code merges ambient MCP configuration unless an
        // explicit config is pinned — a strict empty config keeps the
        // runtime's tool surface to what the flags below grant.
        let mcp_path = spec.out_dir.join("taisan-empty-mcp.json");
        fs::write(&mcp_path, b"{\"mcpServers\":{}}\n").map_err(|e| format!("mcp config: {e}"))?;
        let mut argv = vec![
            "-p".into(),
            "--output-format".into(),
            "stream-json".into(),
            "--max-turns".into(),
            spec.max_turns.to_string(),
            "--strict-mcp-config".into(),
            "--mcp-config".into(),
            mcp_path.to_string_lossy().into_owned(),
            // Read-only roles run in plan mode so the runtime's edit
            // tools are denied even where containment is unavailable;
            // writers may edit and make local git commits only.
            "--permission-mode".into(),
            if spec.read_only {
                "plan"
            } else {
                "acceptEdits"
            }
            .into(),
        ];
        if !spec.read_only {
            // The only git write the tool layer admits is the helper:
            // enumerated per-subcommand `Bash(git ...)` rules match on
            // argv prefix, so `git -C <dir> commit` and `cd <dir> &&
            // git commit` forms were denied and writers burned paid
            // turns failing to produce a commit (#590). The remaining
            // grants are read-only plumbing for inspection;
            // `Bash(git *)` would also admit push/fetch/remote/config,
            // and the "local commits" promise must hold at the tool
            // layer, not on credentials being absent.
            let git_tools = [
                "blame",
                "cat-file",
                "describe",
                "diff",
                "for-each-ref",
                "grep",
                "log",
                "ls-files",
                "ls-tree",
                "rev-parse",
                "shortlog",
                "show",
                "status",
            ];
            argv.push("--allowedTools".into());
            argv.push(format!("Bash({})", spec.produce_commit));
            argv.push(format!("Bash({}:*)", spec.produce_commit));
            for sub in git_tools {
                argv.push(format!("Bash(git {sub}:*)"));
            }
        }
        if let Some(model) = spec.model {
            argv.extend(["--model".into(), model.to_string()]);
        }
        Ok(argv)
    }

    fn environment(
        &self,
        env: &mut Vec<(String, String)>,
        credential: Option<&str>,
        provider: &ProviderConfig,
    ) {
        if let Some(token) = credential {
            env.retain(|(k, _)| k != "ANTHROPIC_API_KEY");
            env.push(("ANTHROPIC_API_KEY".into(), token.to_string()));
        }
        if let Some(endpoint) = provider.endpoint.as_deref() {
            env.push(("ANTHROPIC_BASE_URL".into(), endpoint.to_string()));
        }
        if let Some(proxy) = provider.proxy_endpoint.as_deref() {
            // The adapter owns the runtime child's proxy endpoint: the
            // contract's `proxy_endpoint` member replaces the
            // supervisor's relay URL outright — one pair, not a
            // duplicate that leaves the winner to env ordering. Under
            // containment only loopback and the bound supervisor socket
            // are reachable, so the override can route inside the
            // sandbox but can never widen egress past the supervisor's
            // CONNECT allowlist (docs/runtime-bindings.md).
            env.retain(|(k, _)| !k.eq_ignore_ascii_case("https_proxy"));
            env.push(("HTTPS_PROXY".into(), proxy.to_string()));
            env.push(("https_proxy".into(), proxy.to_string()));
        }
    }

    fn credential_env_names(&self) -> &'static [&'static str] {
        &["ANTHROPIC_API_KEY"]
    }

    fn observe_stdout_line(&mut self, line: &[u8]) {
        // stream-json speaks NDJSON: the run's terminal state is the
        // last `{"type":"result"}` event.
        if let Ok(v) = serde_json::from_slice::<Value>(line)
            && v.get("type").and_then(|t| t.as_str()) == Some("result")
        {
            self.last_result = Some(v);
        }
    }

    fn result(&self) -> AdapterResult {
        let Some(result) = &self.last_result else {
            return AdapterResult::default();
        };
        AdapterResult {
            subtype: result
                .get("subtype")
                .and_then(|v| v.as_str())
                .map(String::from),
            is_error: result
                .get("is_error")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            result_text: result
                .get("result")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            turns: result.get("num_turns").and_then(|v| v.as_u64()),
            elapsed_ms: result.get("duration_ms").and_then(|v| v.as_u64()),
        }
    }

    fn maps_max_turns(&self, subtype: &str) -> bool {
        subtype == "error_max_turns"
    }
}
