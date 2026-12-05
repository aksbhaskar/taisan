# Per-change security review — PR #637 (runtime-neutral worker shim)

- **Reviewed head**: `5983cad0` (branch `issue-635-runtime-neutral-worker-shim`,
  including the version-probe contract fix recorded below).
- **Reviewer**: operator-driven converge pass against the shadow verdict
  `c59a1482c3ef` on `471e836990a6`, 2026-12-06.
- **Scope**: `crates/taisan-worker-claude` refactor — new
  `src/runtime_adapter.rs` (`RuntimeAdapter` trait, closed `AdapterKind`
  registry behind `--adapter`) and `src/runtime_adapter/claude.rs`
  (the claude runtime surface moved verbatim out of the shim), the
  shim's `runtime_environment`/launch/env-strip rework, the bounded
  version-probe collection fix, `docs/worker-protocol.md` normative
  text edits, and the new `docs/runtime-adapter-contract.md`.
- **Required tier**: `review-policy.md` "Review required" —
  `docs/worker-protocol.md` is a named normative-security-text surface,
  and the diff reworks credential-environment construction and the
  runtime launch path (credential-adjacent surfaces).

## Invariants checked at the settling code

- **Credential env names stay adapter-scoped and are still stripped
  from verification commands.** The runtime credential is read by the
  shim (`runtime_environment`) and handed to `adapter.environment()`;
  the claude adapter maps it to `ANTHROPIC_API_KEY` and the endpoint to
  `ANTHROPIC_BASE_URL` — the same mapping v0.4 spelled inline. The
  verification environment drops `GH_TOKEN`/`GITHUB_TOKEN` plus every
  `adapter.credential_env_names()` member (claude: `ANTHROPIC_API_KEY`),
  equivalent to the prior hard-coded filter.
- **The credential value never widens in scope.** It flows only into
  the one runtime child's env vector (`env_clear` + explicit envs at
  spawn); the shim's own process env, verification commands, logs, and
  `report.json` do not observe it. `runtime.log` remains bounded by
  `max_log_bytes`.
- **Proxy spelling is still last-wins.** `proxy_endpoint` replaces the
  supervisor's `HTTPS_PROXY`/`https_proxy` pair in the env vector
  (pinned by `proxy_endpoint_replaces_the_supervisor_pair_in_the_env_vector`).
- **Adapter selection is fail-closed.** `--adapter` resolves against a
  closed `AdapterKind` registry; an unknown name refuses at argument
  parse, before any process is spawned. The default (`claude`) keeps
  the v0.4 launch surface byte-identical: same argv construction
  (`-p`, `--output-format stream-json`, `--max-turns`, `--mcp-config`,
  `--permission-mode`, `Bash(git *)` allowlist), same stdin prompt
  delivery, same stream-json result extraction — so the deployed
  `worker_argv`/`taisan-claude-runtime` configuration is unaffected.
- **The version probe stays bounded and fail-closed.** Deadline
  (`VERSION_PROBE_SECONDS`), 8 KiB output cap, post-exit 500 ms grace,
  and process-group kill on timeout are unchanged. The collection stop
  condition now requires a *complete non-empty line* — matching the
  normative contract — instead of "any newline", which could cut off
  after a leading blank line and misreport `empty --version output`.
  A partial unterminated tail still does not satisfy the stop
  condition; disconnect ends collection and the parse takes the first
  non-empty line of whatever arrived.

## Findings and dispositions

- **docs — probe/contract wording mismatch** (verdict `c59a1482c3ef`,
  `runtime-adapter-contract.md:52-55`): the doc promised the first
  non-empty stdout line while the probe stopped at any newline.
  **Resolved in-change** — `has_non_empty_line` requires a terminated
  non-blank line before the early stop; unit test
  `has_non_empty_line_waits_past_leading_blanks` pins the edge cases.
- **docs — missing per-change review record** (same verdict,
  `worker-protocol.md:188`): **resolved by this record.**

No unresolved findings against the change. Out-of-scope items
(`AGENTS.md` "Out of scope": vulnerabilities in the spawned runtime
binaries, hostile same-UID writers) are unchanged by this refactor.
