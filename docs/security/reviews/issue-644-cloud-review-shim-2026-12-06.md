# Per-change security review — issue #644 (cloud-review worker shim)

- **Reviewed head**: `6205806` (branch `issue-644-cloud-review-shim` —
  the shim, the manifest-review finding fixes `3d1a769`, and the
  shadow-review convergence commits `12877b8`/`6205806`). The record
  was originally pinned at `3d1a769`; the later convergence deltas
  were re-reviewed against the same checklist and the pin advanced —
  re-verified surface: cwctl timeout classification (`cwctl_fail`),
  bounded bundle-member reads (`walk`), `read_bounded` symlink/
  regular-file gate, and the bindings-member `fake_root` forwarding.
  This record file itself is the only content not covered by the pin
  (it cannot name its own hash).
- **Reviewer**: implementer self-review against
  `docs/security/audit-checklist.md`, scoped to the new crate; an
  independent manifest-match pass (OpenCode `reviewer`, six findings,
  all closed in `3d1a769`) and two shadow-review rounds (six + five
  findings, all closed in `12877b8`/`6205806`) are recorded in the
  review-loop findings ledger.
- **Scope**: the new crate `crates/taisan-worker-cloud-review`
  (`main.rs`, `lane.rs`, `procutil.rs`, `report.rs`), `Cargo.lock`,
  and `docs/cloud-review-shim.md`. No existing production crate or
  normative-security-text file is modified.
- **Required tier**: `review-policy.md` "Review required" — the diff
  adds a file read/write path over a credential-adjacent tree (reads
  the staged runtime-auth file; writes a scratch SA-key copy) and
  constructs credential-bearing child environments.

## Invariants checked at the settling code

- **Credential fan-out is least-privilege and never inherited.**
  `procutil::run_inner` spawns with `env_clear()` plus the
  `ambient_env_sanitized()` denylist base (`GH_*`, `GITHUB_*`,
  `GOOGLE_APPLICATION_CREDENTIALS{,_JSON}`,
  `CLOUDSDK_*`, `CW_*`/`CWCTL_*` lane/mint names — prefix classes, so
  new names in a class are denied too), then overlays the per-child
  additions: `GH_TOKEN` only for `gh`/`coding-worker` children;
  `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE`/`GOOGLE_APPLICATION_CREDENTIALS`
  (pointing at the scratch file, not the value) plus the `CW_*`
  endpoint vars only for `cwctl`. The delegate child gets neither —
  pinned by
  `procutil::tests::child_env_never_inherits_denied_names` and
  `lane::tests::child_envs_scope_secrets_least_privilege`.
- **The staged runtime-auth file is parsed, not trusted.**
  `load_creds` bounds it at `MAX_AUTH_BYTES` and requires
  `KEY=VALUE` lines; unknown keys are dropped. No value ever reaches
  argv, `report.json`, or `runtime.log` (the log records tool names
  and outcome tails only).
- **Secret material at rest is 0600 from creation.** `write_private`
  uses `create_new` + `mode(0o600)` (no write-then-chmod window), and
  `run_review` removes `gcp-key.json` on every lane exit. A stale
  scratch cannot be silently re-read: `create_new` fails closed.
- **The Worker outputs stay the only trusted channel.** `report.json`
  is written once by the shim for the review role, echoes request
  identity verbatim, digests over the canonical body, and degrades
  through the same bounded-failure path as the reference shim; on the
  delegate path the delegate owns `out/` and the shim only re-checks
  `report.json` *after* the killed child is provably dead
  (`delegate_deadline_writes_limit_report_only_when_absent`).
- **Every lane failure is a typed report — no silent fallback.**
  `LaneFail` carries only closed §6.2 (status, reason) pairs; the
  collected-documents table is pinned by
  `lane::tests::collected_outcomes_map_to_closed_reason_pairs`. A
  malformed/moved review target, missing bindings, or absent
  credential refuses before any submission.
- **Bounded waits everywhere.** Every child runs under a wall-clock
  bound clamped to the request deadline with process-group kill; pipe
  readers drain to EOF (no EPIPE wedge) while forwarding at most
  cap+8 KiB to memory; `runtime.log` is capped by `max_log_bytes`.
- **Bundle integrity before upload.** `write_manifest` walks regular
  files only — symlinks and specials refuse — and `verify-bundle`
  re-binds request↔capture↔snapshot before `submit` runs.

## Findings and dispositions

- **env inheritance past the denylist** (manifest review FIND-002):
  `run_inner` merged the sanitized set on top of an inherited
  environment, so a deny-listed name in the shim's own env would have
  ridden into every child. **Resolved in-change** — `env_clear()` +
  sanitized base; regression test spawns `env` under poisoned parent
  env.
- **Delegate EPIPE death past 8 KiB output** (FIND-003): readers
  stopped reading at cap, closing the pipe. **Resolved** — drain to
  EOF regardless of capture cap; regression test writes 64 KiB with
  `out_cap=0`.
- **Bound-vs-deadline misclassification on status poll** (FIND-004):
  a single `cwctl status` timeout reported `deadline_reached` while
  the request still had budget. **Resolved** — bound-hits re-poll;
  only the loop-top deadline check owns `limit_reached`.
- **Umask window + leftover SA key** (FIND-005): see the third
  invariant above. **Resolved** — atomic 0600 create + lane-end
  removal.
- **Coverage claims wider than the tests** (FIND-006, FIND-001):
  manifest metadata and INV↔test mapping corrected; `check_pull_pins`
  extracted and unit-covered.

## Accepted residuals (declared, not waived silently)

- A cloud run orphaned past the request deadline keeps consuming Cloud
  Run budget until its own `timeout_seconds`; `cwctl cancel` is
  attempted best-effort.
- `gcloud` auth relies on `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE`;
  tool versions lacking it need the `CLOUDSDK_CONFIG` fallback —
  reachable via the opt-in `cloud_review.cloudsdk_config` bindings
  member naming a bound pre-activated config dir (ambient values stay
  deny-listed; recorded in `docs/cloud-review-shim.md` and the
  invariants ledger).
- The shim is the Worker — per AGENTS "Out of scope", code running
  inside the Worker beyond containment's bounds is not defended
  against; egress is the endpoint's CONNECT proxy allowlist.
