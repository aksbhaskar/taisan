# Per-change security review — PR #529 (gh spawn ETXTBSY retry + drain-grace bound)

- **Scope**: branch `issue-526-agent` — `crates/workloop-github/src/gh_cli.rs`
  (bounded ETXTBSY spawn retry; pipe-drain grace capped at the call deadline)
  and `crates/workloop-github/tests/gh_cli_transport.rs` (retry-path transport
  tests).
- **Required tier**: `gh_cli.rs` is a trust-boundary surface listed in
  `../review-policy.md` (credential-adjacent transport; `ResolvedCredential`
  flows through `token_override`).
- **Verdict**: no unresolved security findings. The change only tightens
  bounds — it adds no credential surface, no output/log path, and no new
  process behavior beyond retrying a transient exec refusal.

## Assessment

- **ETXTBSY retry** (`spawn_with_retry`): retries a spawn refusal at most 10
  times at 25 ms intervals, and only while the retry delay still fits inside
  the call's own deadline. Every other spawn error surfaces immediately as
  `ApiError::Refused` — the failure-classification contract is unchanged, so
  a genuinely busy or missing `gh` binary still refuses instead of
  degenerating into a silent stall. The retry cannot extend authorized
  runtime; it can only consume it.
- **Drain-grace bound** (`flush_readers`): the post-exit pipe-drain grace is
  now `min(now + 2s, deadline)` — a descendant holding a pipe open can no
  longer push a call past its anchor. Reader detachment and partial-buffer
  semantics are unchanged.
- **Credential path**: untouched. `token_override` handling, header
  construction, and the redacted-`Debug` contract on `ResolvedCredential`
  are not modified; the retry carries no new error text that could echo
  material.
- **Test additions**: stub-driven transport tests exercise the retry seam
  (counter-based `gh` stub) and a unit test pins the flush bound against a
  stuck reader; no test weakens an existing assertion.

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| docs: trust-boundary change lacked a `docs/security/reviews/` record | Resolved — this record | this file |
| bug: `gh_cli_transport.rs:1533` shared-deadline test could not meet `elapsed < HOLD_MS + TIMEOUT_MS` because the unbounded drain grace could extend the call | Resolved in-change — the grace now spends the call's deadline budget | `gh_cli.rs` `flush_readers`; regression test `flush_readers_never_waits_past_the_call_deadline` |

## Residual risk

Sibling production spawns (`supervisor.rs:806`, `credentials.rs:224`,
`handoff.rs:1104`, `egress.rs:437`) remain unguarded against the same
transient class — deliberately out of scope here, tracked in #530. The
retry widens the window in which a refused spawn is attempted inside the
call deadline; that is the intended trade, and it is bound-limited as
assessed above.
