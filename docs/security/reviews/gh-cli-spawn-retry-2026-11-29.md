# Per-change security review — PR #529 (gh spawn ETXTBSY retry + drain-grace bound)

- **Scope**: branch `issue-526-agent` — `crates/workloop-github/src/gh_cli.rs`
  (bounded ETXTBSY spawn retry; pipe-drain grace capped at the call deadline)
  and `crates/workloop-github/tests/gh_cli_transport.rs` (retry-path transport
  tests).
- **Required tier**: `gh_cli.rs` is a trust-boundary surface listed in
  `../review-policy.md:54-55` (credential-adjacent transport;
  `ResolvedCredential` flows through `token_override`,
  `gh_cli.rs:291`, `gh_cli.rs:310-313`).
- **Verdict**: no unresolved security findings. The change only tightens
  bounds — it adds no credential surface, no output/log path, and no new
  process behavior beyond retrying a transient exec refusal.

## Assessment

- **ETXTBSY retry** (`spawn_with_retry`, `gh_cli.rs:126-144`): retries a
  spawn refusal at most 10 times at 25 ms intervals (`gh_cli.rs:107-108`),
  and only while the retry delay still fits inside the call's own
  deadline (`gh_cli.rs:136`), anchored once per call (`gh_cli.rs:298`,
  `gh_cli.rs:358`). Every other spawn error surfaces immediately as
  `ApiError::Refused` (`gh_cli.rs:326-328`, `gh_cli.rs:372-374`) — the
  failure-classification contract is unchanged, so a genuinely busy or
  missing `gh` binary still refuses instead of degenerating into a
  silent stall. The retry cannot extend authorized runtime; it can only
  consume it.
- **Drain-grace bound** (`flush_readers`, `gh_cli.rs:958-963`): the
  post-exit pipe-drain grace is now `min(now + 2s, deadline)`
  (`gh_cli.rs:959`) — a descendant holding a pipe open can no longer
  push a call past its anchor; the timeout, wait-error, and success
  paths flush under the same cap (`gh_cli.rs:422`, `gh_cli.rs:430`,
  `gh_cli.rs:437`).
  Reader detachment and partial-buffer semantics are unchanged.
- **Credential path**: untouched. `token_override` handling and the
  `GH_TOKEN` env handoff (`gh_cli.rs:310-313`), the push
  `Authorization` header construction (`push_authorization`,
  `gh_cli.rs:681-684`, env-scoped via `extraHeader` at
  `gh_cli.rs:747-748`), and the redacted-`Debug`/`Display` contract on
  `ResolvedCredential` (`credential.rs:122-132`) are not modified; the
  retry carries no new error text that could echo material.
- **Test additions**: transport tests exercise the retry seam through
  the real spawn path — `hold_stub_busy` holds the stub's program file
  open for write so `execve` fails `ETXTBSY`, and a releaser thread
  drops the fd inside the retry window
  (`gh_cli_transport.rs:1374-1390`, `gh_cli_transport.rs:1397-1431`,
  `gh_cli_transport.rs:1437-1469`, `gh_cli_transport.rs:1475-1501`,
  `gh_cli_transport.rs:1511-1542`). Where a held-open program file does
  not refuse `execve` the probe returns `None` and each test returns
  early — a skip, not a pass (`gh_cli_transport.rs:1408-1410`,
  `gh_cli_transport.rs:1443-1445`, `gh_cli_transport.rs:1487-1489`,
  `gh_cli_transport.rs:1516-1518`; the helper documents macOS as such a
  platform at `gh_cli_transport.rs:1365-1373`), so this coverage is
  effective only where `ETXTBSY` reproduces (Linux CI). A
  platform-independent unit test pins the flush bound against a stuck
  reader (`flush_readers_never_waits_past_the_call_deadline`,
  `gh_cli.rs:1901-1922`); no test weakens an existing assertion.

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| docs: trust-boundary change lacked a `docs/security/reviews/` record | Resolved — this record | required-tier listing `docs/security/review-policy.md:54-55`; record-keeping rule `docs/security/review-policy.md:108-110` |
| bug: `gh_cli_transport.rs:1533` shared-deadline test could not meet `elapsed < HOLD_MS + TIMEOUT_MS` because the unbounded drain grace could extend the call | Resolved in-change — the grace now spends the call's deadline budget | `crates/workloop-github/src/gh_cli.rs:958-963` (`flush_readers` deadline cap) called from `:422`, `:430`, `:437`; regression tests `flush_readers_never_waits_past_the_call_deadline` (`gh_cli.rs:1901-1922`) and `spawn_retry_spends_the_wait_budget_under_the_same_deadline` (`gh_cli_transport.rs:1511-1542`) |
| docs: this record misdescribed the retry-seam tests as a counter-based stub and cited evidence without `file:line` | Resolved — record corrected above | actual mechanism `crates/workloop-github/tests/gh_cli_transport.rs:1374-1390` (`hold_stub_busy`); citation rule `docs/security/review-policy.md:126-131` |

## Residual risk

Sibling production spawns (`supervisor.rs:806`, `credentials.rs:224`,
`handoff.rs:1104`, `egress.rs:437`) remain unguarded against the same
transient class — deliberately out of scope here, tracked in #530. The
retry widens the window in which a refused spawn is attempted inside the
call deadline; that is the intended trade, and it is bound-limited as
assessed above.
