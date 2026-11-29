# Per-change security review — PR #529 (gh spawn ETXTBSY retry + drain-grace bound)

- **Scope**: branch `issue-526-agent` — `crates/workloop-github/src/gh_cli.rs`
  (bounded ETXTBSY spawn retry; pipe-drain grace capped at the call deadline)
  and `crates/workloop-github/tests/gh_cli_transport.rs` (retry-path transport
  tests).
- **Required tier**: `gh_cli.rs` is a trust-boundary surface listed in
  `../review-policy.md:54-55` (credential-adjacent transport;
  `ResolvedCredential` flows through `token_override`,
  `gh_cli.rs:293`, `gh_cli.rs:312-314`).
- **Verdict**: no unresolved security findings. The change only tightens
  bounds — it adds no credential surface, no output/log path, and no new
  process behavior beyond retrying a transient exec refusal.

## Assessment

- **ETXTBSY retry** (`spawn_with_retry`, `gh_cli.rs:128-146`): retries a
  spawn refusal at most 10 times at 25 ms intervals (`gh_cli.rs:109-110`),
  and only while the retry delay still fits inside the call's own
  deadline (`gh_cli.rs:138`), anchored once per call (`gh_cli.rs:300`,
  `gh_cli.rs:360`). Every other spawn error surfaces immediately as
  `ApiError::Refused` (`gh_cli.rs:328-330`, `gh_cli.rs:374-376`) — the
  failure-classification contract is unchanged, so a genuinely busy or
  missing `gh` binary still refuses instead of degenerating into a
  silent stall. The retry cannot extend authorized runtime; it can only
  consume it.
- **Drain-grace bound** (`flush_readers`, `gh_cli.rs:1043-1048`): the
  post-exit pipe-drain grace is now `min(now + 2s, deadline)`
  (`gh_cli.rs:1044`) — a descendant holding a pipe open can no longer
  push a call past its anchor; the timeout, wait-error, and success
  paths flush under the same cap (`gh_cli.rs:461`, `gh_cli.rs:478`,
  `gh_cli.rs:488`). Because the cap can leave a reader unfinished at
  the deadline, a returned `GhOutput` is now gated on completeness:
  each drain must have observed EOF inside the budget *and* kept
  every byte (`gh_cli.rs:489-500`; `spawn_drain` sets `eof` only on a
  clean EOF or an absent pipe — `Interrupted` reads retry, other read
  errors leave it unset — and sets `overflow` once bytes drain past
  the cap, `gh_cli.rs:993-1034`). A child status likewise counts
  only when observed inside the deadline — the wait loop re-reads the
  anchor at acceptance, before the `Ok(Some)` arm (`gh_cli.rs:459`,
  `gh_cli.rs:471`), and caps each poll sleep at the remaining budget
  (`gh_cli.rs:473-474`), so an exit noticed after the deadline
  classifies as the timeout it is. The post-kill reap is detached on
  a spawned thread (`gh_cli.rs:464-466`, `gh_cli.rs:479-481`), so even
  a child in uninterruptible sleep cannot hold the call past its
  anchor — the matching convention is the bounded exchange's EOF-
  required drain, overflow bound, and spawned-waiter reap
  (`workloop-exec/src/bounded.rs:306-345`,
  `workloop-exec/src/bounded.rs:377-386`,
  `workloop-exec/src/bounded.rs:414-448`).
- **Credential path**: untouched. `token_override` handling
  (`gh_cli.rs:293`, `gh_cli.rs:312`) and the `GH_TOKEN` env handoff
  (`gh_cli.rs:314`), the push `Authorization` header construction
  (`push_authorization`, `gh_cli.rs:1135`, env-scoped via `extraHeader`
  at `gh_cli.rs:812`), and the redacted-`Debug`/`Display` contract
  on `ResolvedCredential` (`credential.rs:122-132`) are not modified;
  the retry carries no new error text that could echo material. The
  new `Unknown` reasons carry no stream content — only the invocation
  label, same as the existing timeout reason (`gh_cli.rs:468`,
  `gh_cli.rs:483`, `gh_cli.rs:496-498`).
- **Test additions**: transport tests exercise the retry seam through
  the real spawn path — `hold_stub_busy` holds the stub's program file
  open for write so `execve` fails `ETXTBSY`, and a releaser thread
  drops the fd inside the retry window
  (`gh_cli_transport.rs:1374-1390`, `gh_cli_transport.rs:1397-1431`,
  `gh_cli_transport.rs:1437-1469`, `gh_cli_transport.rs:1475-1501`,
  `gh_cli_transport.rs:1518-1549`). Where a held-open program file does
  not refuse `execve` the probe returns `None` and each test returns
  early — a skip, not a pass (`gh_cli_transport.rs:1408-1410`,
  `gh_cli_transport.rs:1443-1445`, `gh_cli_transport.rs:1487-1489`,
  `gh_cli_transport.rs:1523-1525`; the helper documents macOS as such a
  platform at `gh_cli_transport.rs:1365-1373`), so this coverage is
  effective only where `ETXTBSY` reproduces (Linux CI). A
  platform-independent unit test pins the flush bound against a stuck
  reader (`flush_readers_never_waits_past_the_call_deadline`,
  `gh_cli.rs:1986-2007`); four further unit tests pin the completeness
  gate — a past-deadline exit never presents as a completed call
  (`wait_bounded_reports_a_past_deadline_exit_as_unknown`,
  `gh_cli.rs:2015-2031`), a stream that never reaches EOF inside the
  budget yields `Unknown` with the gate's reason, not a truncated
  answer (`wait_bounded_refuses_output_whose_stream_never_reached_eof`,
  `gh_cli.rs:2041-2062`), bytes drained past the cap flag the capture a
  prefix, not a response
  (`spawn_drain_flags_bytes_drained_past_the_cap`,
  `gh_cli.rs:2069-2087`), and the full `wait_bounded` path rejects a
  cap-truncated stream that reached EOF inside the deadline
  (`wait_bounded_refuses_output_drained_past_the_cap`,
  `gh_cli.rs:2095-2115`, via the `wait_bounded_with_cap` injection seam
  `gh_cli.rs:425-431`); no test weakens an existing assertion.

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| docs: trust-boundary change lacked a `docs/security/reviews/` record | Resolved — this record | required-tier listing `docs/security/review-policy.md:54-55`; record-keeping rule `docs/security/review-policy.md:108-110` |
| bug: `gh_cli_transport.rs:1540` shared-deadline test could not meet `elapsed < HOLD_MS + TIMEOUT_MS` because the unbounded drain grace could extend the call | Resolved in-change — the grace now spends the call's deadline budget | `crates/workloop-github/src/gh_cli.rs:1043-1048` (`flush_readers` deadline cap) called from `:461`, `:478`, `:488`; regression tests `flush_readers_never_waits_past_the_call_deadline` (`gh_cli.rs:1986-2007`) and `spawn_retry_spends_the_wait_budget_under_the_same_deadline` (`gh_cli_transport.rs:1518-1549`) |
| docs: this record misdescribed the retry-seam tests as a counter-based stub and cited evidence without `file:line` | Resolved — record corrected above | actual mechanism `crates/workloop-github/tests/gh_cli_transport.rs:1374-1390` (`hold_stub_busy`); citation rule `docs/security/review-policy.md:126-131` |
| bug: deadline-capped flush could return a truncated `GhOutput` — an exit observed at/after the deadline took the success path with zero drain grace, so `buffer_string` could read a prefix the drain had not finished | Resolved in-change — a status counts only when observed inside the deadline, and a returned output requires each drain at EOF with no bytes past the cap else `ApiError::Unknown` | acceptance-time deadline guard `crates/workloop-github/src/gh_cli.rs:459` before the `Ok(Some)` arm `:471`, capped poll slice `:473-474`; completeness gate `:489-500` fed by `spawn_drain`'s eof/overflow flags `:993-1034`; regression tests `wait_bounded_reports_a_past_deadline_exit_as_unknown` (`gh_cli.rs:2015-2031`), `wait_bounded_refuses_output_whose_stream_never_reached_eof` (`gh_cli.rs:2041-2062`), `spawn_drain_flags_bytes_drained_past_the_cap` (`gh_cli.rs:2069-2087`), and `wait_bounded_refuses_output_drained_past_the_cap` (`gh_cli.rs:2095-2115`); matching convention `workloop-exec/src/bounded.rs:377-448` |
| bug: the post-kill `child.wait()` on the timeout and wait-error arms was unbounded — a child in uninterruptible sleep could hold the call past its anchor | Resolved in-change — the reap is detached on a spawned thread (a failed spawn drops the child unreaped rather than panicking); the call returns at the anchor and the zombie is reaped whenever the kernel allows | `crates/workloop-github/src/gh_cli.rs:464-466` (timeout arm), `:479-481` (wait-error arm); `wait_bounded` now owns the `Child` so the reaper can take it (`gh_cli.rs:414-431`); matching convention `workloop-exec/src/bounded.rs:306-345` (spawned wait thread) |
| docs: credential-path evidence cited a doc-comment line for `push_authorization` (fn at `:1135`) and the push refspec line for the `extraHeader` entry (entry at `:812`) after the wait-path rework shifted line numbers | Resolved — record corrected above; all other `gh_cli.rs` citations re-verified against the current head | citation rule `docs/security/review-policy.md:126-131`; corrected anchors `gh_cli.rs:1135` (`fn push_authorization`), `gh_cli.rs:812` (`http.{url}.extraHeader` config entry) |
| test: `spawn_retry_spends_the_wait_budget_under_the_same_deadline` released the held fd at HOLD_MS=250 ms — exactly the retry budget (`ETXTBSY_RETRIES` 10 × `ETXTBSY_RETRY_DELAY` 25 ms) — so a descheduled releaser raced the final spawn attempt and the test could see `ApiError::Refused` where it asserts `Unknown` | Resolved in-change — HOLD_MS is 150 ms, the same slack the sibling retry tests hold inside the budget | retry budget `gh_cli.rs:109-110`, retry gate `gh_cli.rs:135-141`; fix `gh_cli_transport.rs:1519`; sibling 150 ms holds `gh_cli_transport.rs:1412`, `:1447`; margin analysis: attempt 11 lands at ~250 ms while the release now lands at ~150 ms — ~100 ms of slack; a releaser descheduled beyond that window can still race, the same residual the sibling holds carry |
| test: `successive_calls_share_one_absolute_deadline` flaked under load — the shared 3 s window was anchored before the first call, so a slow first call could consume it and the second call's stub could be killed before logging (observed `calls()==1` vs expected 2) | Resolved in-change — the window now anchors after the first call answers, so call latency cannot eat the budget the later calls share; the third call's no-spawn refusal stays deterministic via `effective_timeout`'s elapsed-deadline early return | fix `gh_cli_transport.rs:928-935`; no-spawn gate `gh_cli.rs:385-390` (`effective_timeout` returns `Unknown` without spawning once the read deadline elapsed) |

## Residual risk

Sibling production spawns (`supervisor.rs:806`, `credentials.rs:224`,
`handoff.rs:1104`, `egress.rs:437`) remain unguarded against the same
transient class — deliberately out of scope here, tracked in #530. The
retry widens the window in which a refused spawn is attempted inside the
call deadline; that is the intended trade, and it is bound-limited as
assessed above. A descendant holding an output pipe past the deadline
now classifies the call `ApiError::Unknown` rather than returning a
possibly-truncated answer — the conservative class for an unproven
result, at the cost of reclassifying a definite exit whose streams
stayed open (`gh_cli.rs:489-500`). `Unknown` here means the effect may
have landed; the callers' posture matches that — the outbox reconcile
pass settles `unknown` intents by re-reading the remote rather than
replaying the mutation (`run_loop.rs` `reconcile_outbox_bounded`),
so a blindly-retried mutation is not introduced by the wider `Unknown`
surface. The detached reap leaves a zombie between a stuck child's
actual death and its reaper noticing — bounded by kernel scheduling,
and no worse than the bounded exchange's equivalent convention
(`workloop-exec/src/bounded.rs:306-345`). A child that never dies keeps
its reaper thread alive indefinitely — one thread per wedged call,
unbounded in count; the same exposure bounded.rs's waiter already
carries. A `thread::spawn` failure on the reaper path drops the child
unreaped (zombie until process exit) instead of panicking out of the
deadline path (`gh_cli.rs:464-466`, `gh_cli.rs:479-481`).
