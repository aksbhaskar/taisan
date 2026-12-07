# Per-change security review — issue #530 / PR #665 (shared ETXTBSY spawn retry in workloop-exec)

- **Reviewer**: the change's author, as a per-change pass over the
  PR's own diff, 2026-12-07. It is a self-review, recorded so the
  required-tier diff does not merge without a record; it does not
  stand in for the maintainer's review.
- **Scope**: `crates/workloop-exec/src/spawn_retry.rs` (new: the one
  retry), and its call sites in `supervisor.rs`, `credentials.rs`,
  `bounded.rs`, `egress.rs` and `verify_cmd.rs`, plus the tests the
  change adds. Settling lines read: `spawn_retry.rs:27-53`,
  `supervisor.rs:793-812`, `supervisor.rs:1100-1153`,
  `credentials.rs:212-231`, `bounded.rs:195-233`, `egress.rs:436-466`,
  `verify_cmd.rs:39-78`.
- **Required tier**: `../review-policy.md:43-46` names `credentials.rs`,
  `supervisor.rs`, `bounded.rs` and `egress.rs` as trust-boundary
  surfaces, and the diff changes production behavior on them (a spawn
  that used to fail on the first `ETXTBSY` is now retried), so the
  behavior-preserving-refactor exemption does not apply.
- **Verdict**: **approved-with-findings** — both findings below are
  resolved in-change; the residual risk is named with its bound.

## Invariants checked at the settling code

- **The retry only consumes a bound, never extends one.**
  `retry_etxtbsy` retries only an error whose raw OS code is
  `ETXTBSY`, at most `ETXTBSY_RETRIES` (10) times at
  `ETXTBSY_RETRY_DELAY` (25 ms), and with a deadline only while
  `now + delay < deadline` (`spawn_retry.rs:17-18`,
  `spawn_retry.rs:41-47`). The bounded callers anchor that deadline
  before the spawn and use the same instant for the wait that follows:
  the probe (`supervisor.rs:1124-1126`, wait at `supervisor.rs:1153`),
  the `command:` provider (`credentials.rs:219`, `credentials.rs:230`),
  the verification runner (`verify_cmd.rs:62`, `verify_cmd.rs:75`) and
  the bounded exchange (`bounded.rs:201`, `bounded.rs:226`, anchoring
  unchanged by this diff). Before the change the probe, the provider
  and the verification runner started their wait budget after the spawn
  returned; they now spend spawn time from the same budget, which is
  the conservative direction.
- **Failure classification is unchanged.** Every non-`ETXTBSY` spawn
  error, and the `ETXTBSY` left when the budget is spent, returns from
  the attempt that produced it (`spawn_retry.rs:49`) and is mapped by
  the caller exactly as before: `SpawnError::Refused`
  (`supervisor.rs:810`, `supervisor.rs:1126`), `credential.unresolvable`
  (`credentials.rs:231`), `ExchangeError::Launch` (`bounded.rs:229`),
  `VerificationRun::SpawnFailed` (`verify_cmd.rs:77`) and relay exit
  127 (`egress.rs:465`). A genuinely busy or missing program still
  refuses; it does not degrade into a stall.
- **No credential or reference reaches new text.** The helper formats
  nothing. The provider refusal stays the fixed string
  `command provider: failed to start` (`credentials.rs:231`) and
  discards the `io::Error`, so neither the argv nor a resolved value
  can be echoed by a retried spawn.
- **Environment and containment are built once, before the retry.**
  The retry re-runs `spawn` on the same `Command`; `env_clear`, the
  allowlisted variables, `process_group(0)` and the stdio wiring are
  set before the first attempt (`supervisor.rs:805-807`,
  `supervisor.rs:1115-1121`, `credentials.rs:220-229`,
  `bounded.rs:213-223`, `verify_cmd.rs:63-74`) and are not rebuilt or
  widened between attempts.
- **Ordering around the spawn is untouched.** The diff replaces the
  spawn call in place (`supervisor.rs:810`) and moves no caller-side
  step across it, so whatever a caller committed before the launch is
  still committed before the first attempt. A refused `execve` creates
  no process, so a retried attempt leaves nothing to signal or reap.

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| docs: the required-tier diff carried no `docs/security/reviews/` record (review bot, PR #665) | Resolved — this record | required-tier listing `../review-policy.md:43-46`; record-keeping rule `../review-policy.md:108-110` |
| test: no test drove a busy program through the real bounded call sites, so a site regressing to `spawn_with_retry(.., None)` — a 250 ms retry able to outlast a shorter authorised bound — would stay green; the unit tests inject their own deadline and the provider repro used a 30 s bound (review bot, PR #665) | Resolved in-change — three gate tests hold the program file open for writing and call the real site under a 60 ms bound, asserting the refusal lands inside the 250 ms count budget. Each was checked to fail when its site is changed to pass `None` | `supervisor.rs:7462` (`a_busy_probe_program_is_refused_inside_the_probe_bound`), `credentials.rs:519` (`a_busy_command_provider_is_refused_inside_the_lookup_bound`), `verify_cmd.rs:223` (`a_busy_verification_program_is_refused_inside_the_timeout`) |

## Residual risk

The launch spawn (`supervisor.rs:810`) and the sandbox relay
(`egress.rs:460`) pass no deadline because neither has a wall-clock
bound at the spawn; a permanently busy program now refuses up to
250 ms later than before, bounded by the retry count. The gate tests,
like the existing held-fd repro, are effective only where a program
held open for writing refuses `execve` (Linux CI); elsewhere
`hold_program_busy` returns `None` and they return early — a skip,
not a pass (`spawn_retry.rs:59-75`). The bounded exchange has no
busy-program gate test of its own; its deadline anchoring predates
this change and its retry policy is covered at the helper
(`spawn_retry.rs:140-155`). A call site that re-anchored its wait
after the spawn returned, handing the wait a fresh budget, is not
observable without a mid-call fd release, the timing-dependent
choreography the gh-cli review removed
(`gh-cli-spawn-retry-2026-11-29.md`, Residual risk); it is accepted
here on the same terms.
