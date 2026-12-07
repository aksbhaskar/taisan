# Per-change security review — issue #655 / PR #656 (CONNECT proxy head-timeout leak into the tunnel)

- **Reviewed head**: `21fdb8bc` (branch `issue-655-egress-head-timeout`).
- **Reviewer**: conv656 converge pass against PR verdict `bfae05df0af2`
  (head `21fdb8bcccc0`), 2026-12-07.
- **Scope**: the whole diff is one file —
  `crates/workloop-exec/src/egress.rs`: the `ProxyState.head_timeout`
  field and `start_with` injection seam, the `read_head` signature
  change, the `handle_conn` accept-boundary `set_nonblocking(false)`
  and the post-head `set_read_timeout(None)`, plus the
  `a_quiet_client_keeps_its_tunnel_past_the_head_bound` regression
  test. Settling lines read: `handle_conn` egress.rs:325-380,
  `read_head`:243-266, `start_with`:145-207, `pump`:404-423,
  `record`:298-323, `parse_connect`:270-284, `socket_dir`:49-84.
- **Required tier**: `review-policy.md` "Review required" —
  `crates/workloop-exec/src/egress.rs` is a named trust-boundary
  surface (the egress proxy), and the diff changes production
  behavior on it, so the test-only/behavior-preserving exemption does
  not apply.
- **Verdict**: **approved-with-findings** — the single finding below
  is resolved in-change (by this document); residual risk is the
  accepted remainder, named with its bound.

## Invariants checked at the settling code

- **The handshake bound still bounds only the handshake.**
  `read_head` (egress.rs:246-266) still arms
  `set_read_timeout(Some(timeout))` before its first read and still
  enforces `MAX_REQUEST_HEAD` (8 KiB, :40); `handle_conn` calls it
  before any parse (:332), so a peer that connects and stalls is
  dropped at the bound (`Err(_) => return None` → early return, no
  tunnel). The production bound is unchanged —
  `start_with` resolves `head_timeout.unwrap_or(HEAD_TIMEOUT)` to the
  same 10 s (:87, :173).
- **Policy enforcement is unchanged and still precedes any tunnel.**
  `parse_connect` keeps the exact-authority grammar (:270-284);
  `handle_conn` still refuses `port != 443 ||
  !state.allowlist.contains(&host)` with a recorded `denied` and a
  403 (:345-353), a dial failure with `dial_failed` and a 502
  (:354-361), and a malformed head with a drop or 400 (:341-344).
  Clearing `SO_RCVTIMEO` before `parse_connect` cannot extend a
  refusal's life: refusal paths perform no further reads and drop the
  socket after the bounded `respond` head, and a read timeout never
  governed writes.
- **The splice owns the untimed socket — correctly.**
  `stream.try_clone()` handles share the socket's options, so both
  pumps (:376-379) inherit the cleared timeout and block until either
  peer closes — the §14.4 CONNECT semantics the proxy contracts for
  ("TLS is never inspected"; EOF propagates via `shutdown_write`,
  :404-423). The previously armed bound was not a tunnel bound by
  contract; it was a leak that severed streams a quiet client
  legitimately held open.
- **`set_nonblocking(false)` strengthens the boundary.**
  The listener is nonblocking (:163) and BSD/macOS propagate
  `O_NONBLOCK` to accepted sockets — there, a head read would have
  returned `EAGAIN` immediately regardless of the armed timeout,
  hitting `Err(_) => return None` and dropping every connection
  (fail-closed but dead). The explicit reset (:331) makes the head
  bound actually bind on every platform. Its `let _ =` failure mode
  stays fail-closed: a socket that remains nonblocking fails its head
  read fast and is dropped, never tunneled.
- **A failed `set_read_timeout(None)` degrades conservatively.**
  If the clear itself fails the bound stays armed — the pre-fix
  premature-FIN behavior returns. That is an availability loss on a
  best-effort socket-option call, never a wider tunnel or a weaker
  refusal. The `let _ =` is justified.
- **The test seam cannot reach production.** `start_with` is
  `pub(crate)` (:145): only in-crate callers can inject
  `head_timeout`, `dialer`, or `now`, and `start` (:133-139) passes
  `None` for all three. No config value, wire member, or
  Worker-visible input can shorten the production bound.
- **No new Worker-visible surface, no secret material.** The diff
  adds no env passthrough, mount destination, `out/` member, frame,
  or file path. The socket-directory capability rules (`socket_dir`
  ownership/mode, :49-84) and bounded `record` evidence
  (destination+verdict only, `MAX_EVIDENCE_BYTES`, :298-323) are
  untouched.

## Findings and dispositions

| Finding | Disposition | Settling code |
| --- | --- | --- |
| Missing per-change security-review record for a required-tier diff touching `egress.rs` (verdict `bfae05df0af2`, finding_key `cf1d30c1…`, docs tier) | Resolved by this document | `docs/security/reviews/` |

## Residual risk

- **Pumps now block for the life of the tunnel by design**: a Worker
  can hold each CONNECT (and its two pump threads) open until its
  sandbox exits. No application-level connection cap exists — the
  proxy accept loop and the relay each spawn a thread per accepted
  connection (egress.rs:186-192, :443-448), and the proxy itself
  persists for the boundary's life, not one Invocation's
  (boundary.rs:137-140). The operative bounds are the sandbox
  lifetime — the relay is the sandbox's init, so its exit severs
  every proxy-side socket and ends the tunnel — plus OS thread/fd
  limits; resource exhaustion inside the untrusted Worker's reach
  stays within the declared non-goal (AGENTS.md "Out of scope").
- **Both socket-option resets ignore errors**: a failed
  `set_nonblocking(false)` leaves a socket whose head read fails fast
  (connection dropped), and a failed `set_read_timeout(None)` keeps
  the pre-fix bound. Both outcomes are conservative; neither widens
  the allowlist, the evidence surface, or the tunnel's byte path.
- **The cleared timeout also covers refused connections** (the clear
  sits before `parse_connect`): no effect in practice — refusal paths
  read nothing more and drop the socket after `respond` — recorded so
  the ordering is deliberate, not incidental.
