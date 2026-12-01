# Per-change security review — PR #551 (executor/Worker interchange matrix)

- **Reviewed head**: `53f8bee194a278c025f46bc67446e8e880443ded` (plus
  the tracked-manifest-slot restore recorded below; the new code is
  covered).
- **Reviewer**: shadow-verdict-fix converge run (agent), 2026-12-01.
- **Scope**: branch `issue-384-agent`. Production surfaces touched:
  `crates/workloop-executor/src/service.rs` (`serve_unix` accept loop —
  accepted sockets are forced back to blocking mode because BSD-derived
  platforms inherit the listener's `O_NONBLOCK`),
  `crates/workloop-fixture-worker/src/main.rs` and
  `crates/workloop-contract-worker/src/main.rs` (produced-commit manifest
  custody in `git_commit_produced`: a remote-custody-only force-add of
  the declared `artifact.json` slot under a regular-file gate, and a
  local-path slot discipline — tracked slot restored to committed bytes,
  untracked leftover swept), plus the conformance test
  `crates/workloop-cli/tests/executor_interchange.rs` and
  `docs/executor-conformance-matrix.md`.
- **Required tier**: `review-policy.md` "Review required" — `service.rs`
  is a named surface (operation dispatch / session lifecycle), and the
  worker binaries add a file write/delete path over managed
  (Worker-visible) git trees.
- **Verdict**: no unresolved findings against the change itself. The new
  file-touching paths reuse the existing regular-file gate and the
  documented custody rules; the findings raised across the convergence
  rounds were resolved in-change or recorded with a disposition. One
  pre-existing descriptor convention is recorded below as out-of-scope,
  not introduced.

## Invariants checked at the settling code

- **A socket-file existence probe never substitutes for a bound
  listener**: `wait_for_socket` probes `UnixStream::connect`
  (`executor_interchange.rs`), and `serve_unix` accepts per connection
  and spawns a thread per stream (`service.rs` accept loop), so a
  bare-EOF probe is dropped with no session effect. The accepted socket
  is forced back to blocking mode for session I/O.
- **The remote produced commit carries the declared manifest slot**:
  `git add -A` honors `.gitignore`, so on the remote custody path the
  slot is force-staged under the same regular-file gate (plain file,
  not symlink) the handoff descriptor applies, matching the reference
  shim (`docs/security/reviews/pr533-remote-invocations-2026-11-30.md`).
  A failed force-add stays loud via the descriptor's `Missing` verdict —
  `.gitignore` decides repository content, never evidence.
- **The local produced commit never touches the slot**: locally the
  manifest is written after the commit on purpose. A *tracked*
  `artifact.json` is repository content the shim never rewrites
  (`docs/worker-protocol.md` artifact handoff; conformance row
  WC-ART-03), so it is restored to its committed bytes before staging —
  a stale overwrite or deletion cannot reach the produced revision. An
  *untracked* leftover (file or symlink; a directory is user content)
  is swept before `git add -A` so a stale manifest from a reused
  workspace cannot be committed.
- **Signature comparisons cannot hide identical corruption**: the
  interchange `Signature.refusals` records refusal reasons in op order
  with sentinels (`<unparseable>` on receipt parse failure,
  `<no-reason>` on a refused receipt lacking a reason), so malformed
  rows on both Workers still diverge the signature.
- **Proofs bind to the bound incarnation and produced revision**: the
  stop row asserts `proof.incarnation_id` equals the answering
  service's incarnation; the verify row asserts the `Pass` result's
  produced commit equals the acknowledged handoff's produced commit.

## Findings and dispositions

| Finding | Disposition | Settling code |
| --- | --- | --- |
| `wait_for_socket` passed on a stale socket file after endpoint reboot | Resolved in-change — connect probe replaces existence check | `executor_interchange.rs` `wait_for_socket`; `service.rs` accept loop |
| Produced commit missed the manifest on `.gitignore`d managed repos | Resolved in-change — remote-custody force-add under the regular-file gate | `workloop-fixture-worker` / `workloop-contract-worker` `git_commit_produced` |
| Force-add ran on the local `--git-commit` path, letting a stale `artifact.json` enter the produced commit | Resolved in-change — gate narrowed to `remote` | same |
| Local sweep deleted a *tracked* `artifact.json`, staging a deletion of repository content (this verdict round, ×2 workers) | Resolved in-change — tracked slot restored via `git restore`, only untracked leftovers swept | same |
| Missing per-change security-review record for a required-tier diff (this verdict round) | Resolved in-change — this document | `docs/security/reviews/` |
| `Signature.refusals` silently dropped unparseable or reason-less receipts | Resolved in-change — `<unparseable>` / `<no-reason>` sentinels | `executor_interchange.rs` `signature_of` |
| Manifest descriptor slot fixed to `artifact.json` while `--file` naming diverges | Out of scope — descriptor convention fixed by design; remote custody never passes `--file`; recorded as unknown, not introduced by this diff | — |
| Best-effort force-add tolerates add failure | Waived — matches the reference shim; loudness comes from the descriptor `Missing` verdict | `git_commit_produced` |

## Residual risk

- "Tracked" is decided against HEAD (`git cat-file -e
  HEAD:artifact.json`), not the index: a staged deletion of committed
  content still counts as tracked and is restored from HEAD, while a
  staged-new slot counts as untracked and is swept — in both cases the
  produced commit does not gain or lose the slot.
- The interchange assertions live in the test suite; the fixture and
  contract Workers are reference Workers for that suite, not the
  production shim — the custody rules mirror `docs/worker-protocol.md`
  rather than re-implementing the full WC-ART-03 `Unfulfillable`
  collision verdict.
