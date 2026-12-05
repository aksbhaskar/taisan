# Release freeze record — v0.4

Status: **candidate recorded; this PR pending owner merge.** The
convention follows the v0.3 freeze checklist
([release-freeze-checklist.md](release-freeze-checklist.md)): the
recorded SHA pins the verified code, the tag lands on the
docs-finalized merge commit, and a merge never silently extends the
candidate.

## 1. Candidate

```text
git rev-parse origin/main
ed994fa575e0c6b5cdb256866bd8de824466fa7c
git log -1 --format='%ad%n%s' --date=iso-strict origin/main
2026-12-06T04:54:42+09:00
Merge pull request #631 from ttbc-dev/issue-386-final-evidence
```

Retrieved 2026-12-05 (UTC). `ed994fa5` is the recorded candidate —
the final acceptance-evidence fold-in (PR #631). The
**verified-implementation SHA is
`ee28ce3a09454504b465807e842b00c685fae1cd`**: every merge between the
two (#608 capacity ADR, #615 quickstart placement rules, #630 restart
tests, #631 evidence) is documentation or tests only — no
implementation diff — so the r1–r9 + final-pass evidence at
`ee28ce3a` stands unchanged.

## 2. What this PR carries

- Workspace version `0.3.0` → `0.4.0`: `Cargo.toml`
  (`workspace.package.version`), `crates/workloop-cli/Cargo.toml`
  (the `workloop-evidence-protocol` requirement + comment; member
  crates inherit via `version.workspace = true`), regenerated
  `Cargo.lock`. `[workspace.metadata.dist]` is untouched.
  `cargo check -p workloop-cli` and `cargo fmt --check` pass on the
  bumped tree.
- [release-notes-v0.4.md](release-notes-v0.4.md) — scope, what's
  new, tested identities, publication constraints, verification
  record, known limitations.
- This record.

## 3. Gates on record

Deterministic (run on the verified SHA / its docs-only descendants):

| Gate | Result |
| --- | --- |
| `cargo fmt --check` / `cargo build --workspace` | clean |
| `cargo test -p workloop-store --test review_arming` | **59/59** (incl. both restart tests, PR #630) |
| `cargo test -p workloop-store --test coverage` | 5/5 |
| `cargo test -p workloop-store --test contract_recovery_intents` | 43/43 |
| `cargo test -p workloop-store --test stage_evidence` | 4/4 |
| `cargo test -p workloop-store --test contract_executor_bindings` | 14/14 |
| Candidate CI | 4/4 success on `ee28ce3a` |

Live arcs r1–r9 (seq-level record:
[evidence/v0.4-acceptance.md](evidence/v0.4-acceptance.md)): SH-1
full remote ship + bounded fix on Endpoint B; CV-1 converge
adoption; RF-1 Lima-coordinator local roles + remote review;
live automatic review arms (all reconciler-sourced); the r8-D1
defect closed by #628 and re-verified PASS in r9; coordinator
restart on the review lane verified deterministically in both
shapes (`Waiting` pre-dispatch, `Running` in-flight).

## 4. Disposition ledger

| Item | Disposition |
| --- | --- |
| #617 manifest-only fix cycles uncompletable | **open — accepted with recorded workaround**: manifest delete/regenerate-only findings are `dismiss`ed at judgment, never routed to `fix` (reproduced r6b-D1; workaround exercised live in r6b arc 2). Structural fix follows later |
| #624 discharged-chain Attention/retry binding | **open** — described repro never arose; the AC3-shaped surface (r8-D1) closed by #628 + r9 |
| #632 record-time coverage gap (#626 residual) | **open — accepted known limitation**: a consumed-but-refused gap outlasting the ~300 s debounce can still arm; bounded by `max_arms_per_change` and refusal-not-payment |
| #604 / #568 / #528 | deferred to v0.5+ |
| dependabot #611 / #612 | deferred to v0.5+ |

## 5. Publication scope (pending owner approval)

**Evidenced configuration:** macOS coordinator (host, or Lima-guest
checkout for contained local roles) + static remote Linux
endpoint(s) over the SSH forced-command bridge +
`taisan-reference-v0.1` containment +
`shimpeiws/coding-worker-smoke` as the exercised repository.

**Explicitly outside the evidenced slice:** Linux coordinator
clean-start (UNVERIFIED — owner decision), webhook-ingress delivery
(reconciler-only live evidence), multi-endpoint/multi-tenant at
scale, cloud provisioning, automatic merge/deploy.

## 6. Tag rule (at release time)

The tag `v0.4.0` points at **this PR's merge commit** — the
docs-finalized descendant — not at `ed994fa5` (a commit cannot
record its own pin). Before tagging, verify the candidate→tag diff
is confined to the allowlist below; any other path is a
non-release change — stop and re-record instead:

```text
TAG_SHA=$(gh pr view <this-pr> --repo ttbc-dev/taisan \
          --json mergeCommit --jq .mergeCommit.oid)
git fetch origin main
git diff --name-only ed994fa575e0c6b5cdb256866bd8de824466fa7c "$TAG_SHA" | \
  grep -vE '^docs/|^README\.md$|^Cargo\.toml$|^Cargo\.lock$|^crates/workloop-cli/Cargo\.toml$'
# must print nothing — the Cargo.* / workloop-cli entries cover the
# 0.4.0 version-metadata bump carried by this PR
```

Then: `git tag -a v0.4.0 "$TAG_SHA"` (message cites the
verified-implementation SHA `ee28ce3a`, this record, and issue
#386), and run the cargo-dist release flow on the tag (the #441
workflow lane); record the artifact checksums in
release-notes-v0.4.md's verification section.

## 7. Remaining owner acts

1. Approve the publication scope (§5) and the leftover dispositions
   (§4).
2. Merge this PR.
3. Close #386 — milestone-9 acceptance recorded.
4. Tag `v0.4.0` on the merge commit per §6; run the dist flow.
