# Release notes — taisan 0.4.1 (DRAFT)

Status: **draft — no tag, no publication.** The Track A candidate was
`9e966bd414a11c9d71ca5f106b546c34385c7a26`. [Track A acceptance evidence](https://github.com/ttbc-dev/taisan/blob/7e8c16055a642e7623e41b307a0b5421fb73e5e1/docs/evidence/v0.4.1-acceptance.md) is the snapshot from
[PR #639](https://github.com/ttbc-dev/taisan/pull/639) for this pre-bump candidate.
Final acceptance follows the [release policy](release-policy.md) and
[the v0.4.1 tracking issue](https://github.com/ttbc-dev/taisan/issues/636).

## What this release is

The Track A candidate restructures the reference Worker shim
(`taisan-worker-claude`) around a closed runtime-adapter contract
(issue #635, merged via #637). The planned v0.4.1 release also includes
the remote-execution fixes ([#641](https://github.com/ttbc-dev/taisan/issues/641) and [#642](https://github.com/ttbc-dev/taisan/issues/642)) and the
Cloud Run review Worker shim ([#644](https://github.com/ttbc-dev/taisan/issues/644)). Their acceptance evidence
is required before release.

## What changed in the Track A candidate

1. **Runtime-adapter responsibility split** — the shim's per-runtime
   surface (launch argv, environment/credential mapping, stdout-line
   observation, neutral result read) now lives behind a documented
   `RuntimeAdapter` contract selected by a closed `AdapterKind`
   registry. The historical Claude surface moved behind the contract
   unchanged — the launch surface is verified byte-identical to v0.4.0
   (argv, environment, prompt, declaration, report, artifact manifest;
   cross-version probe in the evidence record).
2. **`--adapter` flag** — selects a runtime adapter from the closed
   registry at flag parse (default `claude`; an unknown name is refused
   before any effect).
3. **Version-probe fix** — the runtime `--version` probe now reads the
   first *non-empty* stdout line (a runtime that emits a blank first
   line no longer fails the preflight/`describe` probe).
4. **Contracts documented** — `docs/runtime-adapter-contract.md` (the
   adapter boundary), `docs/release-policy.md` (the acceptance gates
   G1–G4 this release ran under), `docs/reference-adapters.md` updates.

## Compatibility and upgrade

The compatibility checks below cover the pre-bump candidate. The
binding-repair behavior is expected from the version bump and still
requires a live check on the bumped build.

- No storage-schema migration: the store schema is byte-identical to
  v0.4.0; a v0.4.0-produced store opens and reads identically on this
  build (verified on retained-state copies).
- Existing actor config and staged runtime credentials load
  identically.
- `adapter_version` in the worker declaration moves to `0.4.1`. A
  stored worker binding minted under 0.4.0 therefore classifies as a
  bounded `ConfigurationRepair` (`adapter.version_mismatch` +
  `capability.digest_mismatch`) on the next launch — a re-issued
  request, never a silent resume. Expected and safe, but an operator
  upgrading mid-flight should expect a repair on any invocation between
  prepare and dispatch.
- Distribution is unchanged: cargo-dist → GitHub Releases + the
  owner's Homebrew tap + cargo-binstall; the same five packages and
  four-target matrix as v0.4.0.

## Verification record

The [Track A acceptance evidence](https://github.com/ttbc-dev/taisan/blob/7e8c16055a642e7623e41b307a0b5421fb73e5e1/docs/evidence/v0.4.1-acceptance.md) records these results on the pre-bump candidate.

| Block | Result |
| --- | --- |
| Deterministic gates | `cargo fmt --check` / `cargo build --workspace` / `cargo test --workspace` (2431 pass, 0 fail — wire-contract suite 60/60 incl. 36 new adapter tests) / `cargo clippy --workspace --all-targets -- -D warnings` |
| Claude launch-surface compatibility | byte-identical to the v0.4.0 shim at every observable boundary (cross-version probe) |
| Live reference-runtime arc | issue → coding → invariant → produced PR → remote review finding → fix judgment → republish → fresh remote review → dismissed judgment → **verified outcome** at `15489db` |
| Abnormal-exit contract path | a Fix invocation that exited mid-run classified `absent` → bounded recovery → honest terminal failure → clean `retry` — all designed behavior |

## Known limitations

- **Normal Fix-invocation completion was not demonstrated** in the
  Track A live run: the dispatched Fix invocation died abnormally
  (cause unidentified — no external cause asserted, no positive
  evidence of a candidate defect) and the arc completed through a
  retried Coding invocation. Residual-scope judgment is deferred to
  the Track B evidence integration.
- **Second runtime adapter: not exercised.** The reference shim's
  closed registry contains only `claude`. This item requires owner
  disposition at the final ship decision.
- **Track B verification is pending.** Track B covers non-Claude
  runtime operation, managed coding-worker connectivity, Cloud Run
  review, and downstream evidence delivery.
- The [v0.4 release notes](release-notes-v0.4.md) record the baseline
  limitations. Track B includes a Linux Coordinator clean-start check.

## Consistency boundary

The results above apply to the recorded Track A candidate. Final
release claims require evidence for the final candidate or a documented
decision to carry forward unaffected results under the release policy.
