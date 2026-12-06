# Release notes — taisan 0.4.1 (DRAFT)

Status: **draft — no tag, no publication.** Candidate recorded at
`9e966bd414a11c9d71ca5f106b546c34385c7a26` (`origin/main` at record
time). Release acceptance follows `docs/release-policy.md`; the Track A
targeted-acceptance record is
[evidence/v0.4.1-acceptance.md](evidence/v0.4.1-acceptance.md).
Track B acceptance is still in progress — this draft asserts nothing
that depends on it.

## What this release is

v0.4.1 is a targeted follow-up release. One boundary changed: the
reference Worker shim (`taisan-worker-claude`) was restructured around
a closed runtime-adapter contract (issue #635, merged via #637). No
orchestration behavior changed — coordinator, store, executor,
transport, containment, and the GitHub adapter are untouched.

## What changed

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

Track A targeted acceptance (issue #636) on the recorded candidate —
full detail in [evidence/v0.4.1-acceptance.md](evidence/v0.4.1-acceptance.md):

| Block | Result |
| --- | --- |
| Deterministic gates | `cargo fmt --check` / `cargo build --workspace` / `cargo test --workspace` (2431 pass, 0 fail — wire-contract suite 60/60 incl. 36 new adapter tests) / `cargo clippy --workspace --all-targets -- -D warnings` |
| Claude launch-surface compatibility | byte-identical to the v0.4.0 shim at every observable boundary (cross-version probe) |
| Live reference-runtime arc | issue → coding → invariant → produced PR → remote review finding → fix judgment → republish → fresh remote review → dismissed judgment → **verified outcome** at `15489db` |
| Abnormal-exit contract path | a killed mid-run invocation classified `absent` → bounded recovery → honest terminal failure → clean `retry` — all designed behavior |

## Known limitations

- **Normal Fix-invocation completion was not demonstrated** in the
  Track A live run: the dispatched Fix invocation died abnormally
  (cause unidentified — no external cause asserted, no positive
  evidence of a candidate defect) and the arc completed through a
  retried Coding invocation. Residual-scope judgment is deferred to
  the Track B evidence integration.
- **Second runtime adapter: not exercised.** The closed registry
  contains only `claude`. This item requires owner disposition at the
  final ship decision — it is distinct from non-Claude worker
  connectivity, which is proven through the managed coding-worker
  product, not through this public reference worker.
- Track B acceptance coverage (non-Claude runtime operation, managed
  coding-worker connectivity, and related integration claims) is not
  asserted here — it is verified separately and not claimed as verified
  in these notes.
- v0.4 known limitations carry over unchanged (see
  [release-notes-v0.4.md](release-notes-v0.4.md) — manifest-only fix
  cycles, coverage-gap residuals, Linux-coordinator clean-start, the
  deferred v0.5+ items).

## Consistency boundary

These notes assert only what the v0.4.1 evidence record and the
inherited v0.4 record claim together. Nothing here claims non-Claude
runtime operation, coding-worker connectivity, or rui integration as
verified.
