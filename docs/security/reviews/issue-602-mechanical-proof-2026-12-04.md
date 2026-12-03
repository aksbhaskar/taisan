# Per-change security review — PR #604 (mechanical proof bindings for invariant items, #602)

- **Scope**: branch `issue-602-mechanical-invariant-proof` — the
  `InvariantItem` untagged member shape on `InvariantSetBody`
  (`crates/workloop-core/src/worker_v2.rs`), the `worker_dispatch`
  invariant-set validation (`crates/workloop-config/src/lib.rs`), the
  settle-gate proof evaluation and coverage rules
  (`crates/workloop-exec/src/assessment_v2.rs`,
  `crates/workloop-exec/src/request_v2.rs`), the checker prompt
  (`crates/taisan-worker-claude/src/main.rs`), and the normative text
  in `docs/installation-config.md`, `docs/worker-protocol.md`,
  `docs/evidence-gates.md`, `docs/v0.3.md`.
- **Required tier**: `docs/installation-config.md` and
  `docs/worker-protocol.md` are listed surfaces in
  `../review-policy.md`; the diff also rewrites invariant-check
  assessment semantics — where a model verdict settles — which is the
  same class of guarantee those documents claim.
- **Verdict**: no unresolved security findings. A mechanically-proven
  item derives its positive only from supervisor-recorded
  `VerificationResult` rows bound into the request's staged evidence —
  Worker output can neither mint such a record nor place a claim over a
  proven item — so the gate's new path can never read Worker prose as
  proof.

## Assessment

- **Worker cannot mint or widen the proof evidence**
  (`assessment_v2.rs:425-468`): `mechanically_proven` requires, per
  named requirement, a durable `VerificationResult` with
  `result == Pass`, `produced == artifact.produced`, and its id inside
  the request's bound `verification_evidence` — staged input the
  coordinator derives from the durable table
  (`request_v2.rs:1186-1216`), never from Worker-writable space.
  `VerificationResult` rows are written only through
  `Effect::InsertVerificationResult` on the supervisor side
  (`handoff.rs:573-579`, `handoff.rs:601-622`); nothing in the
  report's `invariant_items` can create one. The claim surface is
  unchanged — `claimed_checks` remain claims
  (`docs/worker-protocol.md:302`).
- **A claim over a proven item is rejected coverage**
  (`assessment_v2.rs:494-534`): `assess_items` drops a member claim
  whose id is mechanically proven, so a model can neither record a
  violation against machine evidence nor satisfy coverage twice. The
  opposite direction also holds — an unproven item still needs exactly
  one claim, and a `Negative` report classification keeps
  `complete: false` (`assessment_v2.rs:368-370`), so the new path
  tightens rather than relaxes the settle gate.
- **Wire digest back-compat is preserved, not assumed**: `InvariantItem`
  is untagged so a bare id serializes to the identical string a
  pre-proof set recorded (`worker_v2.rs:544-560`), pinned by
  `an_invariant_set_without_proofs_keeps_its_wire_digest` — a retained
  set's `wire_digest` still verifies against the ref the request
  bound, so old approvals cannot be silently reinterpreted.
- **Bounded at both ends**: requirement tokens pass
  `check_dispatch_token` (256 bytes, control characters refused,
  `lib.rs:601-618`) and the canonical `verification_argv[N]` grammar
  (`lib.rs:572-594`) at the trusted config boundary; the evidence
  bodies the shim re-reads are the already-staged, bounded
  `verification-{i}.json` inputs (`main.rs:798-809`), and the output
  excerpt in the prompt is the recorded bounded tail treated as data.
  No new file read path, env name, mount, or frame format reaches
  Worker-visible or credential-adjacent trees.
- **Grammar check, not state check, at config validation**
  (`lib.rs:1184-1202`): requirement identity is minted per producing
  spec argv under the bound in force when the run recorded; retained
  rows keep their minted string verbatim across bound changes
  (`request_v2.rs:1180-1187` keeps newest records rather than
  refusing), so only canonicality — not satisfiability under the
  current budget — is decidable at this boundary. An unsatisfiable
  binding degrades to the checker path per the proof contract, which
  is the fail-closed direction for a gate.
- **Docs**: the normative wording added to `installation-config.md`,
  `worker-protocol.md`, `evidence-gates.md`, and `v0.3.md` states the
  same contract the settling code enforces — bound `pass` record on
  the exact produced commit, claim-rejection, checker-path fallback.
  No guarantee was weakened.

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| docs: trust-boundary change lacked a `docs/security/reviews/` record | Resolved — this record | record-keeping rule `docs/security/review-policy.md:104-110` |
| bug: config validation refused a requirement index `>= budget.max_verification_commands` as never-mintable, but minted requirement strings persist verbatim in retained `VerificationResult` rows — a `verification_argv[5]` a v1-produced artifact or an earlier-bound admission recorded is satisfiable evidence, so the check turned a legitimate binding into a load error | Resolved in-change — validation refuses only non-canonical forms (grammar, leading zeros, signs/padding, `usize` overflow); the index is no longer compared to the current budget | `crates/workloop-config/src/lib.rs` `verification_requirement_index`, `worker_dispatch()` item validation; retention semantics `crates/workloop-exec/src/request_v2.rs:1180-1187`; verbatim matching `crates/workloop-exec/src/assessment_v2.rs:448-456`; test `worker_dispatch_validates_mechanical_proof_items` |
| hygiene: a duplicated mechanical requirement (`["verification_argv[0]","verification_argv[0]"]`) loaded cleanly and would have recorded the same bound `EvidenceRef` twice on a proven item | Resolved in-change — validation refuses a requirement declared twice (post-trim); each named requirement is bound once | `crates/workloop-config/src/lib.rs` `worker_dispatch()` item validation; test `worker_dispatch_validates_mechanical_proof_items` |

## Residual risk

A canonical but never-recorded index (e.g. an operator typo
`verification_argv[4]` under a four-command profile) stays unsatisfied
forever — the item remains on the checker path rather than erroring,
which the proof contract defines as designed behavior
(`docs/evidence-gates.md` — a declared-but-unsatisfied binding changes
nothing). Config validation cannot distinguish that typo from a
legitimately retained high index without inspecting recorded state it
does not own, so the misconfiguration surfaces as continued model
assessment, not as a wrong verdict.
