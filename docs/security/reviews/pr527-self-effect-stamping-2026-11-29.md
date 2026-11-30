# Per-change security review — PR #527 (self-effect stamping on lane write paths)

- **Scope**: branch `issue-315-rescue` — self-effect key and stamp
  read/write paths in `crates/workloop-exec/src/self_effect.rs`,
  `workspace.rs`, `remote_prepare.rs`, `remote_custody.rs`, the
  serve-time checkpoint-flush gate in
  `crates/workloop-executor/src/runner.rs`, the verified-writer
  classifier in `crates/workloop-core/src/provenance.rs`, and the
  workloop-github classification adapter in
  `crates/workloop-github/src/writer.rs` (this record included).
- **Required tier**: `runner.rs` is a listed required surface, and the
  change adds new file read/write paths (`.self-effect-key`,
  `.self-effects/*.json`) over lane-controlled trees —
  `../review-policy.md` "Review required".
- **Verdict**: no unresolved findings. The stamps are minted with an
  installation-held key (mode-0600, owner-only, `O_NOFOLLOW`,
  symlink-refusing load), write atomically (private tmp + rename +
  directory fsync), and every keep/adopt decision on a persisted stamp
  is backed by `verify_mac` plus the bound fields the decision relies
  on — never a subset of unauthenticated fields.
- **Review trail**: the change was produced and corrected through the
  PR's shadow-review converge loop; each posted finding was verified
  against the code and either fixed in-change or waived with a reason,
  with an independent manifest cross-check per round.

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| `classify_mutation` bound `Own` to subject/digest/`execution_id` only — a stamp minted for another Invocation of the same Execution classified `Own` though `verify_stamp` refuses it as `Binding{invocation_id}` | Resolved in-change — `Own` now requires the stamp's full bound identity (Execution and Invocation); a verified stamp under a different invocation classifies `Managed` with its own attribution | `provenance.rs` `classify_mutation`; regression test `self_effect_stamp_from_another_invocation_of_this_execution_is_managed` |
| `ensure_receipt_stamp` kept any existing stamp whose `effect_digest` matched the on-disk receipt — a non-verifying stamp (wrong key, bad MAC, foreign subject) was never repaired, leaving the receipt permanently unverifiable | Resolved in-change — the keep decision now requires `verify_mac` plus embedded subject and digest naming the durable receipt; anything else is re-stamped under the lane authority | `workspace.rs` `ensure_receipt_stamp`; regression test `receipt_stamp_convergence_rejects_a_stamp_that_does_not_verify` |
| Per-change review record missing for a diff touching required surfaces | Resolved in-change — this record | `docs/security/reviews/`; `../review-policy.md` Record-keeping |
| `assemble_collection` stamps the checkpoint flush under the endpoint's `self_effects` but does not attach the stamp to the transfer, so the receiving coordinator cannot verify it | Waived — the stamp is endpoint-side provenance for a future adopting consumer; carrying it on `ExecutorTransferV1` is a protocol change and verification would need the endpoint-held key regardless. The PR body discloses deferred adoption as out of rescue scope | `remote_custody.rs` `assemble_collection`; PR body deviation disclosure |
| Remote `PrepareReceipt` stamp cannot be verified by a local-`Receipt` verifier (different schema under a different tag) | Waived — deliberate: the remote receipt is its own encoding under the `remote-workspace:` subject and `self-effect-remote-prepare-receipt-v1` tag, so the two encodings can never collide in a shared self-effects directory or cross-verify misleadingly | `remote_prepare.rs` stamp comment and `stamp_subject` |
| `classify_host_effect`/`classify_receipt_effect`, `verify_checkpoint`/`verify_effect` have no production callers | Waived — disclosed deviation: they are the adapter surface for a host-observation adoption path that is out of rescue scope | PR body deviation disclosure; `writer.rs`; `self_effect.rs` |
| Independent manifest cross-check: `Managed` docs still said "a different Execution" while cross-invocation stamps began classifying `Managed`, shifting `decide_record_claim`/`quarantine_decision`/`provenance_decision` semantics unannounced | Resolved in-change — class docs now state "a different Execution, or a different Invocation of this Execution"; the decision shift is pinned in `self_effect_stamp_from_another_invocation_of_this_execution_is_managed` | `provenance.rs` class docs; `provenance_contract.rs` |
| Independent manifest cross-check: the keep decision's embedded-subject leg was untested and the "earlier Execution keeps attribution" comment described a path unreachable under current prepare semantics (`request_digest` binds execution+invocation) | Resolved in-change — `receipt_stamp_convergence_rejects_a_subject_mismatched_stamp` pins the subject leg; comments reworded to the reachable same-request re-prepare case | `workspace.rs`; `workspace_preparation.rs` |

## Residual risk

The endpoint-side stamps are verifiable but no production adoption
consumer reads them yet — a stamped effect is protected from forgery
today and from unverifiable holds only once the deferred adoption path
lands. A corrupt (unparseable) stamp file still refuses typed at
`read_stamp` rather than converging; consistent with the repo's
corruption-is-a-typed-refusal rule, repair is manual. The withheld
inconclusive candidate carried no actionable claim.
