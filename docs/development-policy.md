# Development policy — verification-first development

This policy governs planning and verification of changes to taisan. It
complements the product contracts, the [security review policy](security/review-policy.md),
and the [release policy](release-policy.md); it does not replace them.
Its purpose is to discover design gaps before they cause repeated
implementation, review, and repair cycles.

The policy adopts verification-first development as a working practice.
The initial observations in [#654](https://github.com/ttbc-dev/taisan/pull/654)
motivate the approach, but do not establish its effect on total
development throughput.

## 1. Classify the change

Choose assurance methods based on the affected behavior and the cost
of a wrong decision, not the number of changed lines or the model
assigned to the task. A small change to a completion gate can require
more analysis than a large isolated refactor.

| Change characteristics | Planning artifact | Verification method |
| --- | --- | --- |
| Local behavior, simple correction | Observable acceptance criteria; preserved behavior | Focused regression/unit tests |
| State transitions, decision precedence, interacting gates | Decision table; state and evidence invariants | Parameterized tests; model-based tests where useful |
| External interface, wire, adapter, compatibility | Contract matrix derived from producer and consumer contracts | Conformance fixtures, negative cases, minimal real integration |
| Remote effects, concurrency, persistence, recovery | Protocol/state model and fault matrix | Deterministic fault injection, replay/restart tests, simulation where useful |
| Authorization, credentials, containment, untrusted input | Trust boundaries, allowed and forbidden effects, threat model | Negative and isolation tests; applicable security review |
| State space or event interleavings too large to assess reliably by inspection | Scoped formal model, assumptions, safety and conditional liveness properties | Model checking and implementation-conformance evidence |

Use all applicable rows, but combine overlapping artifacts rather
than duplicating documents. A localized change does not need a
decision table, a separate design document, or a new review stage.
Documentation-only edits need only their applicable checks. Escalate
the plan if the actual change crosses additional contracts, exposes
unresolved behavior, or puts a safety invariant at risk.

## 2. Define correctness before behavior-changing implementation

For changes with nontrivial interactions, record a compact verification
plan in the Issue, linked design note, or a planning revision of the PR
before implementing the changed behavior. Existing approved contracts
and tests may be referenced instead of repeated. Investigation and
reproduction can precede the plan.

Record:

- Scope, intended outcome, unchanged behavior, and authoritative
  contracts (including revision/identity when relevant).
- Affected roles, components, entry points, persisted state, external
  effects and invariants; select the methods in section 1 and explain
  important exclusions.
- Observable expected behavior for normal, exceptional and boundary
  conditions. Distinguish facts that are pending, unknown, invalid or
  absent from facts that establish success or failure.
- Verification cases, their expected outcomes, and the source of those
  expectations. Map the affected contract rows to tests or other
  evidence; identify untested claims.
- Unresolved design decisions, assumptions, resource bounds, and
  conditions requiring operator disposition.

Prefer an executable reference implementation or an independent
contract-derived expectation when available. A larger implementation
plan is not a stronger verification plan. Leave implementation choices
to the implementing agent where they do not affect the contract.

Resolve conflicting normative requirements and consequential design
ambiguities with the responsible owner before claiming the task is
ready for autonomous implementation. A bounded investigation can
proceed without pretending the decision has been made. Do not invent
a new contract merely to match current code.

### 2.1 State transitions and recovery

For stateful changes, enumerate the relevant dimensions and reduce
them to meaningful equivalence classes. Include as applicable:

- Current versus stale Work/Execution/Invocation, artifact, spec,
  head and evidence identities.
- Operation or invocation state, report classification, evidence
  presence/validity, and ordering/precedence of competing conditions.
- Normal progression, refusal, failure, unknown outcome, unresolved
  effects, retry budget and exhaustion; all terminal or repair paths.
- Producing versus adopted paths, event processing versus periodic
  reconciliation, and restart/replay entry points.
- Writer-stop, outstanding-action, authorization and capacity fences.

The decision table should make both the permitted next action and
the prohibited action explicit when ambiguity matters. Check that
every reachable resolved class has a disposition, and that a waiting
class has an identified progress event or a bounded recovery/stop
path under stated assumptions. Do not conflate process exit success
with a positive semantic verdict. Safety must hold even when
progress is impossible.

For a protocol change, reason about the complete lifecycle and both
directions where applicable: declaration, data transfer, commitment,
acknowledgment, retention and reclamation. Cover relevant interruption
points before and after durable effects, lost responses, duplicates,
reordering, conflicting identities and compatibility with peers
without the new capability. Bound bytes, operation counts, work per
pass and recovery attempts as appropriate.

Formal modeling is optional when simpler artifacts establish the
required properties. Record abstraction assumptions and check the
implementation against the model; a checked abstract model is not
proof of implementation correctness.

### 2.2 External contracts and security

Use actual versioned producer and consumer shapes rather than
inventing a fixture that happens to pass the new code. Cover accepted
and rejected inputs, optional members, binding/digest/identity,
limits, role restrictions, stale evidence, failure mapping and
supported compatibility combinations. Test that accepted evidence
is actually consumed according to the contract, not simply ignored.

For security-sensitive changes, state the trusted/untrusted sources,
authorized effects and explicit refusal behavior. Apply the existing
security review policy and required review record independently.
Prefer mechanically enforced constraints over instructions to the
model. A passing fixture or prompt boundary alone does not prove
real integration or semantic resistance to adversarial input.

## 3. Derive verification and implement

Derive the verification cases from the recorded expected behavior
before changing it. For a defect, reproduce the failure on the
pre-fix revision where feasible. Prefer parameterized contract
tests and independent fixtures over one test per review symptom.
When a test cannot be run or a failure cannot be reproduced, record
the limitation and the alternative evidence instead of claiming PASS.

Implement the smallest coherent change that satisfies the plan,
including shared decision paths when needed to avoid divergent
behavior. Run the baseline commands in [AGENTS.md](../AGENTS.md)
and the affected contract, failure, security and recovery checks.
Build before testing, as required by the fixture-worker tests.

Tests may be authored by the same agent; do not call them independent
merely because they are separate files. Use independent review,
reference models, fixtures, or separately derived tests where the
risk warrants it. Preserve the approved expectation when the code
fails it; change the expectation only for an explicit contract
correction or approved design decision, with corresponding tests
and rationale.

## 4. Review and converge

Review the verification plan as well as the diff. Reviewers still
need to discover omitted behavior, invalid assumptions, misleading
tests, security problems, and actual implementation defects.
A clean verdict is not proof of correctness or release readiness.

For each material finding:

1. Establish the evidence and violated contract; distinguish an actual
   defect from a specification gap or incorrect reviewer premise.
2. If a new design case is discovered, update the decision table,
   contract or fault matrix before the corrective implementation.
3. Add or strengthen a regression when the failure is mechanically
   observable. Check sibling paths and interactions rather than
   addressing only the flagged line.
4. Re-run affected verification on the new revision. Apply existing
   review, security and release acceptance rules; do not waive a
   mandatory check solely to shorten the loop.

Use existing bounded review and recovery policies. Stop and surface
unresolved design decisions or important missing evidence instead of
spending repeated cycles on the same unsupported assumption.

## 5. Retain and improve the verification basis

Keep durable reusable behavior in the relevant normative contract
and regression tests, not only in a PR conversation. Keep
task-specific tables and evidence in the Issue, PR or scoped note.
Link an existing contract/test when it already covers the case.
A newly found defect should improve future detection where feasible;
do not add a new checklist or process stage for every isolated case.

A PR should identify the plan and its revision, affected invariants,
test-to-contract coverage, actual results, limitations and deferred
verification. Label fixture/deterministic evidence separately from
real integration evidence. Record scope changes and reasons.

## 6. Evaluate the practice

Treat this policy as a development practice to refine with
operational evidence. For nontrivial changes retain, where available,
planning start and end, implementation/PR timestamps, review/fix
rounds and their verdicts, verified defects and regressions,
validation completion, total usage/cost, and human intervention.
Unknown measurements stay unknown. Include abandoned or
non-converged tasks; do not select only successful examples.

Compare total lead time and cost including verification design,
not just PR-to-merge time. Assess final quality, live acceptance
and throughput (completed acceptable tasks per unit of time)
alongside loop length. Changes in task complexity, models, tools,
review settings and concurrency are possible confounders. Do not
claim causality from the initial observations.

Use the lightest method that gives credible evidence for the
change's risks. Reassess the policy after accumulating cases;
no mandatory new Skill, formal-methods toolchain, agent stage, or
runtime gate is introduced by this document.

## 7. Scope of authority

This policy applies to development in this repository, including
human and agent contributions. It does not change the product
protocols, approved security invariants, release acceptance classes
or ownership of external effects. It does not authorize paid
live runs, production deployment, merge or publication. Those
actions remain governed by the applicable existing policy and
owner authorization.
