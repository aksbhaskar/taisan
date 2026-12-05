# Release policy

This policy governs the acceptance and publication of Taisan releases.
It separates the rigor of the release decision from the size of the
test campaign: every release needs traceable evidence, but not every
release needs a full live acceptance run.

[Binary distribution](distribution.md) defines the packaging and delivery
mechanics. [Security review policy](security/review-policy.md) remains
applicable independently of the acceptance class. The version-specific
freeze records and acceptance plans are historical evidence, not the
default test scope for subsequent releases.

## 1. Select the acceptance class

Classify the release from the cumulative diff against the last published
release on the target line, the affected contracts and invariants, and the
capabilities claimed in the release notes. Version numbers are a useful
default, not a substitute for impact analysis.

| Class | Typical use | Minimum acceptance scope |
| --- | --- | --- |
| Full Acceptance | A new milestone, new orchestration capabilities, broad or interacting contract changes | Milestone-specific acceptance matrix, affected end-to-end workflows, failure and recovery scenarios, and the claimed platform/configuration matrix |
| Targeted Acceptance | A patch that repairs a shared boundary, adds support within an existing contract, or changes a cross-component execution path | Regression and contract tests plus live end-to-end evidence for the changed paths and representative existing reference paths |
| Maintenance Release | A localized correction with a demonstrably limited behavioral impact, or documentation/packaging maintenance | Baseline checks, focused regression tests and an applicable artifact or installation smoke test |

A patch release is for corrections on an existing release line, not for
unrelated roadmap features. A patch can require Full Acceptance if its
impact warrants it; a small diff is not evidence of small risk.

Select the most demanding applicable class if the release combines
changes of different risk. Escalate when the impact cannot be bounded,
when an invariant is newly at risk, or when an essential contract lacks
adequate prior evidence. Do not downgrade the class merely to meet a date.

## 2. Define the release plan before live execution

Create a release tracking issue with:

- Target version, previous release/tag, blocking changes and scope.
- Acceptance class and rationale, including affected interfaces, roles,
  supported configurations, persistent data, failure paths and invariants.
- An explicit scenario matrix: required new deterministic and live
  evidence, inherited evidence, and excluded or unverified scenarios.
- Expected outcomes, permitted operator decisions, stop conditions,
  and the owner approval boundary for external effects.
- Packaging, upgrade, release-note and publication checks.

Keep version-specific scenario details in the release issue or acceptance
plan rather than expanding this policy with each release.

## 3. Common gates

Every class must pass the following gates, with scenario depth selected
under sections 1 and 2.

### G1 — Deterministic regression

Run the repository's baseline verification on the pinned release candidate
(build before test, since contract tests spawn the fixture binary):

```sh
cargo fmt --check
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Require the applicable CI checks and security reviews. Add a regression
for each repaired defect where feasible; record the reason and alternative
evidence when it is not. Run affected contract and failure-path tests,
including independent fixtures or deterministic fault injection where
they can establish the claim without a paid live run. A fixture passing
does not establish real-provider interoperability.

### G2 — Existing behavior

Preserve supported reference configurations and documented behavior unless
an intentional compatibility change is explicitly approved and documented.

For Full or Targeted Acceptance, run representative existing live
workflows that exercise changed shared boundaries. Cover the relevant
roles and final outcomes, not just startup or a successful model call.
For Maintenance Releases, focused regression and smoke evidence may
suffice where the impact analysis shows that no live workflow claim
needs revalidation.

### G3 — Changed behavior and integrations

Demonstrate the corrected or new behavior against the predeclared
acceptance conditions. For Full Acceptance, exercise the milestone's
complete required matrix. For Targeted Acceptance, select only the
affected workflows and relevant failure/recovery paths. For Maintenance
Releases, this may be satisfied by deterministic regressions.

A real operational trial can count as live acceptance if its candidate,
configuration, expected results and evidence meet this policy. Do not
repeat a valid trial merely to produce a separate formal run. Separate
operator integration evidence from the public reference support claims.

For affected orchestration paths, verify the relevant invariants:
no duplicate writer or unintended external effect, no stale-head success,
bounded execution/recovery, correct authorization and evidence binding,
and preservation of required artifacts. Worker reports do not replace
the Core's independent completion gates. Normal-path acceptance must not
depend on direct store edits, fabricated evidence or bypassed safety gates.

### G4 — Packaging, compatibility and publication

- Align workspace versions, dependent version requirements, lockfile and
  reported binary/declaration identities as applicable.
- Validate the distribution plan, target build matrix, changed binaries
  and install surfaces. Smoke-test release-candidate artifacts on the
  representative supported platforms selected in the plan. Binary
  availability alone does not prove runtime or containment support.
- For changed config, wire, storage or packaging behavior, test upgrade
  from the previous supported release with representative retained state;
  record required migration/configuration steps, compatibility limits
  and rollback constraints. If unchanged, record why a narrower
  upgrade check is sufficient.
- Prepare release notes and user documentation from the verified scope.
  Describe known limitations and distinguish live, fixture and unverified
  behavior.
- Use non-publishing candidate builds for pre-publication checks. The
  existing tag-triggered distribution workflow publishes artifacts;
  do not push a release tag as a way to obtain a test build.
- Obtain explicit owner go/no-go before tagging/publishing or updating
  distribution channels. Verify the published tag, artifact identities,
  checksums, attestations and applicable installation routes afterward.
  Record and resolve publication failures before declaring completion.

See [distribution](distribution.md) for the current release mechanism.
This policy does not authorize a change to that mechanism.

## 4. Reuse acceptance evidence by impact, not by convenience

A prior release's accepted evidence may establish unchanged behavior
without rerunning every live scenario. For each inherited claim record
the source release, scenario/evidence locator, tested configuration and
why the candidate diff does not invalidate it.

Review changes to shared dependencies, configuration defaults, worker
and host contracts, state transitions, durable identities and schemas,
transport, containment, credentials, verification, packaging and the
test harness itself. A change outside a scenario's obvious module may
still invalidate its assumptions.

Do not inherit evidence for an untested configuration, a previously
unverified claim, or a materially changed boundary. Do not inherit the
baseline CI result: run the baseline gates for the candidate. Evidence
reuse does not remove the independent security review requirements.

When a run reveals a defect:

1. Record the failing scenario, violated condition and evidence.
2. Determine whether it is a release blocker or a separately tracked
   limitation.
3. After a fix, pin the new candidate and rerun baseline checks plus
   affected evidence. Carry forward unaffected live evidence with a
   recorded justification rather than restarting the entire campaign.
4. Expand the plan when the fix crosses additional contracts or exposes
   a previously unaccounted-for failure class.

An unexplained failure of a required scenario, missing required evidence,
or a regression of a safety invariant blocks publication. A known
non-blocking limitation may be deferred only with explicit owner
disposition, impact and a tracking issue. A disposition is not a claim
that the defect is fixed. Narrow a support claim rather than present an
unverified capability as accepted; do not waive a safety invariant.

## 5. Evidence and candidate identity

Keep a version-specific acceptance record, normally
`docs/evidence/v<version>-acceptance.md`, linked from the release issue
and release notes. It should contain:

- Previous release, acceptance class, impact assessment and candidate
  full commit SHA; relevant component revisions, binary hashes,
  environment and sanitized configuration.
- Scenario matrix with explicit evidence class (deterministic/fixture,
  live, inherited, or unexercised), expected outcome, verdict and
  evidence locator; rationale for inheritance or exclusion.
- For live runs: replay commands, relevant Work/Execution/Invocation
  and head/artifact identities, observed outcome, elapsed time,
  operator decisions and recovery interventions, and available
  usage/cost (unknown if not measured).
- Baseline checks, artifact and upgrade verification, known limitations,
  blocker dispositions and owner acceptance.

Retain reproducible evidence rather than just screenshots or a PASS
summary. Use controlled repositories and owner-authorized external
effects. Public records are English, standalone and sanitized; do not
include secrets, private source links or unnecessary operational
identifiers. Retain sensitive run details separately where needed.

Pin the candidate after its scope and version metadata are aligned.
Record the actual tested commit and identify every subsequent change.
A later merge never silently extends acceptance. A strictly
non-behavioral release-documentation change may carry forward code
evidence if the diff proves that code, config, tests, build inputs and
release mechanics are unchanged. If packaging or documentation is itself
the subject of a claim, validate that change too. Record the final tag
target and its relationship to the tested candidate; use an annotated
`v<version>` tag and never move a published release tag.

## 6. Release decision checklist

- [ ] Acceptance class, scope, scenario matrix and explicit exclusions recorded.
- [ ] Candidate pinned; baseline and applicable contract/security checks passed.
- [ ] Required live and deterministic evidence passed; inherited evidence justified.
- [ ] No unresolved release blockers; limitations tracked and accurately disclosed.
- [ ] Candidate packaging, compatibility and release notes verified.
- [ ] Owner approved the exact candidate and acceptance record for publication.
- [ ] Published artifacts and distribution channels verified; final record linked.

The release issue is complete only after publication verification. This
policy is a planning and decision contract, not authorization to spend
model tokens, modify external repositories, deploy to production, merge
changes, or publish releases without the appropriate owner approval.
