# Documentation

Start with the [installation and operation guide](v0.3-installation.md) and [public reference adapters](reference-adapters.md).

## Design and reference documents

- [Principles](principles.md) — product and operational rules.
- [Agent interface requirements](agent-interface.md) — CLI-backed skills, installation deliverables, and verification gaps.
- [Architecture](architecture.md) — ownership, interfaces, adapters, and consistency.
- [Adapter boundaries](adapter-boundaries.md) — replaceable Work Selector and Worker contracts and reference adapters.
- [Public reference adapters](reference-adapters.md) — the packaged public Selector (`public-issue-selector`) and Worker (`taisan-worker-claude`), their configuration surfaces, limits, and the composed example.
- [Repository host contract](repository-host-contract.md) — common semantics, required capabilities, host identity, and GitHub/GitLab validation scope.
- [Runtime adapter contract](runtime-adapter-contract.md) — the neutral shim↔runtime boundary inside the Worker: input delivery, result shape, version probe, bounded log, and adapter selection.
- [Implementation plan](implementation-plan.md) — named phases and v0.1 acceptance gates.
- [Skill walkthrough](skill-walkthrough.md) — clean setup, install, submit, inspect, Attention/decision, and recovery with captured CLI output.
- [Module contracts](module-contracts.md) — typed messages for every module connection and representative flows.
- [Work lifecycle](lifecycle.md) — queue admission, state transitions, retry/resume/cancel, and crash recovery.
- [Capacity model decision](capacity-model-decision.md) — ADR-003 retains one flat slot pool with FIFO admission and rejects executor pools and repo priority.
- [Glossary](glossary.md) — Work, Execution, Invocation, commands, observations, and views.
- [v0.1 validation](v0.1.md) — the first vertical slice and its acceptance tests.
- [v0.2 installation and operation](v0.2.md) — clean install, one-shot and scheduled intake, configuration-only adapter swap, and the fixture/live evidence boundary.
- [v0.2 owner-run checklist](v0.2-owner-run-checklist.md) — real-Issue acceptance scenarios and expected results.
- [v0.2 evidence template](v0.2-evidence-template.md) — labeled fixture/contract versus owner-run live evidence with redaction.
- [v0.3 installation and operation](v0.3-installation.md) — clean install, the executable Worker wire, pinned delivery, operation with captured non-live output, cutover, drain, and rollback.
- [v0.3 owner-run checklist](v0.3-owner-acceptance-checklist.md) — real-Worker acceptance scenarios and expected results.
- [v0.3 evidence template](v0.3-evidence-template.md) — labeled fixture/contract versus owner-run live evidence for the real-Worker run.
- [Development policy](development-policy.md) — risk-based verification planning, contract-derived tests, review and continuous improvement.
- [Release policy](release-policy.md) — acceptance classes, release gates, evidence reuse, candidate identity, and owner sign-off.
- [Binary distribution](distribution.md) — the cargo-dist release pipeline, shipped packages, binary install routes, and owner-side release prerequisites.
- [Decisions and open questions](decisions.md) — assumptions to test before expanding the design.
- [Provenance](provenance.md) — source-system origins by role, implementation status, and the audit-record pointer.


## Historical development notes

The following notes describe the original release plans, not current release status.

## v0.1 direction

The first release aims to run one Work item from the built-in queue through a pull request, review, a bounded fix cycle, and a verified outcome. Users must be able to operate it directly through the CLI and through skills in their existing coding agent. Skills call the same CLI contracts; a second independent control interface is not a release gate. TUI delivery and MCP support are deferred. Duplicate commands, stale views, process loss, and adapter outages must not create duplicate executions or false success.

## v0.2 direction

v0.2 adds one configuration-selected Selector adapter, an internal intake scheduler in `taisan run`, durable one-shot `taisan intake`, and intake history Queries. The [installation and operation guide](v0.2.md) covers a clean install, the default 30-minute interval on a 60-second settings tick, the 120-second adapter timeout, the 10-pending-Work limit, and configuration-only adapter replacement without OS timers. The [owner-run checklist](v0.2-owner-run-checklist.md) and [evidence template](v0.2-evidence-template.md) keep automated fixture/contract evidence separate from owner-run live evidence; the implementing documentation task creates no live Issues, enables no normal-installation automation, and launches no real Workers.

## v0.3 direction

v0.3 makes the Worker boundary executable: Workers launch through a versioned wire (`taisan.worker.declaration/1`, `taisan.worker.request/2`, `taisan.worker.report/2`) with immutable per-Invocation requests, declared capabilities, filesystem/process/network containment, and reference-based credentials — never secret values on argv, in requests, or in reports. Reports from Workers stay evidence, not authority: publication, verification, and completion remain Core- and host-adapter-gated. The [installation and operation guide](v0.3-installation.md), [owner-run checklist](v0.3-owner-acceptance-checklist.md), and [evidence template](v0.3-evidence-template.md) prepared real-Worker acceptance — since executed and recorded as owner-run live evidence in the [release acceptance record](release-acceptance-v0.3.md) and the [filled manual-acceptance record](evidence/v0.3-manual-acceptance.md); the implementing documentation itself created no live Issues, installed no credentials, enabled no normal-installation automation, and executed no live models or host effects.

## Proposals

- [v0.8 Work Continuation](v0.8-work-continuation.md) — recover retained work after interruption and continue `ship` or `converge` work from the last usable stage.
- [Read-only evidence history export for rui](proposal-rui-evidence-export.md). Proposed snapshot, history, and artifact API for an external local search index.
- [rui evidence protocol v1](rui-evidence-v1.md). T1 wire types, generated schema, and synthetic fixtures. The runtime exporter and CLI remain future work.

