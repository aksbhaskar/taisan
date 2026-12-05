# Capacity model: one flat slot pool

## ADR-003: retain the flat capacity model and reject executor pools

Status: owner decision record, design-only. This document records a rejected
proposal; it authorizes no runtime change and claims no new implementation.
[Work lifecycle](lifecycle.md#queue-admission) owns the admission rules,
[recovery policy](recovery-policy.md#human-waiting-and-capacity) owns slot
release, and [module contracts](module-contracts.md) owns the store shape.

Decision: **the flat capacity model is retained.** There is one global count
of execution slots and no per-executor pools. Admission is FIFO; no repository
priority ordering is added. This is a standing decision, not an interim step.

## What the decision keeps

| Concern | Retained rule |
| --- | --- |
| Capacity unit | One global slot count. `ready`, `running`, `waiting`, `uncertain`, and `stopping` each hold one slot; `queued`, `paused`, and the terminal states hold none. A slot is not scoped to an executor, repository, host, or Work. |
| Ordering | Pending Executions are ordered by their committed `enqueued_at` sequence and then Execution ID. Dispatch scans for the oldest currently eligible Execution and advances past a blocked or unavailable head, recording a retryable diagnostic. |
| Priority | None. There are no priority lanes, no manual reordering, and no implicit repository preference. A Command replay keeps the original sequence. |
| Per-repo caps | None, and therefore no interaction to specify. Because capacity is neither partitioned nor capped per repository, there is no cross-cap arithmetic, no borrow-between-pools rule, and no per-repo accounting to reconcile. |
| Held capacity | An ordinary automatic wait keeps the slot; a human handoff releases it only after writer-stop or write-prevention proof, per the recovery policy. The flat model does not add a second acquisition path. |

The invariant that "no manual ordering, priority lanes" exists in v0.1 is the
same statement as this decision. It is not superseded by the rejection of
pools; it is what the rejection preserves.

## Alternatives rejected

| Shape | Decision and reason |
| --- | --- |
| Executor pools as the only capacity currency, with repository priority for ordering | Rejected. Multi-repo concurrent execution has no operational evidence base in this system yet, so pool sizing and priority weights would be speculative. Priority ordering would also need a new starvation bound — a guarantee that low-priority repos still drain — which is structure the system does not currently need. |
| Global slots plus a per-repo cap as a fairness valve | Rejected for now. A cap only has meaning against observed contention between repositories; without that evidence it would encode a guess and complicate the one-slot-one-Execution accounting. |
| Flat slots plus repo priority ordering, still one pool | Rejected for now. Priority reorders FIFO and therefore reintroduces the starvation question a bound must answer; the same evidence gap applies. |

## The migration claim is rejected

The rejected framing is that pool admission is the target capacity model and
the flat model is an interim step that migrates cleanly to pools later. That
framing is explicitly rejected.

- Retaining the flat model is a standing decision, not a waypoint. Nothing about
  the current slot accounting is a partial pool implementation, and no stored
  capacity record is reserved for a future pool identity.
- There is no presumed migration path. Pool admission is not a later phase of
  this model; it is a different model that would have to supersede this one.
- Revisiting pool admission requires new multi-repo operational evidence and a
  fresh decision. It does not follow from this document, and this document
  cannot be cited as authorization to begin that migration.

An implementer who finds a partially built pool should treat it as unapproved
scope, not as evidence that the migration was already decided.

## Operational need left unserved

Rejecting pools leaves two needs unserved by design:

- **Cross-repo admission fairness.** A busy repository can consume the global
  slots in enqueue order; the flat model offers no mechanism that reserves
  capacity or ordering weight for another repository.
- **Per-repo capacity caps.** There is no way to bound how much of the global
  capacity one repository may occupy, and consequently no per-repo saturation
  signal.

Both are acknowledged gaps, not silent omissions. They remain available to
revisit when multi-repo operation produces real evidence: observed contention,
queue-stall diagnostics from the `capacity` Query, and a demonstrated need for
fairness or per-repo limits. At that point a new decision record would define
the model, the starvation bound, and the accounting interaction. No such
evidence exists today, so neither need is implemented or scheduled here.
