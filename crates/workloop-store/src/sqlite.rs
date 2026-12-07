//! The SQLite store: current-state tables plus an append-only `event_log`.
//! Structural invariants live in constraints and partial unique indexes;
//! transition legality stays in `work`. One connection behind a mutex
//! serializes transactions within a process; across processes (every CLI
//! invocation is one) immediate transactions reserve the writer before reading.
//! Contenders wait on the busy timeout before observing a snapshot, so a later
//! `transact` write never needs to upgrade a stale WAL snapshot. Queries and
//! `preview` instead use `transact_deferred`: they hold no writer lock while
//! only reading, and a write they perform upgrades the snapshot — failing
//! with `SQLITE_BUSY`/`SQLITE_BUSY_SNAPSHOT` when a writer or a newer commit
//! intervened rather than waiting on the lock.
//!
//! `PRAGMA user_version` is the format gate: `25` is the current format
//! (see `FORMAT_VERSION`). A file stamped `1` through `24`
//! must carry the complete recognized schema of its version and
//! upgrades additively at open; a stamped file whose schema is foreign
//! or incomplete, an unversioned database with user tables (a slice-0
//! file — archive-only), and a newer version are all refused at open.

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use workloop_core::arm::{
    ArmDecision, ArmHold, ArmState, BindingProvenance, ChangeBinding, ReviewArm,
};
use workloop_core::command::{CommandDecision, CommandId};
use workloop_core::domain::*;
use workloop_core::identity::{
    AdapterId, ChangeRequestRef, CommitRevision, HostActorRef, HostInstanceId, RepositoryId,
    RepositoryRef, StoreId, canonical_host_instance,
};
use workloop_core::observation::{DeliveryId, DeliveryScope, Observation};
use workloop_core::ports::ProcessEvidence;
use workloop_core::store::{
    CommandRecord, Deferral, Effect, HostActionIntent, IntakeCandidate, IntakeCandidateStatus,
    IntakeRun, IntakeRunState, IntakeSettingsRecord, IntakeSourceOwner, OutboxHold, ReadView,
    RecoveryIntent, RecoveryIntentState, Store, StoreError, TxView,
};
use workloop_core::worker::WorkerRequestExport;

const SCHEMA: &str = include_str!("schema.sql");

/// The only store format this binary reads or writes. `2` added the
/// `invocations.descendants` column and the artifact-handoff and
/// verification tables; `3` adds the `worker_request_exports` table;
/// `4` adds the body catalogue's explicit `pin_state`; `5` adds the
/// `reclaim_plans` / `reclaim_plan_entries` tables; `6` adds the
/// request's durable Worker adapter binding; `7` adds the usage row's
/// durable `last_progress_basis`; `8` adds the `intake_runs` /
/// `intake_candidates` tables (`docs/intake-identity-storage.md`);
/// `9` adds the `intake_settings` admission record (#213);
/// `10` adds the `recovery_intents.retirement_generation` column (#139);
/// `11` adds the `worker_request_bodies` canonical-body record for the
/// versioned executable Worker request (`docs/v0.3.md`, #256);
/// `12` adds the `finding_occurrences.summary` column (#264);
/// `13` adds the `observations_execution` evidence-lookup index;
/// `14` adds the `executor_bindings` / `executor_operations` durable
/// remote-binding tables (`docs/executor-transport-contract.md`, #375);
/// `15` adds the `executor_collections` durable remote-collection
/// record (`docs/executor-transport-contract.md` §6, #376);
/// `16` adds the usage row's per-pair `merge_check_services` cursor,
/// which replaces the merge-check service record's observation rows.
/// `17` adds the `invocation_requests.placement_binding` column —
/// the immutable executor-placement record every request carries at
/// admission (`docs/remote-executor.md` §2.2, #379);
/// `18` adds the `outbox_holds` record (#516) — why each held pending
/// intent was not attempted in the pass that last recorded it.
/// `19` adds the `artifact_handoffs.verification_placement` column —
/// the verification placement and bound executor pinned when the
/// handoff row is created (#506).
/// `20` adds the `executor_reconcile` durable reconciliation cursor
/// (`docs/executor-transport-contract.md` §14, #378).
/// `21` adds the `review_arms` / `review_arm_events` review-arm ledger
/// (`docs/review-arming.md` §3, #310).
/// `22` adds the `verification_runs` durable supervisor-authorized
/// remote-verification record (`docs/executor-transport-contract.md`
/// §6, #383).
/// `23` adds the `works.change_binding` adoption record and the
/// `adopted_artifacts` per-head provenance rows
/// (`docs/existing-pr-adoption.md`, #382).
/// `24` adds the `review_coverage` per-head evidence table and the
/// `review_repository_service` per-repository service stamp
/// (`docs/review-arming.md` §6, #322).
/// `25` reshapes `review_arms` into the producer-liveness
/// gate's arm ledger, replaces `review_arm_events` with the
/// `review_arm_decisions` log, adds `change_bindings`, and adds
/// `works.provenance` (`docs/review-arming.md` §3–§4, #311).
/// Older files upgrade additively at open.
pub(crate) const FORMAT_VERSION: i64 = 25;

/// The tables `SCHEMA` installs. A file stamped `user_version=1` must
/// hold all of them before any mutating pragma runs — the version stamp
/// alone is not proof the file is this store's format — unless it is the
/// previous release's v1 store, which holds every table except
/// [`ADDITIVE_TABLES`] and is upgraded in place.
const EXPECTED_TABLES: &[&str] = &[
    "adopted_artifacts",
    "artifact_handoffs",
    "attention_acks",
    "body_catalog",
    "body_pins",
    "capacity_slots",
    "change_bindings",
    "commands",
    "deferrals",
    "event_log",
    "executions",
    "executor_bindings",
    "executor_collections",
    "executor_operations",
    "executor_reconcile",
    "finding_occurrences",
    "host_action_intents",
    "id_counters",
    "intake_candidates",
    "intake_runs",
    "intake_settings",
    "invocations",
    "invocation_requests",
    "issue_claims",
    "observations",
    "outbox_holds",
    "reclaim_plan_entries",
    "reclaim_plans",
    "recovery_decisions",
    "recovery_intents",
    "resource_reservations",
    "review_arm_decisions",
    "review_arms",
    "review_coverage",
    "review_repository_service",
    "review_rounds",
    "round_judgments",
    "run_lease",
    "specs",
    "stop_intents",
    "store_meta",
    "verification_results",
    "verification_runs",
    "worker_request_bodies",
    "worker_request_exports",
    "work_issue_refs",
    "work_usage",
    "works",
];

/// The tables the run-lease slice added on top of the previous
/// release's v1 store while it was still stamped `1`. Together with
/// [`V2_ADDED_TABLES`], [`V3_ADDED_TABLES`], [`V5_ADDED_TABLES`], and
/// [`V8_ADDED_TABLES`] they are the set a stamped file may legitimately
/// lack and still be upgraded in place by the additive migration.
const ADDITIVE_TABLES: &[&str] = &["body_catalog", "body_pins", "recovery_intents", "run_lease"];

/// Tables the v1 → v2 migration adds. Everything else in
/// `EXPECTED_TABLES` must already be present for a `user_version=1`
/// file to migrate — that check is what keeps a foreign stamped file
/// refused instead of silently reshaped.
const V2_ADDED_TABLES: &[&str] = &["artifact_handoffs", "verification_results"];

/// Tables the v2 → v3 migration adds (same additive shape as v1 → v2).
const V3_ADDED_TABLES: &[&str] = &["worker_request_exports"];

/// The tables the U2.6 two-phase cleanup slice adds on top of the
/// format-4 store while it is still stamped `4`. Like the additive set
/// they are installed by the same `SCHEMA` batch on upgrade.
const V5_ADDED_TABLES: &[&str] = &["reclaim_plan_entries", "reclaim_plans"];

/// Tables the v7 → v8 migration adds (the v0.2 intake records). Like
/// the earlier additive sets, they are installed by the same `SCHEMA`
/// batch on upgrade.
const V8_ADDED_TABLES: &[&str] = &["intake_candidates", "intake_runs"];

/// The table the v8 → v9 migration adds (the intake-settings admission
/// record). Installed by the same `SCHEMA` batch on upgrade.
const V9_ADDED_TABLES: &[&str] = &["intake_settings"];

/// The table the v10 → v11 migration adds (the canonical v2 Worker
/// request bodies). Installed by the same `SCHEMA` batch on upgrade.
const V10_ADDED_TABLES: &[&str] = &["worker_request_bodies"];

/// The tables the v13 → v14 migration adds (the durable executor
/// bindings and operation ledger). Installed by the same `SCHEMA`
/// batch on upgrade.
const V13_ADDED_TABLES: &[&str] = &["executor_bindings", "executor_operations"];

/// The table the v14 → v15 migration adds (the durable remote
/// collection record). Installed by the same `SCHEMA` batch on
/// upgrade.
const V14_ADDED_TABLES: &[&str] = &["executor_collections"];

/// The table the v17 → v18 migration adds (the durable outbox hold
/// record, #516). Installed by the same `SCHEMA` batch on upgrade.
const V17_ADDED_TABLES: &[&str] = &["outbox_holds"];

/// The table the v19 → v20 migration adds (the durable remote
/// reconciliation cursor, #378). Installed by the same `SCHEMA`
/// batch on upgrade.
const V19_ADDED_TABLES: &[&str] = &["executor_reconcile"];

/// The tables the v20 → v21 migration adds (the review-arm ledger —
/// `docs/review-arming.md` §3, #310). Installed by the same `SCHEMA`
/// batch on upgrade.
const V21_ADDED_TABLES: &[&str] = &["review_arm_events", "review_arms"];

/// The table the v21 → v22 migration adds (the durable
/// supervisor-authorized remote-verification record, #383).
/// Installed by the same `SCHEMA` batch on upgrade.
const V22_ADDED_TABLES: &[&str] = &["verification_runs"];

/// The table the v22 → v23 migration adds (the adopted-artifact
/// provenance rows, #382). Installed by the same `SCHEMA` batch on
/// upgrade; v23 also adds the `works.change_binding` column.
const V23_ADDED_TABLES: &[&str] = &["adopted_artifacts"];

/// The tables the v23 → v24 migration adds (the per-head coverage
/// evidence table and the per-repository service stamp,
/// `docs/review-arming.md` §6, #322). Installed by the same `SCHEMA`
/// batch on upgrade.
const V24_ADDED_TABLES: &[&str] = &["review_coverage", "review_repository_service"];

/// The tables the v24 → v25 migration adds (the review-arming gate:
/// durable change bindings and the arm decision log, #311; the
/// `review_arms` reshape, the `review_arm_events` drop, and
/// `works.provenance` are guarded ALTER/DDL, not new tables).
const V25_ADDED_TABLES: &[&str] = &["change_bindings", "review_arm_decisions"];
/// How long a writer waits on the file lock before `SQLITE_BUSY` surfaces.
/// Connection-local (applies inside `transact` and during `init` itself) and
/// set explicitly so the guarantee does not depend on the binding's default.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

pub struct SqliteStore {
    pub(crate) conn: Mutex<Connection>,
}

/// The process claiming the run lease: pid plus the opaque start-time
/// verifier captured for it, and a per-acquisition nonce so two
/// acquisitions by one process (or one test process standing in for two
/// drivers) never read as the same holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLeaseOwner {
    pub pid: i32,
    pub started_at: String,
    pub nonce: String,
}

/// Why the run lease could not be granted. Every variant fails closed:
/// the caller starts no pass.
#[derive(Debug)]
pub enum RunLeaseError {
    /// The recorded owner is provably alive — a second driver is
    /// refused with `lock.held`.
    Held {
        owner_pid: i32,
    },
    /// The recorded owner's liveness could not be inspected — never
    /// treated as stop proof, never granted.
    Unavailable {
        reason: String,
    },
    Store(StoreError),
}

impl std::fmt::Display for RunLeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held { owner_pid } => write!(f, "lock.held: run lease held by pid {owner_pid}"),
            Self::Unavailable { reason } => {
                write!(
                    f,
                    "lock.unavailable: run lease owner uninspectable: {reason}"
                )
            }
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RunLeaseError {}

/// Nonces of lease grants held by live guards in this process, with a
/// reference count so one holder's release cannot mark dead a nonce
/// another live holder still owns. A recorded owner row naming this
/// process (same pid and started_at) with a nonce absent from the map
/// belongs to a guard that was dropped while its release write failed
/// — provably gone, so the lease is reclaimable without waiting for
/// the process to die. A nonce still present belongs to a live guard
/// in this process and must report `Held` like any other live owner.
static LIVE_LEASE_NONCES: LazyLock<Mutex<HashMap<String, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Process-wide gate held across the whole lease acquire window —
/// row read, ownership write, commit, and nonce registration. The
/// committed row and the holder's nonce registration must be atomic
/// with respect to other connections in this process: without the
/// gate, a second connection can observe the committed row in the
/// gap before `register_live_nonce` runs, find the recorded nonce
/// absent from [`LIVE_LEASE_NONCES`], and reclaim a lease a live
/// same-process guard still holds.
static LEASE_ACQUIRE_GATE: Mutex<()> = Mutex::new(());

fn register_live_nonce(nonce: &str) {
    if let Ok(mut nonces) = LIVE_LEASE_NONCES.lock() {
        *nonces.entry(nonce.to_string()).or_insert(0) += 1;
    }
}

fn renew_live_nonce(nonce: &str) {
    // A renewal is the same logical grant re-entering: it must not
    // double-count its own presence, but it re-arms the nonce when an
    // earlier release write forgot it while the row survived.
    if let Ok(mut nonces) = LIVE_LEASE_NONCES.lock() {
        nonces.entry(nonce.to_string()).or_insert(1);
    }
}

fn forget_live_nonce(nonce: &str) {
    if let Ok(mut nonces) = LIVE_LEASE_NONCES.lock()
        && let Some(count) = nonces.get_mut(nonce)
    {
        *count = count.saturating_sub(1);
        if *count == 0 {
            nonces.remove(nonce);
        }
    }
}

fn is_live_nonce(nonce: &str) -> bool {
    // An uninspectable registry fails closed: the nonce reads as live
    // so a recorded owner is never reclaimed on doubt.
    LIVE_LEASE_NONCES
        .lock()
        .map(|nonces| nonces.contains_key(nonce))
        .unwrap_or(true)
}

/// A granted run lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunLeaseGrant {
    /// No prior owner (or the same holder re-entering).
    Acquired,
    /// A previous owner's lease was reclaimed after inspection proved
    /// it gone.
    Reclaimed { previous_pid: i32 },
}

/// What the read-only gate probe (`SqliteStore::store_probe`) learns
/// about a `--db` candidate without mutating it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreProbe {
    /// The file already is (or claims to be) a store: a nonzero
    /// `user_version` stamp, or a version-0 database still carrying
    /// user tables — the pre-v1 archive shape `open` refuses as
    /// unsupported rather than bootstrapping. Route it to `open`,
    /// whose format gate classifies it before any mutating pragma.
    Existing,
    /// `open` would bootstrap this file: a version-0 database with no
    /// user tables — the exact shape `init`'s gate reads as a fresh
    /// store candidate (an empty file included). Refuse it.
    BootstrapEligible,
    /// The probe could not open the file or read its stamp (a
    /// non-database, a permission failure, or a lock it could not
    /// wait out): nothing is proven about it.
    Unreadable,
}

impl SqliteStore {
    pub fn open(path: &std::path::Path, capacity: u32) -> Result<Self, StoreError> {
        let conn = Connection::open(path).map_err(internal)?;
        Self::init(conn, capacity)
    }

    /// In-memory store for contract tests.
    pub fn in_memory(capacity: u32) -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().map_err(internal)?;
        Self::init(conn, capacity)
    }

    /// Read-only probe for the missing-store gate: classify `path` by
    /// the same markers `init`'s format gate reads — the
    /// `user_version` stamp and, for a version-0 file, whether any
    /// user tables remain. No bootstrap, no WAL pragma, no schema
    /// writes.
    pub fn store_probe(path: &std::path::Path) -> StoreProbe {
        let Ok(conn) = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) else {
            return StoreProbe::Unreadable;
        };
        if conn.busy_timeout(BUSY_TIMEOUT).is_err() {
            return StoreProbe::Unreadable;
        }
        let Ok(version) = conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)) else {
            return StoreProbe::Unreadable;
        };
        if version != 0 {
            return StoreProbe::Existing;
        }
        match conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type='table' AND name NOT LIKE 'sqlite_%')",
            [],
            |r| r.get::<_, bool>(0),
        ) {
            Ok(true) => StoreProbe::Existing,
            Ok(false) => StoreProbe::BootstrapEligible,
            Err(_) => StoreProbe::Unreadable,
        }
    }

    fn init(conn: Connection, capacity: u32) -> Result<Self, StoreError> {
        // Install the busy handler first so even the WAL/schema batch below
        // waits on a concurrent initializer instead of failing with
        // SQLITE_BUSY; a residual timeout still maps to `StoreError::Internal`,
        // which callers propagate without persisting a rejection.
        conn.busy_timeout(BUSY_TIMEOUT).map_err(internal)?;
        // foreign_keys is per-connection state; journal_mode persists in
        // the file header, so it is deferred until after the format gate
        // — a refused file must not be mutated.
        conn.execute_batch("PRAGMA foreign_keys=ON;")
            .map_err(internal)?;

        // Format gate (identity-storage): refuse anything that is not the
        // current format or an empty file. An unversioned database with
        // user tables is a pre-v1 slice-0 file — archive-only.
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(internal)?;
        if version != 0 && !(1..=FORMAT_VERSION).contains(&version) {
            return Err(StoreError::UnsupportedFormat {
                detail: format!("store format {version} is newer than supported {FORMAT_VERSION}"),
            });
        }
        // A version stamp alone is not proof this is our store: verify
        // the schema shape before any mutating pragma. A foreign or
        // truncated file carrying the stamp is refused as unsupported —
        // never WAL-flipped, migrated, or seeded first.
        let table_set =
            |conn: &Connection| -> Result<std::collections::HashSet<String>, StoreError> {
                let mut stmt = conn
                    .prepare(
                        "SELECT name FROM sqlite_master \
                     WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                    )
                    .map_err(internal)?;
                stmt.query_map([], |r| r.get(0))
                    .map_err(internal)?
                    .collect::<Result<_, _>>()
                    .map_err(internal)
            };

        let mut bootstrapping = false;
        if version == 0 {
            if !table_set(&conn)?.is_empty() {
                // The stamp read above and this table scan are two
                // separate autocommit reads: a concurrent first-opener can
                // commit its bootstrap between them, leaving this opener
                // with version==0 and the winner's tables. Re-read the
                // stamp before refusing — a stamp still 0 is the genuine
                // pre-v1 archive, refused untouched; a stamp that changed
                // is the winner's store, reopened through the ordinary
                // gate instead of being misread as a legacy file.
                let stamped_now: i64 = conn
                    .query_row("PRAGMA user_version", [], |r| r.get(0))
                    .map_err(internal)?;
                if stamped_now == 0 {
                    return Err(StoreError::UnsupportedFormat {
                        detail: "unversioned store file (pre-v1 format); \
                                 archive it and start a new store"
                            .into(),
                    });
                }
                // The stamp only ever moves 0 -> FORMAT_VERSION (one
                // atomic bootstrap commit), so the re-run reads a nonzero
                // stamp, skips this branch, and cannot recurse again.
                return Self::init(conn, capacity);
            }
            bootstrapping = true;
        } else if version < FORMAT_VERSION {
            // An upgrade is legitimate only for a file that holds the
            // complete schema of its stamped version: a v1 file must
            // hold every expected table except the ones added since —
            // the run-lease slice's additive set, the v2, v3, v5, v8,
            // and v9 additions — a v2 file everything except the v3,
            // v5, v8, and v9 additions, a v3 or v4 file everything
            // except the v5, v8, and v9 additions (v4 adds a column,
            // not a table), a v5–v7 file everything except the v8 and
            // v9 additions (v6 and v7 each add a column, not a table),
            // and a v8 file everything except the v9 addition, a
            // v9–v13 file everything except the v13, v14, v17, and
            // v19 additions, a v14 file everything except the v14,
            // v17, and v19 additions, a v15–v17 file everything
            // except the v17 and v19 additions (v16 and v17 each
            // add a column, not a table), and a v18–v20 file
            // everything except v20's reconcile cursor, v21's arm
            // ledger, v22's verification record, v23's
            // adopted-artifact rows, v24's coverage tables, and
            // v25's gate tables (v19 and v23 each add a column,
            // not a table). A
            // foreign or
            // truncated stamped file fails this check untouched, and
            // the accepted difference is a previous release's store: it
            // holds every base table and none of the additions, so it
            // is upgraded in place instead of being locked out with a
            // misleading "not the recognized schema" refusal.
            let present = table_set(&conn)?;
            let required_complete = if version == 1 {
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V2_ADDED_TABLES.contains(t)
                            && !ADDITIVE_TABLES.contains(t)
                            && !V3_ADDED_TABLES.contains(t)
                            && !V5_ADDED_TABLES.contains(t)
                            && !V8_ADDED_TABLES.contains(t)
                            && !V9_ADDED_TABLES.contains(t)
                            && !V10_ADDED_TABLES.contains(t)
                            && !V13_ADDED_TABLES.contains(t)
                            && !V14_ADDED_TABLES.contains(t)
                            && !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version == 2 {
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V3_ADDED_TABLES.contains(t)
                            && !V5_ADDED_TABLES.contains(t)
                            && !V8_ADDED_TABLES.contains(t)
                            && !V9_ADDED_TABLES.contains(t)
                            && !V10_ADDED_TABLES.contains(t)
                            && !V13_ADDED_TABLES.contains(t)
                            && !V14_ADDED_TABLES.contains(t)
                            && !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 5 {
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V5_ADDED_TABLES.contains(t)
                            && !V8_ADDED_TABLES.contains(t)
                            && !V9_ADDED_TABLES.contains(t)
                            && !V10_ADDED_TABLES.contains(t)
                            && !V13_ADDED_TABLES.contains(t)
                            && !V14_ADDED_TABLES.contains(t)
                            && !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 8 {
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V8_ADDED_TABLES.contains(t)
                            && !V9_ADDED_TABLES.contains(t)
                            && !V10_ADDED_TABLES.contains(t)
                            && !V13_ADDED_TABLES.contains(t)
                            && !V14_ADDED_TABLES.contains(t)
                            && !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 9 {
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V9_ADDED_TABLES.contains(t)
                            && !V10_ADDED_TABLES.contains(t)
                            && !V13_ADDED_TABLES.contains(t)
                            && !V14_ADDED_TABLES.contains(t)
                            && !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 11 {
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V10_ADDED_TABLES.contains(t)
                            && !V13_ADDED_TABLES.contains(t)
                            && !V14_ADDED_TABLES.contains(t)
                            && !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 14 {
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V13_ADDED_TABLES.contains(t)
                            && !V14_ADDED_TABLES.contains(t)
                            && !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 15 {
                // A v14 file holds every table the v13 → v14
                // migration installed; only the v15, v18, and v20
                // additions may be absent (v16 and v17 each add a
                // column, not a table, and v19 adds a column, not
                // a table).
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V14_ADDED_TABLES.contains(t)
                            && !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 18 {
                // A v15–v17 file holds every table except the v18
                // hold record, v20's reconcile cursor, v21's
                // review-arm tables, v22's verification record, v23's
                // adopted-artifact rows, v24's coverage tables, and
                // v25's gate tables (v16 and v17 each add a column,
                // not a table, and v19 adds a column, not a table).
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V17_ADDED_TABLES.contains(t)
                            && !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 20 {
                // A v18–v19 file holds every table except v20's
                // reconcile cursor, v21's arm-ledger tables, v22's
                // verification record, v23's adopted-artifact rows,
                // v24's coverage tables, and v25's gate tables (v19
                // and v23 each add a column, not a table).
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V19_ADDED_TABLES.contains(t)
                            && !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 21 {
                // A v20 file went through the v19 → v20 migration, so
                // it already holds the reconcile cursor; only v21's,
                // v22's, v23's, v24's, and v25's tables may be absent.
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V21_ADDED_TABLES.contains(t)
                            && !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 22 {
                // A v21 file lacks v22's verification record, v23's
                // adopted-artifact rows, v24's coverage tables, and
                // v25's gate tables (the v25 reshape of review_arms
                // and the review_arm_events drop are column/table
                // work the name check cannot see).
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V22_ADDED_TABLES.contains(t)
                            && !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 23 {
                // A v22 file lacks v23's adopted-artifact rows, v24's
                // coverage tables, and v25's gate tables.
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| {
                        !V23_ADDED_TABLES.contains(t)
                            && !V24_ADDED_TABLES.contains(t)
                            && !V25_ADDED_TABLES.contains(t)
                    })
                    .all(|t| present.contains(*t))
            } else if version < 24 {
                // A v23 file lacks v24's coverage tables and v25's
                // gate tables.
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| !V24_ADDED_TABLES.contains(t) && !V25_ADDED_TABLES.contains(t))
                    .all(|t| present.contains(*t))
            } else {
                // A v24 file lacks only v25's gate tables.
                EXPECTED_TABLES
                    .iter()
                    .filter(|t| !V25_ADDED_TABLES.contains(t))
                    .all(|t| present.contains(*t))
            };
            if !required_complete {
                return Err(StoreError::UnsupportedFormat {
                    detail: format!(
                        "store file claims the v{version} format but does \\
                         not hold the recognized schema"
                    ),
                });
            }
            // invocations.descendants, body_catalog.pin_state,
            // invocation_requests.adapter_binding,
            // work_usage.last_progress_basis,
            // recovery_intents.retirement_generation,
            // finding_occurrences.summary,
            // work_usage.merge_check_services,
            // invocation_requests.placement_binding,
            // artifact_handoffs.verification_placement,
            // works.change_binding, works.provenance, and the
            // pin-ledger reconstruction. A crash leaves the old stamp and the
            // migration reruns idempotently (CREATE IF NOT EXISTS; each
            // column check guards a partial ALTER; the ledger insert is
            // guarded by NOT EXISTS).
            let tx = conn.unchecked_transaction().map_err(internal)?;
            // v21's `review_arms` predates the producer-liveness gate
            // ledger shape (#310 ingest slice vs #311's gate record). A
            // table carrying the v21-only `host` column is moved aside
            // before the SCHEMA batch so SCHEMA recreates the current
            // shape plus its indexes; the rows are copied back below.
            // `review_arm_events` (the ingest-side per-event dedup log)
            // is retired outright — the arm row's `delivery` column is
            // the surviving dedup store.
            let has_legacy_arms: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('review_arms') \
                     WHERE name='host')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if has_legacy_arms {
                tx.execute_batch("ALTER TABLE review_arms RENAME TO review_arms_v21")
                    .map_err(internal)?;
            }
            tx.execute_batch("DROP TABLE IF EXISTS review_arm_events")
                .map_err(internal)?;
            tx.execute_batch(SCHEMA).map_err(internal)?;
            let has_descendants: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('invocations') \
                     WHERE name='descendants')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_descendants {
                tx.execute_batch(
                    "ALTER TABLE invocations ADD COLUMN descendants TEXT NOT NULL DEFAULT '[]'",
                )
                .map_err(internal)?;
            }
            let has_pin_state: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('body_catalog') \
                     WHERE name='pin_state')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_pin_state {
                tx.execute_batch(
                    "ALTER TABLE body_catalog ADD COLUMN pin_state TEXT NOT NULL \
                     DEFAULT 'none' CHECK (pin_state IN \
                     ('none', 'active', 'paused', 'recovering', 'unknown-effect'))",
                )
                .map_err(internal)?;
            }
            // Existing protected rows were expressed as the bare boolean;
            // materialize them as the catalogue's `active` pin state.
            tx.execute(
                "UPDATE body_catalog SET pin_state='active' \
                 WHERE pinned=1 AND pin_state='none'",
                [],
            )
            .map_err(internal)?;
            let has_adapter_binding: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('invocation_requests') \
                     WHERE name='adapter_binding')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_adapter_binding {
                tx.execute_batch("ALTER TABLE invocation_requests ADD COLUMN adapter_binding TEXT")
                    .map_err(internal)?;
            }
            let has_progress_basis: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('work_usage') \
                     WHERE name='last_progress_basis')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_progress_basis {
                tx.execute_batch("ALTER TABLE work_usage ADD COLUMN last_progress_basis TEXT")
                    .map_err(internal)?;
            }
            let has_retirement_generation: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('recovery_intents') \
                     WHERE name='retirement_generation')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_retirement_generation {
                tx.execute_batch(
                    "ALTER TABLE recovery_intents ADD COLUMN retirement_generation INTEGER",
                )
                .map_err(internal)?;
            }
            let has_occurrence_summary: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('finding_occurrences') \
                     WHERE name='summary')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_occurrence_summary {
                tx.execute_batch("ALTER TABLE finding_occurrences ADD COLUMN summary TEXT")
                    .map_err(internal)?;
            }
            let has_merge_check_services: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('work_usage') \
                     WHERE name='merge_check_services')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_merge_check_services {
                tx.execute_batch("ALTER TABLE work_usage ADD COLUMN merge_check_services TEXT")
                    .map_err(internal)?;
            }
            let has_placement_binding: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('invocation_requests') \
                     WHERE name='placement_binding')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_placement_binding {
                tx.execute_batch(
                    "ALTER TABLE invocation_requests ADD COLUMN placement_binding TEXT",
                )
                .map_err(internal)?;
            }
            let has_handoff_verification_placement: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('artifact_handoffs') \
                     WHERE name='verification_placement')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_handoff_verification_placement {
                tx.execute_batch(
                    "ALTER TABLE artifact_handoffs ADD COLUMN verification_placement TEXT",
                )
                .map_err(internal)?;
            }
            let has_change_binding: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('works') \
                     WHERE name='change_binding')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_change_binding {
                tx.execute_batch("ALTER TABLE works ADD COLUMN change_binding TEXT")
                    .map_err(internal)?;
            }
            let has_work_provenance: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('works') \
                     WHERE name='provenance')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if !has_work_provenance {
                tx.execute_batch(
                    "ALTER TABLE works ADD COLUMN provenance TEXT NOT NULL DEFAULT 'lane' \
                     CHECK (provenance IN ('lane','adopted'))",
                )
                .map_err(internal)?;
            }
            // A pre-ledger store recorded protection as the bare
            // `pinned` boolean. Reconstruct the ledger row under the
            // unnamed `registered` dependency so the materialized flag
            // and the row set agree, and so clearing an unrelated
            // dependency can never silently un-protect the body.
            tx.execute(
                "INSERT INTO body_pins (body_id, dependency) \
                 SELECT body_id, 'registered' FROM body_catalog AS c \
                 WHERE c.pinned = 1 \
                   AND NOT EXISTS (SELECT 1 FROM body_pins AS p \
                                   WHERE p.body_id = c.body_id)",
                [],
            )
            .map_err(internal)?;
            // v21 → v25 arm-ledger carryover: port the v21 rows into the
            // reshaped `review_arms` (renamed aside before SCHEMA ran).
            // v21 stored the change identity split across `host` +
            // `repository` columns and the heads as bare object strings;
            // the v25 row carries the `RepositoryRef` and
            // `CommitRevision`s as JSON, so the old columns are decoded
            // here and re-encoded through the same helpers the codec
            // uses. `author` narrows from the JSON `HostActorRef` to the
            // actor id string the v25 record keeps; `delivery` is the
            // same `DeliveryId` JSON on both sides and passes through.
            // Gate-only columns (`source_branch`, `target_branch`,
            // `base`, `target_revision`, `bound_*`, `deferred_since`,
            // `armed_*`) have no v21 source and stay NULL — a
            // `pending`/`deferred` arm the gate next evaluates simply
            // binds through the ordinary `change_binding` path.
            let has_arms_v21: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                     WHERE type='table' AND name='review_arms_v21')",
                    [],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if has_arms_v21 {
                let mut stmt = tx
                    .prepare(
                        "SELECT arm_id, host, repository, change_request, event_head, \
                         resolved_head, source, author, delivery, state, hold_reason, \
                         state_reason, revisit_count, revisit_due_unix_seconds, \
                         emitted_at, last_event_unix_seconds, recorded_seq, armed_seq \
                         FROM review_arms_v21",
                    )
                    .map_err(internal)?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, Option<String>>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, String>(9)?,
                            r.get::<_, Option<String>>(10)?,
                            r.get::<_, Option<String>>(11)?,
                            r.get::<_, i64>(12)?,
                            r.get::<_, Option<i64>>(13)?,
                            r.get::<_, i64>(14)?,
                            r.get::<_, i64>(15)?,
                            r.get::<_, i64>(16)?,
                            r.get::<_, Option<i64>>(17)?,
                        ))
                    })
                    .map_err(internal)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(internal)?;
                drop(stmt);
                for (
                    arm_id,
                    host,
                    repository_id,
                    change_request,
                    event_head,
                    resolved_head,
                    source,
                    author,
                    delivery,
                    state,
                    hold_reason,
                    state_reason,
                    revisit_count,
                    revisit_due,
                    emitted_at,
                    last_event,
                    recorded_seq,
                    armed_seq,
                ) in rows
                {
                    let canonical = canonical_host_instance(&host);
                    let repository = RepositoryRef::new(
                        HostInstanceId::trusted(if canonical.is_empty() {
                            host
                        } else {
                            canonical
                        }),
                        RepositoryId::trusted(repository_id),
                    );
                    let author = author
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<HostActorRef>(s).ok())
                        .map(|a| a.actor.as_str().to_string());
                    tx.execute(
                        "INSERT INTO review_arms (arm_id, repository, change_request, \
                         event_head, resolved_head, source, author, delivery, \
                         emitted_at_unix_seconds, state, hold_reason, revisit_count, \
                         next_revisit_unix_seconds, last_head_update_unix_seconds, \
                         recorded_seq, armed_seq, closed_reason) \
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,\
                         ?15,?16,?17)",
                        params![
                            arm_id,
                            json(&repository)?,
                            change_request,
                            json(&CommitRevision {
                                repository: repository.clone(),
                                object: event_head,
                            })?,
                            resolved_head
                                .map(|object| {
                                    json(&CommitRevision {
                                        repository: repository.clone(),
                                        object,
                                    })
                                })
                                .transpose()?,
                            source,
                            author,
                            delivery,
                            emitted_at,
                            state,
                            hold_reason,
                            revisit_count,
                            revisit_due,
                            last_event,
                            recorded_seq,
                            armed_seq,
                            state_reason,
                        ],
                    )
                    .map_err(internal)?;
                }
                tx.execute_batch("DROP TABLE review_arms_v21")
                    .map_err(internal)?;
            }
            tx.pragma_update(None, "user_version", FORMAT_VERSION)
                .map_err(internal)?;
            tx.commit().map_err(internal)?;
        }
        if !bootstrapping {
            let present = table_set(&conn)?;
            if !EXPECTED_TABLES.iter().all(|t| present.contains(*t)) {
                return Err(StoreError::UnsupportedFormat {
                    detail: "store file claims the current format but does \
                             not hold the recognized schema"
                        .into(),
                });
            }
        }
        // journal_mode cannot change inside a transaction, so it is set
        // here — only for a file the gate accepted.
        conn.execute_batch("PRAGMA journal_mode=WAL;")
            .map_err(internal)?;
        if bootstrapping {
            // Bootstrap is one transaction: schema, format version, and
            // the store_meta row land together or not at all, so a crash
            // can never leave a table-bearing version-0 file (refused as
            // a legacy archive on next open) or a stamped store without a
            // store_id. The gate above runs before this transaction, so a
            // second first-opener can have passed it too; begin IMMEDIATE
            // to take the writer lock before touching the file. Re-read the
            // stamp under that lock: if a winner committed while this
            // connection waited, reopen through the ordinary gate so an
            // older winner is upgraded and a foreign one is refused rather
            // than overwriting its commit.
            let tx = rusqlite::Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)
                .map_err(internal)?;
            let stamped: i64 = tx
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .map_err(internal)?;
            if stamped != 0 {
                tx.rollback().map_err(internal)?;
                return Self::init(conn, capacity);
            }
            tx.execute_batch(SCHEMA).map_err(internal)?;
            tx.pragma_update(None, "user_version", FORMAT_VERSION)
                .map_err(internal)?;
            // The insert is still OR IGNORE: a duplicate store_id must never
            // surface as a bootstrap failure.
            tx.execute(
                "INSERT OR IGNORE INTO store_meta (key, value) VALUES ('store_id', ?1)",
                params![new_id("store")],
            )
            .map_err(internal)?;
            tx.commit().map_err(internal)?;
        }
        // The evidence epoch is a durable per-file identity: minted
        // once, never touched by additive migrations, and carried by
        // the file itself so tokens from another store generation
        // mismatch rather than silently continuing a diverged history.
        conn.execute(
            "INSERT OR IGNORE INTO store_meta (key, value) VALUES ('history_epoch', ?1)",
            params![new_id("epoch")],
        )
        .map_err(internal)?;
        // Seed the fixed slot rows once; claiming is an UPDATE inside the
        // caller's transaction. The configured capacity is the effective
        // limit, recorded here so a later open with a smaller value
        // shrinks admission: free rows beyond it are trimmed, rows still
        // held are honored until released but can never be re-claimed —
        // the claim picks only `slot_id < configured_capacity`.
        for slot in 0..capacity {
            conn.execute(
                "INSERT OR IGNORE INTO capacity_slots (slot_id) VALUES (?1)",
                params![i64::from(slot)],
            )
            .map_err(internal)?;
        }
        conn.execute(
            "INSERT OR REPLACE INTO store_meta (key, value) \
             VALUES ('configured_capacity', ?1)",
            params![capacity.to_string()],
        )
        .map_err(internal)?;
        conn.execute(
            "DELETE FROM capacity_slots \
             WHERE slot_id >= ?1 AND execution_id IS NULL",
            params![i64::from(capacity)],
        )
        .map_err(internal)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Claim the installation's single-flight run lease. Acquisition is
    /// one immediate transaction, so contenders serialize on the writer
    /// lock and at most one driver can hold the row. A recorded owner is
    /// displaced only when the supplied inspection proves it gone; a
    /// live owner is refused and an uninspectable owner fails closed —
    /// lock contention and restart can never create two drivers.
    pub fn acquire_run_lease(
        &self,
        owner: &RunLeaseOwner,
        inspect: impl Fn(&ProcessIdentity) -> ProcessEvidence,
        now_unix_seconds: i64,
    ) -> Result<RunLeaseGrant, RunLeaseError> {
        self.acquire_lease(owner, inspect, now_unix_seconds, "default")
    }

    /// The loop-independent installation maintenance lease for explicit
    /// tooling (cleanup, sweep-style passes). A second maintenance
    /// writer is refused with `lock.held`; the loop's driver lease is
    /// unaffected and vice versa.
    pub fn acquire_maintenance_lease(
        &self,
        owner: &RunLeaseOwner,
        inspect: impl Fn(&ProcessIdentity) -> ProcessEvidence,
        now_unix_seconds: i64,
    ) -> Result<RunLeaseGrant, RunLeaseError> {
        self.acquire_lease(owner, inspect, now_unix_seconds, "maintenance")
    }

    fn acquire_lease(
        &self,
        owner: &RunLeaseOwner,
        inspect: impl Fn(&ProcessIdentity) -> ProcessEvidence,
        now_unix_seconds: i64,
        lease_key: &str,
    ) -> Result<RunLeaseGrant, RunLeaseError> {
        let _acquire_gate = LEASE_ACQUIRE_GATE.lock().map_err(|_| {
            RunLeaseError::Store(StoreError::Internal {
                detail: "lease acquire gate poisoned".into(),
            })
        })?;
        let mut guard = self.conn.lock().map_err(|_| {
            RunLeaseError::Store(StoreError::Internal {
                detail: "store lock poisoned".into(),
            })
        })?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RunLeaseError::Store(internal(e)))?;
        let existing: Option<(i32, String, String)> = tx
            .query_row(
                "SELECT owner_pid, owner_started_at, owner_nonce \
                 FROM run_lease WHERE lease_key=?1",
                params![lease_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| RunLeaseError::Store(map_err(e)))?;
        let mut renewed = false;
        let grant = match existing {
            None => {
                insert_lease(&tx, owner, now_unix_seconds, lease_key)
                    .map_err(RunLeaseError::Store)?;
                RunLeaseGrant::Acquired
            }
            Some((pid, _started_at, nonce)) if nonce == owner.nonce && pid == owner.pid => {
                // The same holder re-entering (a repeated pass of one
                // driver): refresh the acquisition stamp, keep ownership.
                // The nonce is renewed, not registered — this grant
                // already counted its presence when it was granted.
                renewed = true;
                tx.execute(
                    "UPDATE run_lease SET acquired_unix_seconds=?1 \
                     WHERE lease_key=?2",
                    params![now_unix_seconds, lease_key],
                )
                .map_err(|e| RunLeaseError::Store(map_err(e)))?;
                RunLeaseGrant::Acquired
            }
            Some((pid, started_at, nonce)) => {
                let dead_guard_here =
                    pid == owner.pid && started_at == owner.started_at && !is_live_nonce(&nonce);
                if dead_guard_here {
                    // The recorded owner is this very process but its
                    // nonce is held by no live guard here: the guard
                    // was dropped while its release write failed.
                    // Reclaiming cannot create concurrency — a live
                    // same-process holder keeps its nonce registered
                    // and reads `Alive` below instead.
                    tx.execute(
                        "UPDATE run_lease SET owner_pid=?1, \
                         owner_started_at=?2, owner_nonce=?3, \
                         acquired_unix_seconds=?4 \
                         WHERE lease_key=?5",
                        params![
                            owner.pid,
                            owner.started_at,
                            owner.nonce,
                            now_unix_seconds,
                            lease_key
                        ],
                    )
                    .map_err(|e| RunLeaseError::Store(map_err(e)))?;
                    RunLeaseGrant::Reclaimed { previous_pid: pid }
                } else {
                    let evidence = inspect(&ProcessIdentity {
                        pid,
                        started_at,
                        pgid: None,
                    });
                    match evidence {
                        ProcessEvidence::Alive { .. } => {
                            return Err(RunLeaseError::Held { owner_pid: pid });
                        }
                        ProcessEvidence::Stopped { .. } => {
                            // The recorded driver is provably gone (or its
                            // pid was reused under a different start time):
                            // its lease is reclaimable, never concurrent.
                            tx.execute(
                                "UPDATE run_lease SET owner_pid=?1, \
                             owner_started_at=?2, owner_nonce=?3, \
                             acquired_unix_seconds=?4 \
                             WHERE lease_key=?5",
                                params![
                                    owner.pid,
                                    owner.started_at,
                                    owner.nonce,
                                    now_unix_seconds,
                                    lease_key
                                ],
                            )
                            .map_err(|e| RunLeaseError::Store(map_err(e)))?;
                            RunLeaseGrant::Reclaimed { previous_pid: pid }
                        }
                        ProcessEvidence::Unknown { reason } => {
                            return Err(RunLeaseError::Unavailable { reason });
                        }
                    }
                }
            }
        };
        tx.commit().map_err(|e| RunLeaseError::Store(internal(e)))?;
        if renewed {
            renew_live_nonce(&owner.nonce);
        } else {
            register_live_nonce(&owner.nonce);
        }
        Ok(grant)
    }

    /// Release only this owner's maintenance lease.
    pub fn release_maintenance_lease(&self, owner: &RunLeaseOwner) -> Result<(), StoreError> {
        self.release_lease(owner, "maintenance")
    }

    /// Release only this owner's lease. A stale holder's release can
    /// never clear a lease that was reclaimed by another driver.
    pub fn release_run_lease(&self, owner: &RunLeaseOwner) -> Result<(), StoreError> {
        self.release_lease(owner, "default")
    }

    /// Claim the installation-wide intake invocation lease
    /// (`docs/intake-identity-storage.md`): at most one automatic or
    /// manual intake owner at a time. Same reclaim semantics as the
    /// run lease — a recorded owner is displaced only on proof it is
    /// gone; a live owner yields `Held`, an uninspectable one
    /// `Unavailable`.
    pub fn acquire_intake_lease(
        &self,
        owner: &RunLeaseOwner,
        inspect: impl Fn(&ProcessIdentity) -> ProcessEvidence,
        now_unix_seconds: i64,
    ) -> Result<RunLeaseGrant, RunLeaseError> {
        self.acquire_lease(owner, inspect, now_unix_seconds, "intake")
    }

    /// Release only this owner's intake lease. A stale holder's release
    /// can never clear a lease reclaimed by another invocation.
    pub fn release_intake_lease(&self, owner: &RunLeaseOwner) -> Result<(), StoreError> {
        self.release_lease(owner, "intake")
    }

    fn release_lease(&self, owner: &RunLeaseOwner, lease_key: &str) -> Result<(), StoreError> {
        // The guard is dead once release runs, whatever the write's
        // outcome: forgetting the nonce first means a failed delete
        // leaves a reclaimable row instead of a same-process wedge.
        forget_live_nonce(&owner.nonce);
        let mut guard = self.conn.lock().map_err(|_| StoreError::Internal {
            detail: "store lock poisoned".into(),
        })?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        tx.execute(
            "DELETE FROM run_lease WHERE lease_key=?3 \
             AND owner_nonce=?1 AND owner_pid=?2",
            params![owner.nonce, owner.pid, lease_key],
        )
        .map_err(map_err)?;
        tx.commit().map_err(internal)?;
        Ok(())
    }

    /// How many events of one kind the audit log holds — used to verify
    /// durable per-pass records (e.g. `tick_report`) after a run.
    pub fn count_events(&self, kind: &str) -> Result<usize, StoreError> {
        let guard = self.conn.lock().map_err(|_| StoreError::Internal {
            detail: "store lock poisoned".into(),
        })?;
        let n: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM event_log WHERE kind=?1",
                params![kind],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        Ok(n as usize)
    }

    /// The audit-log payloads for one kind, in sequence order — used to
    /// inspect durable per-pass records (e.g. `tick_report`) after a run.
    pub fn events(&self, kind: &str) -> Result<Vec<String>, StoreError> {
        let guard = self.conn.lock().map_err(|_| StoreError::Internal {
            detail: "store lock poisoned".into(),
        })?;
        let mut stmt = guard
            .prepare("SELECT payload FROM event_log WHERE kind=?1 ORDER BY seq")
            .map_err(map_err)?;
        stmt.query_map(params![kind], |r| r.get(0))
            .map_err(map_err)?
            .collect::<Result<Vec<String>, _>>()
            .map_err(map_err)
    }

    /// Append one non-effect event to the audit log (e.g. a durable tick
    /// report). Returns the assigned sequence.
    pub fn append_event(
        &self,
        kind: &str,
        payload_json: &str,
    ) -> Result<EventSequence, StoreError> {
        let mut guard = self.conn.lock().map_err(|_| StoreError::Internal {
            detail: "store lock poisoned".into(),
        })?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        tx.execute(
            "INSERT INTO event_log (kind, payload) VALUES (?1, ?2)",
            params![kind, payload_json],
        )
        .map_err(map_err)?;
        let seq = tx.last_insert_rowid();
        tx.commit().map_err(internal)?;
        Ok(seq)
    }
}

fn insert_lease(
    tx: &rusqlite::Transaction<'_>,
    owner: &RunLeaseOwner,
    now_unix_seconds: i64,
    lease_key: &str,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO run_lease (lease_key, owner_pid, owner_started_at, \
         owner_nonce, acquired_unix_seconds) VALUES (?5, ?1, ?2, ?3, ?4)",
        params![
            owner.pid,
            owner.started_at,
            owner.nonce,
            now_unix_seconds,
            lease_key
        ],
    )
    .map_err(map_err)?;
    Ok(())
}

pub(crate) fn internal(e: impl std::fmt::Display) -> StoreError {
    StoreError::Internal {
        detail: e.to_string(),
    }
}

/// Map a rusqlite failure to the store's conflict vocabulary.
pub(crate) fn map_err(e: rusqlite::Error) -> StoreError {
    match e {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::ConstraintViolation,
                ..
            },
            Some(msg),
        ) => StoreError::ConstraintConflict { detail: msg },
        other => internal(other),
    }
}

fn json<T: serde::Serialize>(v: &T) -> Result<String, StoreError> {
    serde_json::to_string(v).map_err(internal)
}

fn opt_json<T: serde::Serialize>(v: &Option<T>) -> Result<Option<String>, StoreError> {
    v.as_ref().map(json).transpose()
}

/// Unit-variant enums are stored as their plain serde tag (`queued`, not
/// `"queued"`) so SQL constraints and partial indexes match on text.
fn tag<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => panic!("expected a string-tagged enum"),
    }
}

fn untag<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, rusqlite::Error> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).map_err(conv)
}

fn opt_untag<T: serde::de::DeserializeOwned>(
    s: Option<String>,
) -> Result<Option<T>, rusqlite::Error> {
    s.map(|v| untag(&v)).transpose()
}

/// Row-closure error conversion: inside `query_row`/`query_map` callbacks the
/// error type is `rusqlite::Error`, so `StoreError` helpers map through this.
fn conv(e: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(RowConv(e.to_string())))
}

fn de_row<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, rusqlite::Error> {
    serde_json::from_str(s).map_err(conv)
}

fn opt_de_row<T: serde::de::DeserializeOwned>(
    s: Option<String>,
) -> Result<Option<T>, rusqlite::Error> {
    s.map(|v| de_row(&v)).transpose()
}

/// A stored command's idempotency key belongs to `replay_key` when it
/// is that key itself or its idempotency-conflict key
/// (`<replay_key>#<digest>`), where the suffix is exactly that
/// command's own payload digest — the form `handle_command` derives
/// from the same origin/actor/key payload. A key that merely shares
/// the prefix (an operator-chosen key, or a key whose selector itself
/// contains `#`) is not this identity and cannot back the candidate.
fn command_key_matches_replay(stored_key: &str, stored_digest: &str, replay_key: &str) -> bool {
    stored_key == replay_key
        || stored_key
            .strip_prefix(replay_key)
            .and_then(|suffix| suffix.strip_prefix('#'))
            .is_some_and(|suffix| suffix == stored_digest)
}

/// The identity two spellings of one Issue share: the canonical host
/// instance replaces whatever endpoint spelling was persisted. Rows
/// written before host canonicalization carry the raw endpoint; every
/// claim and membership read compares this form so an upgraded store
/// still enforces one-Issue-one-claim.
fn canonical_issue(issue: &workloop_core::identity::IssueRef) -> workloop_core::identity::IssueRef {
    let mut issue = issue.clone();
    let canonical = canonical_host_instance(issue.repository.host.as_str());
    if !canonical.is_empty() {
        issue.repository.host = HostInstanceId::trusted(canonical);
    }
    issue
}

/// Issue identity key: repository + opaque issue id — never the display
/// number, which is presentational and must not participate in claims.
/// The key is computed over the canonical host instance; rows written
/// before canonicalization keep their original key and are matched by
/// the tolerant reads, not by this value.
fn issue_key(issue: &workloop_core::identity::IssueRef) -> String {
    let issue = canonical_issue(issue);
    json(&(issue.repository, issue.issue.as_str()))
        .unwrap_or_else(|_| unreachable!("issue key serializes"))
}

struct Tx<'t> {
    tx: rusqlite::Transaction<'t>,
}

impl SqliteStore {
    fn run<R>(
        &self,
        behavior: TransactionBehavior,
        f: impl FnOnce(&mut dyn TxView) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let mut guard = self.conn.lock().map_err(|_| StoreError::Internal {
            detail: "store lock poisoned".into(),
        })?;
        let tx = guard
            .transaction_with_behavior(behavior)
            .map_err(internal)?;
        let mut view = Tx { tx };
        let result = f(&mut view);
        match result {
            Ok(r) => {
                view.tx.commit().map_err(internal)?;
                Ok(r)
            }
            Err(e) => {
                let _ = view.tx.rollback();
                Err(e)
            }
        }
    }
}

impl Store for SqliteStore {
    fn transact<R>(
        &self,
        f: impl FnOnce(&mut dyn TxView) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        self.run(TransactionBehavior::Immediate, f)
    }

    fn transact_deferred<R>(
        &self,
        f: impl FnOnce(&mut dyn TxView) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        self.run(TransactionBehavior::Deferred, f)
    }

    fn body_catalog(&self) -> &dyn workloop_core::store::BodyCatalog {
        self
    }
}

impl Tx<'_> {
    fn exec(&self, sql: &str, p: impl rusqlite::Params) -> Result<usize, StoreError> {
        self.tx.execute(sql, p).map_err(map_err)
    }

    fn query_opt<T>(
        &self,
        sql: &str,
        p: impl rusqlite::Params,
        f: impl FnOnce(&rusqlite::Row<'_>) -> Result<T, rusqlite::Error>,
    ) -> Result<Option<T>, StoreError> {
        self.tx.query_row(sql, p, f).optional().map_err(map_err)
    }

    fn query_all<T>(
        &self,
        sql: &str,
        p: impl rusqlite::Params,
        f: impl FnMut(&rusqlite::Row<'_>) -> Result<T, rusqlite::Error>,
    ) -> Result<Vec<T>, StoreError> {
        let mut stmt = self.tx.prepare(sql).map_err(internal)?;
        let rows = stmt.query_map(p, f).map_err(map_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_err)
    }

    /// The decision a candidate may link: the command row must belong
    /// to the candidate's own replay identity, so a candidate can never
    /// borrow an unrelated proposal's accepted command or Work. An
    /// idempotency conflict is durable under
    /// `<replay_key>#<payload_digest>`, which is the same identity with
    /// the payload-derived suffix; a prefix-sharing key whose suffix is
    /// not the command's own digest is not that identity.
    fn command_decision_for_replay(
        &self,
        command_id: &CommandId,
        replay_key: &str,
    ) -> Result<Option<CommandDecision>, StoreError> {
        let row: Option<(String, String, String)> = self.query_opt(
            "SELECT idempotency_key, payload_digest, decision FROM commands \
             WHERE command_id=?1",
            params![command_id.0],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        match row {
            Some((key, digest, decision))
                if command_key_matches_replay(&key, &digest, replay_key) =>
            {
                Ok(Some(de_row(&decision).map_err(map_err)?))
            }
            _ => Ok(None),
        }
    }
}

#[derive(Debug)]
struct RowConv(String);
impl std::fmt::Display for RowConv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for RowConv {}

fn execution_from_row(row: &rusqlite::Row<'_>) -> Result<Execution, rusqlite::Error> {
    Ok(Execution {
        id: ExecutionId(row.get::<_, String>(0)?),
        work_id: WorkId(row.get::<_, String>(1)?),
        ordinal: row.get::<_, u32>(2)?,
        state: untag(&row.get::<_, String>(3)?)?,
        waiting_reason: opt_untag(row.get::<_, Option<String>>(4)?)?,
        desired_action: opt_untag(row.get::<_, Option<String>>(5)?)?,
        terminal_code: row.get(6)?,
        pause_reason: row.get(7)?,
        repair_prerequisites: de_row(&row.get::<_, String>(8)?)?,
        outcome: opt_de_row(row.get::<_, Option<String>>(9)?)?,
        enqueued_seq: row.get(10)?,
        allowed_effects: de_row(&row.get::<_, String>(11)?)?,
        input: de_row(&row.get::<_, String>(12)?)?,
        budget: de_row(&row.get::<_, String>(13)?)?,
        invocations_used: row.get(14)?,
        review_rounds_used: row.get(15)?,
        started_seq: row.get(16)?,
        started_unix_seconds: row.get(17)?,
        recovery_attempts_used: row.get(18)?,
        recovery_deadline_unix_seconds: row.get(19)?,
        uncertain_since_unix_seconds: row.get(20)?,
        paused_since_unix_seconds: row.get(21)?,
        next_role: opt_untag(row.get::<_, Option<String>>(22)?)?,
    })
}

const EXECUTION_COLS: &str = "id, work_id, ordinal, state, waiting_reason, \
    desired_action, terminal_code, pause_reason, repair_prerequisites, outcome, \
    enqueued_seq, allowed_effects, input, budget, invocations_used, \
    review_rounds_used, started_seq, started_unix_seconds, \
    recovery_attempts_used, recovery_deadline_unix_seconds, \
    uncertain_since_unix_seconds, paused_since_unix_seconds, next_role";

const INVOCATION_COLS: &str = "id, request_id, execution_id, role, state, \
    process_identity, descendants, required_artifacts, evidence_refs";

fn invocation_from_row(row: &rusqlite::Row<'_>) -> Result<Invocation, rusqlite::Error> {
    Ok(Invocation {
        id: InvocationId(row.get::<_, String>(0)?),
        request_id: row.get(1)?,
        execution_id: ExecutionId(row.get::<_, String>(2)?),
        role: untag(&row.get::<_, String>(3)?)?,
        state: untag(&row.get::<_, String>(4)?)?,
        process_identity: opt_de_row(row.get::<_, Option<String>>(5)?)?,
        descendants: de_row(&row.get::<_, String>(6)?)?,
        required_artifacts: de_row(&row.get::<_, String>(7)?)?,
        evidence_refs: de_row(&row.get::<_, String>(8)?)?,
    })
}

const HANDOFF_COLS: &str = "artifact_id, invocation_id, request_id, work_id, \
    execution_id, base, produced, manifest_digest, state, invalid_reason, \
    attempt, verification_placement, recorded_seq";

fn handoff_from_row(row: &rusqlite::Row<'_>) -> Result<ArtifactHandoff, rusqlite::Error> {
    Ok(ArtifactHandoff {
        artifact_id: row.get(0)?,
        invocation_id: InvocationId(row.get::<_, String>(1)?),
        request_id: row.get(2)?,
        work_id: WorkId(row.get::<_, String>(3)?),
        execution_id: ExecutionId(row.get::<_, String>(4)?),
        base: row.get(5)?,
        produced: row.get(6)?,
        manifest_digest: row.get(7)?,
        state: untag(&row.get::<_, String>(8)?)?,
        invalid_reason: row.get(9)?,
        attempt: row.get::<_, u32>(10)?,
        verification_placement: opt_de_row(row.get::<_, Option<String>>(11)?)?,
        recorded_seq: row.get(12)?,
    })
}

const WORKER_REQUEST_EXPORT_COLS: &str =
    "invocation_id, request_id, profile_id, workspace_root, digest, state, process_identity";

fn worker_request_export_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<WorkerRequestExport, rusqlite::Error> {
    Ok(WorkerRequestExport {
        invocation_id: InvocationId(row.get::<_, String>(0)?),
        request_id: row.get(1)?,
        profile_id: row.get(2)?,
        workspace_root: row.get(3)?,
        digest: row.get(4)?,
        state: untag(&row.get::<_, String>(5)?)?,
        process_identity: row.get(6)?,
    })
}

const WORKER_REQUEST_BODY_COLS: &str = "request_id, format_version, canonical_body, body_digest";

fn worker_request_body_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<workloop_core::worker_v2::WorkerRequestBody, rusqlite::Error> {
    Ok(workloop_core::worker_v2::WorkerRequestBody {
        request_id: row.get(0)?,
        format_version: row.get(1)?,
        canonical_body: row.get(2)?,
        body_digest: row.get(3)?,
    })
}

const EXECUTOR_BINDING_COLS: &str = "request_id, binding_body, binding_digest";

fn executor_binding_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<workloop_core::executor::ExecutorBinding, rusqlite::Error> {
    Ok(workloop_core::executor::ExecutorBinding {
        request_id: row.get(0)?,
        binding_body: row.get(1)?,
        binding_digest: row.get(2)?,
    })
}

const EXECUTOR_OPERATION_COLS: &str = "request_id, operation_id, operation_kind, command_body, command_digest, \
     receipt_body, receipt_digest";

fn executor_operation_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<workloop_core::executor::ExecutorOperation, rusqlite::Error> {
    Ok(workloop_core::executor::ExecutorOperation {
        request_id: row.get(0)?,
        operation_id: row.get(1)?,
        operation_kind: untag(&row.get::<_, String>(2)?)?,
        command_body: row.get(3)?,
        command_digest: row.get(4)?,
        receipt_body: row.get(5)?,
        receipt_digest: row.get(6)?,
    })
}

const EXECUTOR_RECONCILE_COLS: &str =
    "request_id, consecutive_faults, fenced_class, next_attempt_unix_ms, updated_seq";

fn executor_reconcile_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<workloop_core::executor::ExecutorReconcile, rusqlite::Error> {
    Ok(workloop_core::executor::ExecutorReconcile {
        request_id: row.get(0)?,
        consecutive_faults: row.get(1)?,
        fenced_class: row.get(2)?,
        next_attempt_unix_ms: row.get(3)?,
        updated_seq: row.get(4)?,
    })
}

const VERIFICATION_RUN_COLS: &str = "verification_id, artifact_id, endpoint_id, \
     bound_incarnation_id, endpoint_identity_digest, protocol_version, capabilities_digest, \
     launch_config_digest, request_digest, deadline_unix_seconds, phase, stop_intent, \
     collection_body, collection_digest, detail, updated_seq";

fn verification_run_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<workloop_core::executor::VerificationRunRecord, rusqlite::Error> {
    Ok(workloop_core::executor::VerificationRunRecord {
        verification_id: row.get(0)?,
        artifact_id: row.get(1)?,
        endpoint_id: row.get(2)?,
        bound_incarnation_id: row.get(3)?,
        endpoint_identity_digest: row.get(4)?,
        protocol_version: row.get(5)?,
        capabilities_digest: row.get(6)?,
        launch_config_digest: row.get(7)?,
        request_digest: row.get(8)?,
        deadline_unix_seconds: row.get(9)?,
        phase: row.get(10)?,
        stop_intent: row.get::<_, i64>(11)? != 0,
        collection_body: row.get(12)?,
        collection_digest: row.get(13)?,
        detail: row.get(14)?,
        updated_seq: row.get(15)?,
    })
}

const EXECUTOR_COLLECTION_COLS: &str = "request_id, invocation_id, collection_id, \
     collection_digest, collection_body, body_digest, state, invalid_reason, recorded_seq";

fn executor_collection_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<workloop_core::executor::ExecutorCollection, rusqlite::Error> {
    Ok(workloop_core::executor::ExecutorCollection {
        request_id: row.get(0)?,
        invocation_id: row.get(1)?,
        collection_id: row.get(2)?,
        collection_digest: row.get(3)?,
        collection_body: row.get(4)?,
        body_digest: row.get(5)?,
        state: untag(&row.get::<_, String>(6)?)?,
        invalid_reason: row.get(7)?,
        recorded_seq: row.get(8)?,
    })
}

const VERIFICATION_COLS: &str = "id, artifact_id, requirement, argv, produced, \
    environment_digest, result, output, recorded_seq";

fn verification_from_row(row: &rusqlite::Row<'_>) -> Result<VerificationResult, rusqlite::Error> {
    Ok(VerificationResult {
        id: row.get(0)?,
        artifact_id: row.get(1)?,
        requirement: row.get(2)?,
        argv: de_row(&row.get::<_, String>(3)?)?,
        produced: row.get(4)?,
        environment_digest: row.get(5)?,
        result: untag(&row.get::<_, String>(6)?)?,
        output: row.get(7)?,
        recorded_seq: row.get(8)?,
    })
}

fn request_from_row(row: &rusqlite::Row<'_>) -> Result<InvocationRequest, rusqlite::Error> {
    Ok(InvocationRequest {
        request_id: row.get(0)?,
        work_id: WorkId(row.get::<_, String>(1)?),
        execution_id: ExecutionId(row.get::<_, String>(2)?),
        role: untag(&row.get::<_, String>(3)?)?,
        spec_revision: row.get::<_, i64>(4)? as u64,
        payload: de_row(&row.get::<_, String>(5)?)?,
        adapter_binding: opt_de_row(row.get::<_, Option<String>>(6)?)?,
        placement: opt_de_row(row.get::<_, Option<String>>(7)?)?,
    })
}

fn observation_from_row(row: &rusqlite::Row<'_>) -> Result<Observation, rusqlite::Error> {
    let scope: Option<String> = row.get(0)?;
    let host: Option<String> = row.get(1)?;
    let source: Option<String> = row.get(2)?;
    let event_id: Option<String> = row.get(3)?;
    let delivery = match (scope.as_deref(), host, source, event_id) {
        (Some("host"), Some(h), Some(s), Some(e)) => Some(DeliveryId {
            scope: DeliveryScope::Host {
                host: HostInstanceId::trusted(h),
            },
            source: s,
            event_id: e,
        }),
        (Some("local"), _, Some(s), Some(e)) => Some(DeliveryId {
            scope: DeliveryScope::Local,
            source: s,
            event_id: e,
        }),
        _ => None,
    };
    Ok(Observation {
        delivery,
        subject_work_id: row.get::<_, Option<String>>(4)?.map(WorkId),
        subject_execution_id: row.get::<_, Option<String>>(5)?.map(ExecutionId),
        fact: de_row(&row.get::<_, String>(6)?)?,
        observed_unix_seconds: row.get(7)?,
    })
}

const OBSERVATION_COLS: &str = "delivery_scope, delivery_host, delivery_source, \
    delivery_event_id, subject_work_id, subject_execution_id, fact, \
    observed_unix_seconds";

fn work_from_row(row: &rusqlite::Row<'_>) -> Result<Work, rusqlite::Error> {
    Ok(Work {
        id: WorkId(row.get::<_, String>(0)?),
        version: row.get::<_, i64>(1)? as u64,
        binding: de_row(&row.get::<_, String>(2)?)?,
        spec: row.get::<_, i64>(3)? as u64,
        approved_spec: row.get::<_, i64>(4)? as u64,
        source_gate: untag(&row.get::<_, String>(5)?)?,
        policy: de_row(&row.get::<_, String>(6)?)?,
        provenance: match row.get::<_, String>(8)?.as_str() {
            "adopted" => WorkProvenance::Adopted,
            _ => WorkProvenance::Lane,
        },
        created_seq: row.get(7)?,
        change_binding: opt_de_row(row.get::<_, Option<String>>(9)?)?,
    })
}

const WORK_COLS: &str = "id, version, binding, spec, approved_spec, source_gate, policy, \
    created_seq, provenance, change_binding";

const ADOPTED_ARTIFACT_COLS: &str =
    "artifact_id, work_id, produced, base, manifest_digest, recorded_seq";

fn adopted_artifact_from_row(row: &rusqlite::Row<'_>) -> Result<AdoptedArtifact, rusqlite::Error> {
    Ok(AdoptedArtifact {
        artifact_id: row.get(0)?,
        work_id: WorkId(row.get::<_, String>(1)?),
        produced: row.get(2)?,
        base: row.get(3)?,
        manifest_digest: row.get(4)?,
        recorded_seq: row.get(5)?,
    })
}

const BINDING_COLS: &str = "repository, change_request, work_id, target_branch, base, target_revision, \
     provenance, recorded_seq";

fn binding_from_row(row: &rusqlite::Row<'_>) -> Result<ChangeBinding, rusqlite::Error> {
    Ok(ChangeBinding {
        repository: de_row(&row.get::<_, String>(0)?)?,
        change_request: row.get(1)?,
        work_id: WorkId(row.get(2)?),
        target_branch: row.get(3)?,
        base: opt_de_row(row.get::<_, Option<String>>(4)?)?,
        target_revision: opt_de_row(row.get::<_, Option<String>>(5)?)?,
        provenance: match row.get::<_, String>(6)?.as_str() {
            "adopted" => BindingProvenance::Adopted,
            _ => BindingProvenance::Lane,
        },
        recorded_seq: row.get(7)?,
    })
}

const ARM_COLS: &str = "arm_id, repository, change_request, event_head, \
    resolved_head, source, author, delivery, emitted_at_unix_seconds, \
    source_branch, target_branch, base, target_revision, state, hold_reason, \
    bound_work_id, bound_execution_id, deferred_since_unix_seconds, \
    revisit_count, next_revisit_unix_seconds, last_head_update_unix_seconds, \
    recorded_seq, armed_seq, armed_execution_id, armed_request_id, closed_reason";

fn arm_from_row(row: &rusqlite::Row<'_>) -> Result<ReviewArm, rusqlite::Error> {
    let repository: workloop_core::identity::RepositoryRef = de_row(&row.get::<_, String>(1)?)?;
    let change_request: String = row.get(2)?;
    Ok(ReviewArm {
        arm_id: row.get(0)?,
        change: ChangeRequestRef {
            repository,
            change_request: workloop_core::identity::ChangeRequestId::trusted(change_request),
            display_number: None,
        },
        event_head: de_row(&row.get::<_, String>(3)?)?,
        resolved_head: opt_de_row(row.get::<_, Option<String>>(4)?)?,
        source: match row.get::<_, String>(5)?.as_str() {
            "lane_emit" => workloop_core::arm::ArmSource::LaneEmit,
            "reconciler" => workloop_core::arm::ArmSource::Reconciler,
            _ => workloop_core::arm::ArmSource::Webhook,
        },
        author: row.get(6)?,
        delivery: opt_de_row(row.get::<_, Option<String>>(7)?)?,
        emitted_at_unix_seconds: row.get(8)?,
        source_branch: row.get(9)?,
        target_branch: row.get(10)?,
        base: opt_de_row(row.get::<_, Option<String>>(11)?)?,
        target_revision: opt_de_row(row.get::<_, Option<String>>(12)?)?,
        state: match row.get::<_, String>(13)?.as_str() {
            "deferred" => ArmState::Deferred,
            "armed" => ArmState::Armed,
            "superseded" => ArmState::Superseded,
            "dropped" => ArmState::Dropped,
            "skipped" => ArmState::Skipped,
            _ => ArmState::Pending,
        },
        hold_reason: row
            .get::<_, Option<String>>(14)?
            .as_deref()
            .map(|s| match s {
                "binding_unresolvable" => ArmHold::BindingUnresolvable,
                "dispatch_deferred" => ArmHold::DispatchDeferred,
                _ => ArmHold::ProducerLive,
            }),
        bound_work_id: row.get::<_, Option<String>>(15)?.map(WorkId),
        bound_execution_id: row.get::<_, Option<String>>(16)?.map(ExecutionId),
        deferred_since_unix_seconds: row.get(17)?,
        revisit_count: row.get::<_, i64>(18)? as u32,
        next_revisit_unix_seconds: row.get(19)?,
        last_head_update_unix_seconds: row.get(20)?,
        recorded_seq: row.get(21)?,
        armed_seq: row.get(22)?,
        armed_execution_id: row.get::<_, Option<String>>(23)?.map(ExecutionId),
        armed_request_id: row.get(24)?,
        closed_reason: row.get(25)?,
    })
}

fn arm_decision_from_row(row: &rusqlite::Row<'_>) -> Result<ArmDecision, rusqlite::Error> {
    Ok(ArmDecision {
        arm_id: row.get(0)?,
        seq: row.get(1)?,
        decision: row.get(2)?,
        reason: row.get(3)?,
        source: untag(&row.get::<_, String>(4)?)?,
    })
}

/// Upgrade-guarded upsert of the change→Work binding: a write over an
/// existing row must read its exact `recorded_seq` (`expected_seq`), and
/// a lane write keeps the previously recorded base/target revisions
/// when it carries none (`COALESCE`).
fn upsert_change_binding(
    tx: &Tx<'_>,
    binding: &ChangeBinding,
    expected_seq: i64,
) -> Result<(), StoreError> {
    let repo = json(&binding.repository)?;
    let n = tx.exec(
        "UPDATE change_bindings SET work_id=?3, provenance=?4, \
         target_branch=COALESCE(?5, target_branch), \
         base=COALESCE(?6, base), \
         target_revision=COALESCE(?7, target_revision), recorded_seq=?8 \
         WHERE repository=?1 AND change_request=?2 AND recorded_seq=?9",
        params![
            repo,
            binding.change_request,
            binding.work_id.0,
            tag(&binding.provenance),
            binding.target_branch,
            binding.base.as_ref().map(json).transpose()?,
            binding.target_revision.as_ref().map(json).transpose()?,
            binding.recorded_seq,
            expected_seq,
        ],
    )?;
    if n > 0 {
        return Ok(());
    }
    let exists: bool = tx
        .tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM change_bindings \
             WHERE repository=?1 AND change_request=?2)",
            params![repo, binding.change_request],
            |r| r.get(0),
        )
        .map_err(map_err)?;
    if exists {
        return Err(StoreError::ConstraintConflict {
            detail: "change_binding recorded_seq conflict".into(),
        });
    }
    tx.exec(
        "INSERT INTO change_bindings (repository, change_request, work_id, \
         target_branch, base, target_revision, provenance, recorded_seq) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            repo,
            binding.change_request,
            binding.work_id.0,
            binding.target_branch,
            binding.base.as_ref().map(json).transpose()?,
            binding.target_revision.as_ref().map(json).transpose()?,
            tag(&binding.provenance),
            binding.recorded_seq,
        ],
    )?;
    Ok(())
}

/// Version-guarded upsert of one deferred-arm ledger row: absent inserts,
/// existing updates only against the `recorded_seq` the caller read.
fn upsert_review_arm(tx: &Tx<'_>, arm: &ReviewArm, expected_seq: i64) -> Result<(), StoreError> {
    let repo = json(&arm.change.repository)?;
    let exists: bool = tx
        .tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM review_arms WHERE arm_id=?1)",
            params![arm.arm_id],
            |r| r.get(0),
        )
        .map_err(map_err)?;
    if !exists {
        tx.exec(
            "INSERT INTO review_arms (arm_id, repository, change_request, \
             event_head, resolved_head, source, author, delivery, \
             emitted_at_unix_seconds, source_branch, target_branch, base, \
             target_revision, state, hold_reason, bound_work_id, \
             bound_execution_id, deferred_since_unix_seconds, revisit_count, \
             next_revisit_unix_seconds, last_head_update_unix_seconds, \
             recorded_seq, armed_seq, armed_execution_id, armed_request_id, \
             closed_reason) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,\
             ?17,?18,?19,?20,?21,?22,?23,?24,?25,?26)",
            params![
                arm.arm_id,
                repo,
                arm.change.change_request.as_str(),
                json(&arm.event_head)?,
                arm.resolved_head.as_ref().map(json).transpose()?,
                tag(&arm.source),
                arm.author,
                arm.delivery.as_ref().map(json).transpose()?,
                arm.emitted_at_unix_seconds,
                arm.source_branch,
                arm.target_branch,
                arm.base.as_ref().map(json).transpose()?,
                arm.target_revision.as_ref().map(json).transpose()?,
                tag(&arm.state),
                arm.hold_reason.as_ref().map(ArmHold::as_str),
                arm.bound_work_id.as_ref().map(|w| w.0.clone()),
                arm.bound_execution_id.as_ref().map(|e| e.0.clone()),
                arm.deferred_since_unix_seconds,
                arm.revisit_count as i64,
                arm.next_revisit_unix_seconds,
                arm.last_head_update_unix_seconds,
                arm.recorded_seq,
                arm.armed_seq,
                arm.armed_execution_id.as_ref().map(|e| e.0.clone()),
                arm.armed_request_id,
                arm.closed_reason,
            ],
        )?;
        return Ok(());
    }
    let n = tx.exec(
        "UPDATE review_arms SET repository=?2, change_request=?3, \
         event_head=?4, resolved_head=?5, source=?6, author=?7, delivery=?8, \
         emitted_at_unix_seconds=?9, source_branch=?10, target_branch=?11, \
         base=?12, target_revision=?13, state=?14, hold_reason=?15, \
         bound_work_id=?16, bound_execution_id=?17, \
         deferred_since_unix_seconds=?18, revisit_count=?19, \
         next_revisit_unix_seconds=?20, last_head_update_unix_seconds=?21, \
         recorded_seq=?22, armed_seq=?23, armed_execution_id=?24, \
         armed_request_id=?25, closed_reason=?26 \
         WHERE arm_id=?1 AND recorded_seq=?27",
        params![
            arm.arm_id,
            repo,
            arm.change.change_request.as_str(),
            json(&arm.event_head)?,
            arm.resolved_head.as_ref().map(json).transpose()?,
            tag(&arm.source),
            arm.author,
            arm.delivery.as_ref().map(json).transpose()?,
            arm.emitted_at_unix_seconds,
            arm.source_branch,
            arm.target_branch,
            arm.base.as_ref().map(json).transpose()?,
            arm.target_revision.as_ref().map(json).transpose()?,
            tag(&arm.state),
            arm.hold_reason.as_ref().map(ArmHold::as_str),
            arm.bound_work_id.as_ref().map(|w| w.0.clone()),
            arm.bound_execution_id.as_ref().map(|e| e.0.clone()),
            arm.deferred_since_unix_seconds,
            arm.revisit_count as i64,
            arm.next_revisit_unix_seconds,
            arm.last_head_update_unix_seconds,
            arm.recorded_seq,
            arm.armed_seq,
            arm.armed_execution_id.as_ref().map(|e| e.0.clone()),
            arm.armed_request_id,
            arm.closed_reason,
            expected_seq,
        ],
    )?;
    if n == 0 {
        return Err(StoreError::ConstraintConflict {
            detail: format!(
                "review_arm {} recorded_seq conflict (expected {expected_seq})",
                arm.arm_id
            ),
        });
    }
    Ok(())
}

fn spec_from_row(row: &rusqlite::Row<'_>) -> Result<SpecSnapshot, rusqlite::Error> {
    Ok(SpecSnapshot {
        work_id: WorkId(row.get::<_, String>(0)?),
        revision: row.get::<_, i64>(1)? as u64,
        payload: de_row(&row.get::<_, String>(2)?)?,
        digest: row.get(3)?,
        approved_by: de_row(&row.get::<_, String>(4)?)?,
        recorded_seq: row.get(5)?,
    })
}

fn intent_from_row(row: &rusqlite::Row<'_>) -> Result<HostActionIntent, rusqlite::Error> {
    Ok(HostActionIntent {
        action_id: row.get(0)?,
        work_id: WorkId(row.get::<_, String>(1)?),
        // The recorded host is an endpoint spelling on rows written
        // before host-instance unification; reads reduce it to the
        // canonical identity the bound adapter compares against.
        host: HostInstanceId::trusted(canonical_host_instance(&row.get::<_, String>(2)?)),
        repository: de_row(&row.get::<_, String>(3)?)?,
        role: untag(&row.get::<_, String>(4)?)?,
        actor: de_row(&row.get::<_, String>(5)?)?,
        action: de_row(&row.get::<_, String>(6)?)?,
        payload_digest: row.get(7)?,
        status: de_row(&row.get::<_, String>(8)?)?,
        authenticated_actor: opt_de_row(row.get::<_, Option<String>>(9)?)?,
        effects: de_row(&row.get::<_, String>(10)?)?,
        created_seq: row.get(11)?,
    })
}

fn round_from_row(row: &rusqlite::Row<'_>) -> Result<ReviewRound, rusqlite::Error> {
    Ok(ReviewRound {
        id: row.get(0)?,
        work_id: WorkId(row.get::<_, String>(1)?),
        target: de_row(&row.get::<_, String>(2)?)?,
        source: row.get(3)?,
        source_revision: row.get(4)?,
        completeness: row.get(5)?,
        set_digest: row.get(6)?,
        generation: row.get::<_, i64>(7)? as u64,
        seq: row.get(8)?,
    })
}

fn judgment_from_row(row: &rusqlite::Row<'_>) -> Result<RoundJudgment, rusqlite::Error> {
    Ok(RoundJudgment {
        id: row.get(0)?,
        work_id: WorkId(row.get::<_, String>(1)?),
        round_id: row.get(2)?,
        set_digest: row.get(3)?,
        decisions: de_row(&row.get::<_, String>(4)?)?,
        actor_id: row.get(5)?,
        seq: row.get(6)?,
    })
}

fn review_coverage_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<workloop_core::coverage::ReviewCoverage, rusqlite::Error> {
    let change: ChangeRequestRef = de_row(&row.get::<_, String>(2)?)?;
    let head =
        CommitRevision::new(change.repository.clone(), row.get::<_, String>(3)?).map_err(conv)?;
    Ok(workloop_core::coverage::ReviewCoverage {
        repository: change.repository.clone(),
        head,
        class: untag(&row.get::<_, String>(4)?)?,
        decision: row.get(5)?,
        work_id: row.get::<_, Option<String>>(6)?.map(WorkId),
        arm_id: row.get(7)?,
        observed_unix_seconds: row.get(8)?,
        recorded_seq: row.get(9)?,
        change,
    })
}

fn usage_from_row(row: &rusqlite::Row<'_>) -> Result<WorkUsage, rusqlite::Error> {
    Ok(WorkUsage {
        work_id: WorkId(row.get::<_, String>(0)?),
        fix_invocations_used: row.get(1)?,
        transport_retries_used: row.get(2)?,
        equivalent_failure_streak: row.get(3)?,
        equivalent_signature: row.get(4)?,
        automatic_seconds_used: row.get::<_, i64>(5)? as u64,
        first_dispatch_unix_seconds: row.get(6)?,
        last_progress_unix_seconds: row.get(7)?,
        human_wait_seconds_total: row.get::<_, i64>(8)? as u64,
        last_progress_basis: row
            .get::<_, Option<String>>(9)?
            .and_then(|s| MaterialProgressBasis::parse(&s)),
        // NULL on rows migrated from a pre-cursor store — the pair then
        // sorts least-recently-serviced until its first service lands.
        merge_check_services: row
            .get::<_, Option<String>>(10)?
            .map(|s| de_row(&s))
            .transpose()?
            .unwrap_or_default(),
    })
}

const USAGE_COLS: &str = "work_id, fix_invocations_used, transport_retries_used, \
    equivalent_failure_streak, equivalent_signature, automatic_seconds_used, \
    first_dispatch_unix_seconds, last_progress_unix_seconds, \
    human_wait_seconds_total, last_progress_basis, merge_check_services";

fn write_execution(tx: &Tx<'_>, e: &Execution) -> Result<(), StoreError> {
    tx.exec(
        "INSERT INTO executions (id, work_id, ordinal, state, waiting_reason, \
         desired_action, terminal_code, pause_reason, repair_prerequisites, \
         outcome, enqueued_seq, allowed_effects, input, budget, \
         invocations_used, review_rounds_used, started_seq, \
         started_unix_seconds, recovery_attempts_used, \
         recovery_deadline_unix_seconds, uncertain_since_unix_seconds, \
         paused_since_unix_seconds, next_role) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)",
        params![
            e.id.0,
            e.work_id.0,
            e.ordinal,
            tag(&e.state),
            e.waiting_reason.as_ref().map(tag),
            e.desired_action.as_ref().map(tag),
            e.terminal_code,
            e.pause_reason,
            json(&e.repair_prerequisites)?,
            e.outcome.as_ref().map(json).transpose()?,
            e.enqueued_seq,
            json(&e.allowed_effects)?,
            json(&e.input)?,
            json(&e.budget)?,
            e.invocations_used,
            e.review_rounds_used,
            e.started_seq,
            e.started_unix_seconds,
            e.recovery_attempts_used,
            e.recovery_deadline_unix_seconds,
            e.uncertain_since_unix_seconds,
            e.paused_since_unix_seconds,
            e.next_role.as_ref().map(tag),
        ],
    )?;
    Ok(())
}

fn update_execution(
    tx: &Tx<'_>,
    e: &Execution,
    expected: &ExecutionState,
) -> Result<(), StoreError> {
    let n = tx.exec(
        "UPDATE executions SET state=?4, waiting_reason=?5, desired_action=?6, \
         terminal_code=?7, pause_reason=?8, repair_prerequisites=?9, outcome=?10, \
         enqueued_seq=?11, allowed_effects=?12, input=?13, budget=?14, \
         invocations_used=?15, review_rounds_used=?16, started_seq=?17, \
         started_unix_seconds=?18, recovery_attempts_used=?19, \
         recovery_deadline_unix_seconds=?20, uncertain_since_unix_seconds=?21, \
         paused_since_unix_seconds=?22, next_role=?23 \
         WHERE id=?1 AND work_id=?2 AND ordinal=?3 AND state=?24",
        params![
            e.id.0,
            e.work_id.0,
            e.ordinal,
            tag(&e.state),
            e.waiting_reason.as_ref().map(tag),
            e.desired_action.as_ref().map(tag),
            e.terminal_code,
            e.pause_reason,
            json(&e.repair_prerequisites)?,
            e.outcome.as_ref().map(json).transpose()?,
            e.enqueued_seq,
            json(&e.allowed_effects)?,
            json(&e.input)?,
            json(&e.budget)?,
            e.invocations_used,
            e.review_rounds_used,
            e.started_seq,
            e.started_unix_seconds,
            e.recovery_attempts_used,
            e.recovery_deadline_unix_seconds,
            e.uncertain_since_unix_seconds,
            e.paused_since_unix_seconds,
            e.next_role.as_ref().map(tag),
            tag(expected),
        ],
    )?;
    if n == 0 {
        let current = tx
            .tx
            .query_row(
                "SELECT state FROM executions WHERE id=?1",
                params![e.id.0],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(map_err)?
            .map(|s| untag::<ExecutionState>(&s).map_err(internal))
            .transpose()?
            .unwrap_or(ExecutionState::Cancelled);
        return Err(StoreError::StateConflict {
            execution_id: e.id.clone(),
            current_state: current,
        });
    }
    // A terminal Execution holds no capacity slot: the release is bound to
    // the durable terminal transition itself, not to whether the deciding
    // path remembered to push `Effect::ReleaseSlot` — a path that skipped it
    // (or a `paused`/`queued` Execution still holding a retained row) would
    // otherwise leak the slot forever (#593). The release is a logged one:
    // `release_slot` records it on `event_log` when a held row is freed.
    if e.state.is_terminal() {
        release_slot(tx, &e.id)?;
    }
    Ok(())
}

/// Free `execution_id`'s held capacity-slot row, if any. The release —
/// whether applied as `Effect::ReleaseSlot` or bound to a terminal
/// `UpdateExecution` — appends a `release_slot` effect record to
/// `event_log` exactly when a held row is freed, so the log never
/// diverges from the live table: each release is recorded once,
/// whoever performed it, and a release that finds nothing held mints
/// no record (#593).
fn release_slot(tx: &Tx<'_>, execution_id: &ExecutionId) -> Result<(), StoreError> {
    let n = tx.exec(
        "UPDATE capacity_slots SET execution_id=NULL WHERE execution_id=?1",
        params![execution_id.0],
    )?;
    if n > 0 {
        tx.exec(
            "INSERT INTO event_log (kind, payload) VALUES (?1, ?2)",
            params![
                "effect",
                json(&Effect::ReleaseSlot {
                    execution_id: execution_id.clone(),
                })?,
            ],
        )?;
    }
    Ok(())
}

fn update_work(tx: &Tx<'_>, work: &Work, expected: u64) -> Result<(), StoreError> {
    let n = tx.exec(
        "UPDATE works SET version=?2, binding=?3, spec=?4, approved_spec=?5, \
         source_gate=?6, policy=?7, change_binding=?8 WHERE id=?1 AND version=?9",
        params![
            work.id.0,
            work.version as i64,
            json(&work.binding)?,
            work.spec as i64,
            work.approved_spec as i64,
            tag(&work.source_gate),
            json(&work.policy)?,
            opt_json(&work.change_binding)?,
            expected as i64,
        ],
    )?;
    if n == 0 {
        let current: u64 = tx
            .tx
            .query_row(
                "SELECT version FROM works WHERE id=?1",
                params![work.id.0],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(map_err)?
            .unwrap_or(0) as u64;
        return Err(StoreError::VersionConflict {
            work_id: work.id.clone(),
            current_version: current,
        });
    }
    Ok(())
}

fn insert_spec(tx: &Tx<'_>, spec: &SpecSnapshot) -> Result<(), StoreError> {
    tx.exec(
        "INSERT INTO specs (work_id, revision, payload, digest, approved_by, \
         recorded_seq) VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            spec.work_id.0,
            spec.revision as i64,
            json(&spec.payload)?,
            spec.digest,
            json(&spec.approved_by)?,
            spec.recorded_seq,
        ],
    )?;
    Ok(())
}

fn insert_claims(
    tx: &Tx<'_>,
    work_id: &WorkId,
    issues: &[workloop_core::identity::IssueRef],
) -> Result<(), StoreError> {
    for issue in issues {
        tx.exec(
            "INSERT INTO issue_claims (issue_key, issue, work_id) \
             VALUES (?1,?2,?3)",
            params![issue_key(issue), json(issue)?, work_id.0],
        )?;
    }
    Ok(())
}

impl ReadView for Tx<'_> {
    fn store_id(&self) -> Result<StoreId, StoreError> {
        let s: String = self
            .tx
            .query_row(
                "SELECT value FROM store_meta WHERE key='store_id'",
                [],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        Ok(StoreId::trusted(s))
    }

    fn stored_decision(
        &self,
        origin: &Origin,
        actor: &Actor,
        idempotency_key: &str,
    ) -> Result<Option<(String, CommandDecision)>, StoreError> {
        let actor_kind = tag(&actor.kind);
        self.query_opt(
            "SELECT payload_digest, decision FROM commands \
             WHERE origin=?1 AND actor_kind=?2 AND actor_id=?3 AND idempotency_key=?4",
            params![origin.0, actor_kind, actor.external_id, idempotency_key],
            |row| Ok((row.get::<_, String>(0)?, de_row(&row.get::<_, String>(1)?)?)),
        )
    }

    fn decided_idempotency_keys(
        &self,
        origin: &Origin,
        actor: &Actor,
        prefix: &str,
        limit: u32,
    ) -> Result<Vec<String>, StoreError> {
        let actor_kind = tag(&actor.kind);
        // Range-scan the unique (origin, actor_kind, actor_id,
        // idempotency_key) index instead of materializing the whole
        // unpruned ledger; `LIMIT` bounds how many keys cross into
        // Rust. An empty prefix has no meaningful upper bound, and a
        // non-ASCII prefix cannot be byte-incremented safely.
        let Some(upper) = prefix_upper_bound(prefix) else {
            return Ok(Vec::new());
        };
        self.query_all(
            "SELECT idempotency_key FROM commands \
             WHERE origin=?1 AND actor_kind=?2 AND actor_id=?3 \
               AND idempotency_key >= ?4 AND idempotency_key < ?5 \
             ORDER BY idempotency_key LIMIT ?6",
            params![
                origin.0,
                actor_kind,
                actor.external_id,
                prefix,
                upper,
                limit
            ],
            |row| row.get(0),
        )
    }

    fn command_decision(
        &self,
        command_id: &CommandId,
    ) -> Result<Option<CommandDecision>, StoreError> {
        self.query_opt(
            "SELECT decision FROM commands WHERE command_id=?1",
            params![command_id.0],
            |row| de_row(&row.get::<_, String>(0)?),
        )
    }

    fn work(&self, work_id: &WorkId) -> Result<Option<Work>, StoreError> {
        self.query_opt(
            &format!("SELECT {WORK_COLS} FROM works WHERE id=?1"),
            params![work_id.0],
            work_from_row,
        )
    }

    fn spec(
        &self,
        work_id: &WorkId,
        revision: Option<SpecRevision>,
    ) -> Result<Option<SpecSnapshot>, StoreError> {
        match revision {
            Some(rev) => self.query_opt(
                "SELECT work_id, revision, payload, digest, approved_by, \
                 recorded_seq FROM specs WHERE work_id=?1 AND revision=?2",
                params![work_id.0, rev as i64],
                spec_from_row,
            ),
            None => self.query_opt(
                "SELECT s.work_id, s.revision, s.payload, s.digest, \
                 s.approved_by, s.recorded_seq FROM specs s \
                 JOIN works w ON w.id = s.work_id AND w.spec = s.revision \
                 WHERE s.work_id=?1",
                params![work_id.0],
                spec_from_row,
            ),
        }
    }

    fn execution(&self, execution_id: &ExecutionId) -> Result<Option<Execution>, StoreError> {
        self.query_opt(
            &format!("SELECT {EXECUTION_COLS} FROM executions WHERE id=?1"),
            params![execution_id.0],
            execution_from_row,
        )
    }

    fn active_execution(&self, work_id: &WorkId) -> Result<Option<Execution>, StoreError> {
        self.query_opt(
            &format!(
                "SELECT {EXECUTION_COLS} FROM executions WHERE work_id=?1 \
                 AND state NOT IN ('succeeded','failed','cancelled')"
            ),
            params![work_id.0],
            execution_from_row,
        )
    }

    fn executions_for_work(&self, work_id: &WorkId) -> Result<Vec<Execution>, StoreError> {
        self.query_all(
            &format!("SELECT {EXECUTION_COLS} FROM executions WHERE work_id=?1 ORDER BY ordinal"),
            params![work_id.0],
            execution_from_row,
        )
    }

    fn queued_executions(&self) -> Result<Vec<Execution>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {EXECUTION_COLS} FROM executions WHERE state='queued' \
                 ORDER BY enqueued_seq"
            ),
            [],
            execution_from_row,
        )
    }

    fn issue_refs(
        &self,
        work_id: &WorkId,
    ) -> Result<Vec<workloop_core::identity::IssueRef>, StoreError> {
        self.query_all(
            "SELECT issue FROM work_issue_refs WHERE work_id=?1 ORDER BY issue_key",
            params![work_id.0],
            |row| de_row(&row.get::<_, String>(0)?),
        )
    }

    fn issue_claim(
        &self,
        issue: &workloop_core::identity::IssueRef,
    ) -> Result<Option<WorkId>, StoreError> {
        // Rows persisted before host canonicalization carry the raw
        // endpoint spelling in both the key and the document, so the
        // match is on the canonical identity rather than the stored
        // key bytes. `issue_claims` holds only active claims — the
        // scan stays small.
        let want = canonical_issue(issue);
        let rows = self.query_all("SELECT issue, work_id FROM issue_claims", [], |row| {
            Ok((
                de_row::<workloop_core::identity::IssueRef>(&row.get::<_, String>(0)?)?,
                WorkId(row.get::<_, String>(1)?),
            ))
        })?;
        Ok(rows
            .into_iter()
            .find(|(stored, _)| canonical_issue(stored) == want)
            .map(|(_, work_id)| work_id))
    }

    fn work_usage(&self, work_id: &WorkId) -> Result<Option<WorkUsage>, StoreError> {
        self.query_opt(
            &format!("SELECT {USAGE_COLS} FROM work_usage WHERE work_id=?1"),
            params![work_id.0],
            usage_from_row,
        )
    }

    fn reservation(&self, resource_key: &str) -> Result<Option<ResourceReservation>, StoreError> {
        self.query_opt(
            "SELECT resource_key, resource, holder, expires_at_unix_seconds \
             FROM resource_reservations WHERE resource_key=?1",
            params![resource_key],
            |row| {
                Ok(ResourceReservation {
                    resource_key: row.get(0)?,
                    resource: de_row(&row.get::<_, String>(1)?)?,
                    holder: de_row(&row.get::<_, String>(2)?)?,
                    expires_at_unix_seconds: row.get(3)?,
                })
            },
        )
    }

    fn reservations(&self) -> Result<Vec<ResourceReservation>, StoreError> {
        self.query_all(
            "SELECT resource_key, resource, holder, expires_at_unix_seconds \
             FROM resource_reservations",
            [],
            |row| {
                Ok(ResourceReservation {
                    resource_key: row.get(0)?,
                    resource: de_row(&row.get::<_, String>(1)?)?,
                    holder: de_row(&row.get::<_, String>(2)?)?,
                    expires_at_unix_seconds: row.get(3)?,
                })
            },
        )
    }

    fn slot_limit(&self) -> Result<u32, StoreError> {
        // The effective limit is the last configured capacity — the
        // row count can exceed it while slots beyond the shrink point
        // remain held.
        let configured: Option<String> = self
            .tx
            .query_row(
                "SELECT value FROM store_meta WHERE key='configured_capacity'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        match configured {
            Some(value) => value.parse::<u32>().map_err(|_| StoreError::Internal {
                detail: format!("corrupt configured_capacity: {value:?}"),
            }),
            None => {
                let n: i64 = self
                    .tx
                    .query_row("SELECT COUNT(*) FROM capacity_slots", [], |r| r.get(0))
                    .map_err(map_err)?;
                Ok(n as u32)
            }
        }
    }

    fn slot_holders(&self) -> Result<Vec<(ExecutionId, EventSequence)>, StoreError> {
        self.query_all(
            "SELECT s.execution_id, e.enqueued_seq FROM capacity_slots s \
             JOIN executions e ON e.id = s.execution_id \
             WHERE s.execution_id IS NOT NULL",
            [],
            |row| Ok((ExecutionId(row.get::<_, String>(0)?), row.get::<_, i64>(1)?)),
        )
    }

    fn pending_requests(&self) -> Result<Vec<InvocationRequest>, StoreError> {
        self.query_all(
            "SELECT request_id, work_id, execution_id, role, spec_revision, \
             payload, adapter_binding, placement_binding FROM invocation_requests \
             WHERE consumed=0 ORDER BY rowid",
            [],
            request_from_row,
        )
    }

    fn requests_for_execution(
        &self,
        execution_id: &ExecutionId,
    ) -> Result<Vec<InvocationRequest>, StoreError> {
        self.query_all(
            "SELECT request_id, work_id, execution_id, role, spec_revision, \
             payload, adapter_binding, placement_binding FROM invocation_requests \
             WHERE execution_id=?1 ORDER BY rowid",
            params![execution_id.0],
            request_from_row,
        )
    }

    fn request(&self, request_id: &str) -> Result<Option<InvocationRequest>, StoreError> {
        self.query_opt(
            "SELECT request_id, work_id, execution_id, role, spec_revision, \
             payload, adapter_binding, placement_binding FROM invocation_requests WHERE request_id=?1",
            params![request_id],
            request_from_row,
        )
    }

    fn invocations_for_execution(
        &self,
        execution_id: &ExecutionId,
    ) -> Result<Vec<Invocation>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {INVOCATION_COLS} FROM invocations \
                      WHERE execution_id=?1 ORDER BY rowid"
            ),
            params![execution_id.0],
            invocation_from_row,
        )
    }

    fn invocation_for_request(&self, request_id: &str) -> Result<Option<Invocation>, StoreError> {
        self.query_opt(
            &format!("SELECT {INVOCATION_COLS} FROM invocations WHERE request_id=?1"),
            params![request_id],
            invocation_from_row,
        )
    }

    fn unresolved_invocations(&self) -> Result<Vec<Invocation>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {INVOCATION_COLS} FROM invocations \
                      WHERE state IN ('prepared','running','unknown') ORDER BY rowid"
            ),
            [],
            invocation_from_row,
        )
    }

    fn pending_report_invocations(&self) -> Result<Vec<Invocation>, StoreError> {
        // Resolved v2 Invocations carrying a terminal process
        // observation for the launched process but no accepted report
        // fact: the durable retry set for a crash between the terminal
        // commit and report ingestion. The launch acceptance is either
        // a recorded `running` fact or the identity durably persisted
        // on the Invocation row when that observation was lost. The
        // order and identity checks are re-evaluated in Rust before
        // collection; this query only bounds the candidate set so a
        // pass never scans all history.
        self.query_all(
            &format!(
                "SELECT {INVOCATION_COLS} FROM invocations i \
                 WHERE i.state IN ('done','abandoned') \
                   AND EXISTS (SELECT 1 FROM worker_request_bodies b \
                               WHERE b.request_id=i.request_id) \
                   AND EXISTS (SELECT 1 FROM observations t \
                               WHERE t.subject_execution_id=i.execution_id \
                                 AND json_extract(t.fact,'$.kind')='process_state' \
                                 AND json_extract(t.fact,'$.state')='exited' \
                                 AND json_extract(t.fact,'$.invocation_id')=i.id \
                                 AND ((i.process_identity IS NOT NULL \
                                       AND json_extract(t.fact,'$.process_identity')=\
                                           CAST(json_extract(i.process_identity,'$.pid') AS TEXT) || '@' || \
                                           json_extract(i.process_identity,'$.started_at')) \
                                      OR EXISTS (SELECT 1 FROM observations o \
                                                 WHERE o.subject_execution_id=i.execution_id \
                                                   AND o.id < t.id \
                                                   AND json_extract(o.fact,'$.kind')='process_state' \
                                                   AND json_extract(o.fact,'$.state')='running' \
                                                   AND json_extract(o.fact,'$.invocation_id')=i.id \
                                                   AND json_extract(o.fact,'$.process_identity')<>'' \
                                                   AND json_extract(o.fact,'$.process_identity')=\
                                                       json_extract(t.fact,'$.process_identity')))) \
                   AND NOT EXISTS (SELECT 1 FROM observations r \
                                   WHERE r.subject_execution_id=i.execution_id \
                                     AND json_extract(r.fact,'$.kind')='worker_report' \
                                     AND json_extract(r.fact,'$.invocation_id')=i.id) \
                 ORDER BY i.rowid"
            ),
            [],
            invocation_from_row,
        )
    }

    fn works(&self) -> Result<Vec<Work>, StoreError> {
        self.query_all(
            &format!("SELECT {WORK_COLS} FROM works ORDER BY created_seq"),
            [],
            work_from_row,
        )
    }

    fn nonterminal_executions(&self) -> Result<Vec<Execution>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {EXECUTION_COLS} FROM executions \
                      WHERE state NOT IN ('succeeded','failed','cancelled') \
                      ORDER BY enqueued_seq"
            ),
            [],
            execution_from_row,
        )
    }

    fn stop_intent(&self, invocation_id: &InvocationId) -> Result<Option<StopIntent>, StoreError> {
        self.query_opt(
            "SELECT invocation_id, identities, recorded_seq \
             FROM stop_intents WHERE invocation_id=?1",
            params![invocation_id.0],
            |row| {
                Ok(StopIntent {
                    invocation_id: InvocationId(row.get::<_, String>(0)?),
                    identities: de_row(&row.get::<_, String>(1)?)?,
                    recorded_seq: row.get(2)?,
                })
            },
        )
    }

    fn worker_request_export(
        &self,
        request_id: &str,
    ) -> Result<Option<WorkerRequestExport>, StoreError> {
        self.query_opt(
            &format!(
                "SELECT {WORKER_REQUEST_EXPORT_COLS} FROM worker_request_exports \
                 WHERE request_id=?1"
            ),
            params![request_id],
            worker_request_export_from_row,
        )
    }

    fn worker_request_body(
        &self,
        request_id: &str,
    ) -> Result<Option<workloop_core::worker_v2::WorkerRequestBody>, StoreError> {
        let body = self.query_opt(
            &format!(
                "SELECT {WORKER_REQUEST_BODY_COLS} FROM worker_request_bodies \
                 WHERE request_id=?1"
            ),
            params![request_id],
            worker_request_body_from_row,
        )?;
        // The durable body is replayed verbatim, so the read re-checks
        // the recorded format and digest: a tampered or foreign-version
        // row is corrupt, never replayable — and never silently absent,
        // which would downgrade the dispatch onto the legacy v1 path.
        match body {
            Some(body) if body.verifies() => Ok(Some(body)),
            Some(_) => Err(StoreError::Internal {
                detail: format!("worker request body {request_id} failed integrity verification"),
            }),
            None => Ok(None),
        }
    }

    fn executor_binding(
        &self,
        request_id: &str,
    ) -> Result<Option<workloop_core::executor::ExecutorBinding>, StoreError> {
        let binding = self.query_opt(
            &format!("SELECT {EXECUTOR_BINDING_COLS} FROM executor_bindings WHERE request_id=?1"),
            params![request_id],
            executor_binding_from_row,
        )?;
        // A durable binding is dispatched under verbatim, so the read
        // re-checks the recorded digest and fields: a tampered or
        // foreign row is corrupt — an error, never a silently absent
        // binding the caller could misread as "request not remote".
        match binding {
            Some(binding) if binding.verifies() => Ok(Some(binding)),
            Some(_) => Err(StoreError::Internal {
                detail: format!("executor binding {request_id} failed integrity verification"),
            }),
            None => Ok(None),
        }
    }

    fn executor_operation(
        &self,
        request_id: &str,
        operation_id: &str,
    ) -> Result<Option<workloop_core::executor::ExecutorOperation>, StoreError> {
        let operation = self.query_opt(
            &format!(
                "SELECT {EXECUTOR_OPERATION_COLS} FROM executor_operations \
                 WHERE request_id=?1 AND operation_id=?2"
            ),
            params![request_id, operation_id],
            executor_operation_from_row,
        )?;
        match operation {
            Some(operation) if operation.verifies() => Ok(Some(operation)),
            Some(_) => Err(StoreError::Internal {
                detail: format!(
                    "executor operation {request_id}/{operation_id} failed integrity verification"
                ),
            }),
            None => Ok(None),
        }
    }

    fn executor_operations_for_request(
        &self,
        request_id: &str,
    ) -> Result<Vec<workloop_core::executor::ExecutorOperation>, StoreError> {
        let operations = self.query_all(
            // Issue order — the record lands before its send, so
            // insertion order is mint order. `operation_id` text
            // order cannot stand in for it: `prepare:9` sorts after
            // `prepare:12`, and the replay/`find_receipt` readers
            // take first/last by this sequence.
            &format!(
                "SELECT {EXECUTOR_OPERATION_COLS} FROM executor_operations \
                 WHERE request_id=?1 ORDER BY rowid"
            ),
            params![request_id],
            executor_operation_from_row,
        )?;
        // One corrupt row corrupts the replay set as a whole — a
        // restart must never reconcile from a partially forged ledger.
        for operation in &operations {
            if !operation.verifies() {
                return Err(StoreError::Internal {
                    detail: format!(
                        "executor operation {request_id}/{} failed integrity verification",
                        operation.operation_id
                    ),
                });
            }
        }
        Ok(operations)
    }

    fn executor_bindings(
        &self,
    ) -> Result<Vec<workloop_core::executor::ExecutorBinding>, StoreError> {
        // Rows are returned verbatim: the reconcile driver verifies each
        // binding's `fields()` per request and fences `record_corrupt`
        // for the one that fails — a single corrupt row must never
        // stall every other bound request's reconciliation.
        self.query_all(
            &format!("SELECT {EXECUTOR_BINDING_COLS} FROM executor_bindings ORDER BY request_id"),
            params![],
            executor_binding_from_row,
        )
    }

    fn executor_reconcile(
        &self,
        request_id: &str,
    ) -> Result<Option<workloop_core::executor::ExecutorReconcile>, StoreError> {
        self.query_opt(
            &format!(
                "SELECT {EXECUTOR_RECONCILE_COLS} FROM executor_reconcile WHERE request_id=?1"
            ),
            params![request_id],
            executor_reconcile_from_row,
        )
    }

    fn verification_run(
        &self,
        verification_id: &str,
    ) -> Result<Option<workloop_core::executor::VerificationRunRecord>, StoreError> {
        let run = self.query_opt(
            &format!(
                "SELECT {VERIFICATION_RUN_COLS} FROM verification_runs WHERE verification_id=?1"
            ),
            params![verification_id],
            verification_run_from_row,
        )?;
        // A row carrying a phase outside the closed vocabulary is
        // corrupt — an error the drive fences on, never a state a
        // resume could silently act on.
        match run {
            Some(run)
                if workloop_core::executor::VERIFICATION_RUN_PHASES
                    .contains(&run.phase.as_str()) =>
            {
                Ok(Some(run))
            }
            Some(run) => Err(StoreError::Internal {
                detail: format!(
                    "verification run {} carries unknown phase {:?}",
                    run.verification_id, run.phase
                ),
            }),
            None => Ok(None),
        }
    }

    fn verification_runs_for_artifact(
        &self,
        artifact_id: &str,
    ) -> Result<Vec<workloop_core::executor::VerificationRunRecord>, StoreError> {
        let runs = self.query_all(
            &format!(
                "SELECT {VERIFICATION_RUN_COLS} FROM verification_runs \
                 WHERE artifact_id=?1 ORDER BY updated_seq"
            ),
            params![artifact_id],
            verification_run_from_row,
        )?;
        for run in &runs {
            if !workloop_core::executor::VERIFICATION_RUN_PHASES.contains(&run.phase.as_str()) {
                return Err(StoreError::Internal {
                    detail: format!(
                        "verification run {} carries unknown phase {:?}",
                        run.verification_id, run.phase
                    ),
                });
            }
        }
        Ok(runs)
    }

    fn live_verification_runs(
        &self,
    ) -> Result<Vec<workloop_core::executor::VerificationRunRecord>, StoreError> {
        let runs = self.query_all(
            &format!(
                "SELECT {VERIFICATION_RUN_COLS} FROM verification_runs \
                 WHERE phase NOT IN ('acknowledged','refused','lost') ORDER BY updated_seq"
            ),
            params![],
            verification_run_from_row,
        )?;
        for run in &runs {
            if !workloop_core::executor::VERIFICATION_RUN_PHASES.contains(&run.phase.as_str()) {
                return Err(StoreError::Internal {
                    detail: format!(
                        "verification run {} carries unknown phase {:?}",
                        run.verification_id, run.phase
                    ),
                });
            }
        }
        Ok(runs)
    }

    fn executor_collection(
        &self,
        request_id: &str,
    ) -> Result<Option<workloop_core::executor::ExecutorCollection>, StoreError> {
        let collection = self.query_opt(
            &format!(
                "SELECT {EXECUTOR_COLLECTION_COLS} FROM executor_collections \
                 WHERE request_id=?1"
            ),
            params![request_id],
            executor_collection_from_row,
        )?;
        // The durable record is the acknowledgement's only authority,
        // so the read re-checks the self-digest, identity, and the
        // contract collection digest: a tampered row is corrupt — an
        // error, never a silently absent collection the caller could
        // misread as "not yet collected" and duplicate.
        match collection {
            Some(collection) if collection.verifies() => Ok(Some(collection)),
            Some(_) => Err(StoreError::Internal {
                detail: format!("executor collection {request_id} failed integrity verification"),
            }),
            None => Ok(None),
        }
    }

    fn incomplete_executor_collections(
        &self,
    ) -> Result<Vec<workloop_core::executor::ExecutorCollection>, StoreError> {
        let collections = self.query_all(
            &format!(
                "SELECT {EXECUTOR_COLLECTION_COLS} FROM executor_collections \
                 WHERE state NOT IN ('acknowledged','invalid') ORDER BY recorded_seq"
            ),
            params![],
            executor_collection_from_row,
        )?;
        for collection in &collections {
            if !collection.verifies() {
                return Err(StoreError::Internal {
                    detail: format!(
                        "executor collection {} failed integrity verification",
                        collection.request_id
                    ),
                });
            }
        }
        Ok(collections)
    }

    fn artifact_handoff(&self, artifact_id: &str) -> Result<Option<ArtifactHandoff>, StoreError> {
        self.query_opt(
            &format!("SELECT {HANDOFF_COLS} FROM artifact_handoffs WHERE artifact_id=?1"),
            params![artifact_id],
            handoff_from_row,
        )
    }

    fn adopted_artifact(&self, artifact_id: &str) -> Result<Option<AdoptedArtifact>, StoreError> {
        self.query_opt(
            &format!("SELECT {ADOPTED_ARTIFACT_COLS} FROM adopted_artifacts WHERE artifact_id=?1"),
            params![artifact_id],
            adopted_artifact_from_row,
        )
    }

    fn adopted_artifacts_for_work(
        &self,
        work_id: &WorkId,
    ) -> Result<Vec<AdoptedArtifact>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {ADOPTED_ARTIFACT_COLS} FROM adopted_artifacts \
                 WHERE work_id=?1 ORDER BY recorded_seq"
            ),
            params![work_id.0],
            adopted_artifact_from_row,
        )
    }

    fn handoff_for_invocation(
        &self,
        invocation_id: &InvocationId,
    ) -> Result<Option<ArtifactHandoff>, StoreError> {
        self.query_opt(
            &format!(
                "SELECT {HANDOFF_COLS} FROM artifact_handoffs \
                 WHERE invocation_id=?1 ORDER BY artifact_id"
            ),
            params![invocation_id.0],
            handoff_from_row,
        )
    }

    fn incomplete_handoffs(&self) -> Result<Vec<ArtifactHandoff>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {HANDOFF_COLS} FROM artifact_handoffs \
                 WHERE state NOT IN ('acknowledged','invalid') ORDER BY recorded_seq"
            ),
            [],
            handoff_from_row,
        )
    }

    fn verification_results(
        &self,
        artifact_id: &str,
    ) -> Result<Vec<VerificationResult>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {VERIFICATION_COLS} FROM verification_results \
                 WHERE artifact_id=?1 ORDER BY recorded_seq"
            ),
            params![artifact_id],
            verification_from_row,
        )
    }

    fn deferrals(&self) -> Result<Vec<Deferral>, StoreError> {
        self.query_all(
            "SELECT execution_id, reason, diagnostic, since_seq FROM deferrals",
            [],
            |row| {
                Ok(Deferral {
                    execution_id: ExecutionId(row.get::<_, String>(0)?),
                    reason: row.get(1)?,
                    diagnostic: row.get(2)?,
                    since_seq: row.get(3)?,
                })
            },
        )
    }

    fn outbox_holds(&self) -> Result<Vec<OutboxHold>, StoreError> {
        self.query_all(
            "SELECT action_id, work_id, kind, reason, \
             since_seq, last_seen_seq FROM outbox_holds ORDER BY action_id",
            [],
            |row| {
                Ok(OutboxHold {
                    action_id: row.get(0)?,
                    work_id: WorkId(row.get(1)?),
                    kind: untag(&row.get::<_, String>(2)?)?,
                    reason: row.get(3)?,
                    since_seq: row.get(4)?,
                    last_seen_seq: row.get(5)?,
                })
            },
        )
    }

    fn attention_acks(&self, work_id: &WorkId) -> Result<Vec<String>, StoreError> {
        self.query_all(
            "SELECT attention_id FROM attention_acks WHERE work_id=?1",
            params![work_id.0],
            |row| row.get(0),
        )
    }

    fn observations_for_execution(
        &self,
        execution_id: &ExecutionId,
    ) -> Result<Vec<Observation>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {OBSERVATION_COLS} FROM observations \
                 WHERE subject_execution_id=?1 ORDER BY id"
            ),
            params![execution_id.0],
            observation_from_row,
        )
    }

    fn observations_for_work(&self, work_id: &WorkId) -> Result<Vec<Observation>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {OBSERVATION_COLS} FROM observations \
                 WHERE subject_work_id=?1 \
                    OR subject_execution_id IN (SELECT id FROM executions WHERE work_id=?1) \
                 ORDER BY id"
            ),
            params![work_id.0],
            observation_from_row,
        )
    }

    fn all_observations(&self) -> Result<Vec<Observation>, StoreError> {
        self.query_all(
            &format!("SELECT {OBSERVATION_COLS} FROM observations ORDER BY id"),
            [],
            observation_from_row,
        )
    }

    fn action_intents(&self) -> Result<Vec<HostActionIntent>, StoreError> {
        self.query_all(
            "SELECT action_id, work_id, host, repository, role, actor, action, \
             payload_digest, status, authenticated_actor, effects, created_seq \
             FROM host_action_intents ORDER BY rowid",
            [],
            intent_from_row,
        )
    }

    fn change_binding(
        &self,
        repository: &workloop_core::identity::RepositoryRef,
        change_request: &str,
    ) -> Result<Option<ChangeBinding>, StoreError> {
        self.query_opt(
            &format!(
                "SELECT {BINDING_COLS} FROM change_bindings \
                 WHERE repository=?1 AND change_request=?2"
            ),
            params![json(repository)?, change_request],
            binding_from_row,
        )
    }

    fn change_binding_for_work(
        &self,
        work_id: &WorkId,
    ) -> Result<Option<ChangeBinding>, StoreError> {
        self.query_opt(
            &format!(
                "SELECT {BINDING_COLS} FROM change_bindings \
                 WHERE work_id=?1 ORDER BY recorded_seq DESC LIMIT 1"
            ),
            params![work_id.0],
            binding_from_row,
        )
    }

    fn open_arm(
        &self,
        repository: &workloop_core::identity::RepositoryRef,
        change_request: &str,
    ) -> Result<Option<ReviewArm>, StoreError> {
        self.query_opt(
            &format!(
                "SELECT {ARM_COLS} FROM review_arms \
                 WHERE repository=?1 AND change_request=?2 \
                 AND state IN ('pending','deferred')"
            ),
            params![json(repository)?, change_request],
            arm_from_row,
        )
    }

    fn arms_for_change(
        &self,
        repository: &workloop_core::identity::RepositoryRef,
        change_request: &str,
    ) -> Result<Vec<ReviewArm>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {ARM_COLS} FROM review_arms \
                 WHERE repository=?1 AND change_request=?2 ORDER BY recorded_seq"
            ),
            params![json(repository)?, change_request],
            arm_from_row,
        )
    }

    fn open_arms(&self) -> Result<Vec<ReviewArm>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {ARM_COLS} FROM review_arms \
                 WHERE state IN ('pending','deferred') ORDER BY recorded_seq"
            ),
            [],
            arm_from_row,
        )
    }

    fn arms_for_work(&self, work_id: &WorkId) -> Result<Vec<ReviewArm>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {ARM_COLS} FROM review_arms \
                 WHERE bound_work_id=?1 ORDER BY recorded_seq"
            ),
            params![work_id.0],
            arm_from_row,
        )
    }

    fn dropped_arms(&self) -> Result<Vec<ReviewArm>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {ARM_COLS} FROM review_arms \
                 WHERE state='dropped' ORDER BY recorded_seq"
            ),
            [],
            arm_from_row,
        )
    }

    fn arm_decisions(&self, arm_id: &str) -> Result<Vec<ArmDecision>, StoreError> {
        self.query_all(
            "SELECT arm_id, seq, decision, reason, source \
             FROM review_arm_decisions WHERE arm_id=?1 ORDER BY id",
            params![arm_id],
            arm_decision_from_row,
        )
    }

    fn arm_for_delivery(&self, delivery: &DeliveryId) -> Result<Option<ReviewArm>, StoreError> {
        self.query_opt(
            &format!("SELECT {ARM_COLS} FROM review_arms WHERE delivery=?1"),
            params![json(delivery)?],
            arm_from_row,
        )
    }

    fn latest_round(&self, work_id: &WorkId) -> Result<Option<ReviewRound>, StoreError> {
        self.query_opt(
            "SELECT id, work_id, target, source, source_revision, completeness, \
             set_digest, generation, seq FROM review_rounds \
             WHERE work_id=?1 ORDER BY seq DESC LIMIT 1",
            params![work_id.0],
            round_from_row,
        )
    }

    fn rounds_for_work(&self, work_id: &WorkId) -> Result<Vec<ReviewRound>, StoreError> {
        self.query_all(
            "SELECT id, work_id, target, source, source_revision, completeness, \
             set_digest, generation, seq FROM review_rounds \
             WHERE work_id=?1 ORDER BY seq",
            params![work_id.0],
            round_from_row,
        )
    }

    fn review_arms(&self) -> Result<Vec<ReviewArm>, StoreError> {
        self.query_all(
            &format!("SELECT {ARM_COLS} FROM review_arms ORDER BY recorded_seq"),
            [],
            arm_from_row,
        )
    }

    fn review_coverage(
        &self,
        repository: &RepositoryRef,
    ) -> Result<Vec<workloop_core::coverage::ReviewCoverage>, StoreError> {
        self.query_all(
            "SELECT repository, change_request, \"change\", head, class, \
             decision, work_id, arm_id, observed_unix_seconds, recorded_seq \
             FROM review_coverage WHERE repository=?1 \
             ORDER BY recorded_seq",
            params![repository.to_string()],
            review_coverage_from_row,
        )
    }

    fn review_repository_service(
        &self,
        repository: &RepositoryRef,
    ) -> Result<Option<EventSequence>, StoreError> {
        self.query_opt(
            "SELECT recorded_seq FROM review_repository_service WHERE repository=?1",
            params![repository.to_string()],
            |row| row.get(0),
        )
    }

    fn occurrences(&self, round_id: &str) -> Result<Vec<FindingOccurrence>, StoreError> {
        self.query_all(
            "SELECT id, round_id, source_key, content_digest, severity, \
             position, thread_id, summary FROM finding_occurrences \
             WHERE round_id=?1 ORDER BY id",
            params![round_id],
            |row| {
                Ok(FindingOccurrence {
                    id: row.get(0)?,
                    round_id: row.get(1)?,
                    source_key: row.get(2)?,
                    content_digest: row.get(3)?,
                    severity: row.get(4)?,
                    position: row.get(5)?,
                    thread_id: row.get(6)?,
                    summary: row.get(7)?,
                })
            },
        )
    }

    fn judgment_for_round(&self, round_id: &str) -> Result<Option<RoundJudgment>, StoreError> {
        self.query_opt(
            "SELECT id, work_id, round_id, set_digest, decisions, actor_id, seq \
             FROM round_judgments WHERE round_id=?1",
            params![round_id],
            judgment_from_row,
        )
    }

    fn latest_judgment(&self, work_id: &WorkId) -> Result<Option<RoundJudgment>, StoreError> {
        self.query_opt(
            "SELECT id, work_id, round_id, set_digest, decisions, actor_id, seq \
             FROM round_judgments WHERE work_id=?1 ORDER BY seq DESC LIMIT 1",
            params![work_id.0],
            judgment_from_row,
        )
    }

    fn recovery_decisions(&self, work_id: &WorkId) -> Result<Vec<RecoveryDecision>, StoreError> {
        self.query_all(
            "SELECT id, work_id, execution_id, classification, signature, \
             prerequisites, detail, usage_after, seq FROM recovery_decisions \
             WHERE work_id=?1 ORDER BY seq",
            params![work_id.0],
            |row| {
                Ok(RecoveryDecision {
                    id: row.get(0)?,
                    work_id: WorkId(row.get::<_, String>(1)?),
                    execution_id: row.get::<_, Option<String>>(2)?.map(ExecutionId),
                    classification: row.get(3)?,
                    signature: row.get(4)?,
                    prerequisites: de_row(&row.get::<_, String>(5)?)?,
                    detail: row.get(6)?,
                    usage_after: de_row(&row.get::<_, String>(7)?)?,
                    seq: row.get(8)?,
                })
            },
        )
    }

    fn last_seq(&self) -> Result<EventSequence, StoreError> {
        let s: Option<i64> = self
            .tx
            .query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))
            .map_err(map_err)?;
        Ok(s.unwrap_or(0))
    }

    fn recovery_intents(&self) -> Result<Vec<RecoveryIntent>, StoreError> {
        self.query_all(
            "SELECT intent_id, work_id, execution_id, kind, \
             due_at_unix_seconds, generation, evidence_basis, state, \
             retirement_reason, retirement_generation, scheduled_seq \
             FROM recovery_intents \
             ORDER BY due_at_unix_seconds, intent_id",
            [],
            |row| {
                Ok(RecoveryIntent {
                    intent_id: row.get(0)?,
                    work_id: WorkId(row.get::<_, String>(1)?),
                    execution_id: row.get::<_, Option<String>>(2)?.map(ExecutionId),
                    kind: row.get(3)?,
                    due_at_unix_seconds: row.get(4)?,
                    generation: row.get::<_, i64>(5)? as u64,
                    evidence_basis: row.get(6)?,
                    state: untag(&row.get::<_, String>(7)?)?,
                    retirement_reason: row.get(8)?,
                    retirement_generation: row.get::<_, Option<i64>>(9)?.map(|g| g as u64),
                    scheduled_seq: row.get(10)?,
                })
            },
        )
    }

    fn intake_run(&self, run_id: &str) -> Result<Option<IntakeRun>, StoreError> {
        self.query_opt(
            &format!("SELECT {INTAKE_RUN_COLS} FROM intake_runs WHERE run_id=?1"),
            params![run_id],
            intake_run_from_row,
        )
    }

    fn intake_runs(&self) -> Result<Vec<IntakeRun>, StoreError> {
        self.query_all(
            &format!("SELECT {INTAKE_RUN_COLS} FROM intake_runs ORDER BY recorded_seq"),
            [],
            intake_run_from_row,
        )
    }

    fn active_intake_run(&self) -> Result<Option<IntakeRun>, StoreError> {
        self.query_opt(
            &format!(
                "SELECT {INTAKE_RUN_COLS} FROM intake_runs \
                 WHERE state IN ('open', 'admitting')"
            ),
            [],
            intake_run_from_row,
        )
    }

    fn intake_candidates(&self, run_id: &str) -> Result<Vec<IntakeCandidate>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {INTAKE_CANDIDATE_COLS} FROM intake_candidates \
                 WHERE run_id=?1 ORDER BY ordinal"
            ),
            params![run_id],
            intake_candidate_from_row,
        )
    }

    fn intake_candidates_for_proposal(
        &self,
        proposal_key: &str,
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {INTAKE_CANDIDATE_COLS} FROM intake_candidates \
                 WHERE proposal_key=?1 ORDER BY recorded_seq, run_id, ordinal"
            ),
            params![proposal_key],
            intake_candidate_from_row,
        )
    }

    fn intake_candidates_for_command(
        &self,
        command_id: &CommandId,
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        self.query_all(
            &format!(
                "SELECT {INTAKE_CANDIDATE_COLS} FROM intake_candidates \
                 WHERE command_id=?1 ORDER BY recorded_seq, run_id, ordinal"
            ),
            params![command_id.0],
            intake_candidate_from_row,
        )
    }

    fn intake_candidates_by_status(
        &self,
        statuses: &[IntakeCandidateStatus],
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        if statuses.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = statuses.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT {INTAKE_CANDIDATE_COLS} FROM intake_candidates \
             WHERE status IN ({placeholders}) ORDER BY recorded_seq, run_id, ordinal"
        );
        let tags: Vec<String> = statuses.iter().map(tag).collect();
        self.query_all(
            &sql,
            rusqlite::params_from_iter(tags.iter()),
            intake_candidate_from_row,
        )
    }

    fn intake_settings(&self) -> Result<Option<IntakeSettingsRecord>, StoreError> {
        self.query_opt(
            "SELECT settings_revision, pending_queue_limit, recorded_seq \
             FROM intake_settings WHERE singleton=1",
            [],
            |row| {
                Ok(IntakeSettingsRecord {
                    settings_revision: row.get(0)?,
                    pending_queue_limit: row.get::<_, i64>(1)? as u32,
                    recorded_seq: row.get(2)?,
                })
            },
        )
    }

    fn pending_queue_count(&self) -> Result<u64, StoreError> {
        // The pending queue is the set of distinct Works whose active
        // (nonterminal) Execution is `queued`; executing states and
        // `paused` hold no position. At most one nonterminal Execution
        // exists per Work, so the DISTINCT guard is belt-and-braces
        // over the documented semantics.
        let n: i64 = self
            .tx
            .query_row(
                "SELECT COUNT(DISTINCT work_id) FROM executions \
                 WHERE state='queued'",
                [],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        Ok(n as u64)
    }

    fn intake_source_owners(
        &self,
        issues: &[workloop_core::identity::IssueRef],
    ) -> Result<Vec<IntakeSourceOwner>, StoreError> {
        if issues.is_empty() {
            return Ok(Vec::new());
        }
        // Immutable membership (work_issue_refs), not live claims: a
        // paused Work holds no claim yet still owns its issues for
        // exclusion purposes. The active Execution's state decides
        // whether the owner is live for the selector's scope —
        // Every non-terminal state: `ready`, `waiting`, `stopping`,
        // and `uncertain` own their issues exactly like `queued`,
        // `running`, and `paused` — only the three terminal states
        // release them.
        // The match is on canonical identity, not stored key bytes:
        // membership rows written before host canonicalization carry
        // the raw endpoint spelling. The candidate set is bounded by
        // the preflight scope and the owner set by live Works, so the
        // filter runs in memory over the joined rows.
        let wanted: std::collections::BTreeSet<workloop_core::identity::IssueRef> =
            issues.iter().map(canonical_issue).collect();
        let owners = self.query_all(
            "SELECT wir.issue, wir.work_id, e.state \
             FROM work_issue_refs wir \
             JOIN executions e ON e.work_id = wir.work_id \
             WHERE e.state NOT IN ('succeeded','failed','cancelled') \
             ORDER BY wir.issue_key, wir.work_id",
            [],
            |row| {
                let issue: workloop_core::identity::IssueRef = de_row(&row.get::<_, String>(0)?)?;
                Ok(IntakeSourceOwner {
                    issue: canonical_issue(&issue),
                    work_id: WorkId(row.get::<_, String>(1)?),
                    execution_state: untag(&row.get::<_, String>(2)?)?,
                })
            },
        )?;
        Ok(owners
            .into_iter()
            .filter(|o| wanted.contains(&o.issue))
            .collect())
    }

    fn intake_owned_issues(&self) -> Result<Vec<workloop_core::identity::IssueRef>, StoreError> {
        // The unfiltered owner set: every issue whose immutable
        // membership belongs to a Work holding a non-terminal
        // Execution — the same live-owner rule `intake_source_owners`
        // applies, minus the candidate filter.
        // Dedup is by scoped identity (`IssueRef` ordering ignores
        // `display_number`): two Works may record the same issue under
        // different display numbers, and exclusions must see each
        // identity once. The stored `issue` document's display number
        // is kept — the protocol's exclusion rule also matches a
        // non-null display number within the same repository — but a
        // zero is normalized away because the wire requires a display
        // number to be positive or absent.
        let rows: Vec<workloop_core::identity::IssueRef> = self.query_all(
            "SELECT DISTINCT wir.issue FROM work_issue_refs wir \
             JOIN executions e ON e.work_id = wir.work_id \
             WHERE e.state NOT IN ('succeeded','failed','cancelled') \
             ORDER BY wir.issue_key, wir.issue",
            [],
            |row| {
                let mut issue: workloop_core::identity::IssueRef =
                    de_row(&row.get::<_, String>(0)?)?;
                // Membership written before host canonicalization keeps
                // the raw endpoint spelling; consumers compare against
                // canonical request repositories, so the read returns
                // the canonical identity.
                issue = canonical_issue(&issue);
                if issue.display_number == Some(0) {
                    issue.display_number = None;
                }
                Ok(issue)
            },
        )?;
        Ok(rows
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect())
    }

    fn commands(&self) -> Result<Vec<CommandRecord>, StoreError> {
        self.query_all(
            "SELECT command_id, canonical_payload, decision, seq \
             FROM commands ORDER BY seq, command_id",
            [],
            |row| {
                let (kind, work_id, execution_id) = command_target(&row.get::<_, Vec<u8>>(1)?);
                let decision: String = row.get(2)?;
                // An undecodable decision can never prove acceptance:
                // it reads as not-accepted so a census never treats an
                // unreadable record as a recorded release. The check
                // decodes the full CommandDecision — a bare
                // `{"status":"accepted"}` envelope is not a decision.
                let parsed = serde_json::from_str::<CommandDecision>(&decision).ok();
                Ok(CommandRecord {
                    command_id: CommandId(row.get::<_, String>(0)?),
                    kind,
                    work_id,
                    execution_id,
                    accepted: parsed
                        .as_ref()
                        .is_some_and(|d| matches!(d, CommandDecision::Accepted { .. })),
                    committed_at: parsed.as_ref().map(CommandDecision::committed_at),
                    seq: row.get(3)?,
                })
            },
        )
    }
}

const INTAKE_RUN_COLS: &str = "run_id, trigger, selector_id, selector_version, \
    policy_revision, settings_revision, state, detail_code, request_payload, \
    request_digest, owner_pid, owner_started_at, owner_nonce, \
    created_unix_seconds, finished_unix_seconds, recorded_seq";

const INTAKE_CANDIDATE_COLS: &str = "run_id, ordinal, proposal_key, replay_key, \
    payload, payload_digest, status, status_reason, command_id, work_id, \
    committed_seq, recorded_seq";

fn intake_run_from_row(row: &rusqlite::Row<'_>) -> Result<IntakeRun, rusqlite::Error> {
    Ok(IntakeRun {
        run_id: row.get(0)?,
        trigger: untag(&row.get::<_, String>(1)?)?,
        selector_id: AdapterId::trusted(row.get::<_, String>(2)?),
        selector_version: row.get::<_, u32>(3)?,
        policy_revision: row.get::<_, i64>(4)? as u64,
        settings_revision: row.get(5)?,
        state: untag(&row.get::<_, String>(6)?)?,
        detail_code: row.get(7)?,
        request_payload: row.get(8)?,
        request_digest: row.get(9)?,
        owner_pid: row.get(10)?,
        owner_started_at: row.get(11)?,
        owner_nonce: row.get(12)?,
        created_unix_seconds: row.get(13)?,
        finished_unix_seconds: row.get(14)?,
        recorded_seq: row.get(15)?,
    })
}

/// The exclusive upper bound for a `BINARY` range scan over every key
/// starting with `prefix`. The last ASCII byte below `0x7f` is
/// incremented so `prefix <= key < upper` selects exactly the keys
/// sharing the prefix within the index order. An empty or non-ASCII
/// prefix has no such bound and returns `None`.
fn prefix_upper_bound(prefix: &str) -> Option<String> {
    if prefix.is_empty() || !prefix.is_ascii() {
        return None;
    }
    let mut bytes = prefix.as_bytes().to_vec();
    while let Some(last) = bytes.pop() {
        if last < 0x7f {
            bytes.push(last + 1);
            return String::from_utf8(bytes).ok();
        }
    }
    None
}

fn intake_candidate_from_row(row: &rusqlite::Row<'_>) -> Result<IntakeCandidate, rusqlite::Error> {
    Ok(IntakeCandidate {
        run_id: row.get(0)?,
        ordinal: row.get::<_, u32>(1)?,
        proposal_key: row.get(2)?,
        replay_key: row.get(3)?,
        payload: row.get(4)?,
        payload_digest: row.get(5)?,
        status: untag(&row.get::<_, String>(6)?)?,
        status_reason: row.get(7)?,
        command_id: row.get::<_, Option<String>>(8)?.map(CommandId),
        work_id: row.get::<_, Option<String>>(9)?.map(WorkId),
        committed_seq: row.get(10)?,
        recorded_seq: row.get(11)?,
    })
}

/// Reduce a stored canonical command payload to the census fields: the
/// Command kind tag, the Work target, and the Execution target
/// (`execution_id` for resume/cancel, `expected_execution_id` for
/// retry). An undecodable payload yields a `None` kind — the caller
/// surfaces it as an unreadable record rather than dropping it.
fn command_target(payload: &[u8]) -> (Option<String>, Option<WorkId>, Option<ExecutionId>) {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return (None, None, None);
    };
    let Some(body) = v.get("body") else {
        return (None, None, None);
    };
    let Some(kind) = body.get("kind").and_then(|k| k.as_str()) else {
        return (None, None, None);
    };
    let work_id = body
        .get("work_id")
        .and_then(|w| w.as_str())
        .map(|s| WorkId(s.to_string()));
    let execution_id = body
        .get("execution_id")
        .or_else(|| body.get("expected_execution_id"))
        .and_then(|e| e.as_str())
        .map(|s| ExecutionId(s.to_string()));
    (Some(kind.to_string()), work_id, execution_id)
}

impl TxView for Tx<'_> {
    fn alloc_seq(&mut self) -> Result<EventSequence, StoreError> {
        self.exec(
            "INSERT INTO event_log (kind, payload) VALUES ('tick', '{}')",
            [],
        )?;
        Ok(self.tx.last_insert_rowid())
    }

    fn next_counter(&mut self, name: &str) -> Result<i64, StoreError> {
        self.exec(
            "INSERT INTO id_counters (prefix, next) VALUES (?1, 1) \
             ON CONFLICT(prefix) DO UPDATE SET next = next + 1",
            params![name],
        )?;
        self.tx
            .query_row(
                "SELECT next FROM id_counters WHERE prefix=?1",
                params![name],
                |r| r.get(0),
            )
            .map_err(map_err)
    }

    fn write_merge_check_services(
        &mut self,
        work_id: &WorkId,
        services: &[MergeCheckService],
    ) -> Result<(), StoreError> {
        self.exec(
            "UPDATE work_usage SET merge_check_services=?2 WHERE work_id=?1",
            params![work_id.0, json(&services.to_vec())?],
        )?;
        Ok(())
    }

    fn write_review_repository_service(
        &mut self,
        repository: &RepositoryRef,
        recorded_seq: EventSequence,
    ) -> Result<(), StoreError> {
        self.exec(
            "INSERT INTO review_repository_service (repository, recorded_seq) \
             VALUES (?1, ?2) ON CONFLICT (repository) \
             DO UPDATE SET recorded_seq=?2",
            params![repository.to_string(), recorded_seq],
        )?;
        Ok(())
    }

    fn write_review_coverage(
        &mut self,
        record: &workloop_core::coverage::ReviewCoverage,
    ) -> Result<(), StoreError> {
        self.exec(
            "INSERT INTO review_coverage (repository, change_request, \"change\", \
             head, class, decision, work_id, arm_id, observed_unix_seconds, \
             recorded_seq) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) \
             ON CONFLICT (repository, change_request, head) DO UPDATE SET \
             \"change\"=?3, class=?5, decision=?6, work_id=?7, arm_id=?8, \
             observed_unix_seconds=?9, recorded_seq=?10",
            params![
                record.repository.to_string(),
                record.change.change_request.as_str(),
                json(&record.change)?,
                record.head.object,
                tag(&record.class),
                record.decision,
                record.work_id.as_ref().map(|w| w.0.clone()),
                record.arm_id,
                record.observed_unix_seconds,
                record.recorded_seq,
            ],
        )?;
        Ok(())
    }

    fn alloc_id(&mut self, prefix: &str) -> Result<String, StoreError> {
        self.exec(
            "INSERT INTO id_counters (prefix, next) VALUES (?1, 1) \
             ON CONFLICT(prefix) DO UPDATE SET next = next + 1",
            params![prefix],
        )?;
        let n: i64 = self
            .tx
            .query_row(
                "SELECT next FROM id_counters WHERE prefix=?1",
                params![prefix],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        Ok(format!("{prefix}-{n}"))
    }

    fn begin_attempt(&mut self) -> Result<(), StoreError> {
        self.exec("SAVEPOINT attempt", [])?;
        Ok(())
    }

    fn revert_attempt(&mut self) -> Result<(), StoreError> {
        self.exec("ROLLBACK TO SAVEPOINT attempt", [])?;
        self.exec("RELEASE SAVEPOINT attempt", [])?;
        Ok(())
    }

    fn commit_attempt(&mut self) -> Result<(), StoreError> {
        self.exec("RELEASE SAVEPOINT attempt", [])?;
        Ok(())
    }

    fn apply(&mut self, effect: &Effect) -> Result<(), StoreError> {
        // Every applied effect is an event: the log is the audit trail.
        // `release_slot` is the exception — `release_slot()` records it
        // exactly when a held row is freed, so an applied release that
        // frees nothing (or one the terminal-bound store release already
        // performed this commit) never mints a second or phantom record.
        if !matches!(effect, Effect::ReleaseSlot { .. }) {
            self.exec(
                "INSERT INTO event_log (kind, payload) VALUES (?1, ?2)",
                params!["effect", json(effect)?],
            )?;
        }
        match effect {
            Effect::InsertWork {
                work,
                spec,
                issue_refs,
                claims,
                usage,
            } => {
                self.exec(
                    "INSERT INTO works (id, version, binding, spec, \
                     approved_spec, source_gate, policy, created_seq, provenance, \
                     change_binding) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![
                        work.id.0,
                        work.version as i64,
                        json(&work.binding)?,
                        work.spec as i64,
                        work.approved_spec as i64,
                        tag(&work.source_gate),
                        json(&work.policy)?,
                        work.created_seq,
                        tag(&work.provenance),
                        opt_json(&work.change_binding)?,
                    ],
                )?;
                insert_spec(self, spec)?;
                for r in issue_refs {
                    self.exec(
                        "INSERT INTO work_issue_refs (work_id, issue_key, issue) \
                         VALUES (?1,?2,?3)",
                        params![r.work_id.0, issue_key(&r.issue), json(&r.issue)?],
                    )?;
                }
                insert_claims(self, &work.id, claims)?;
                self.exec(
                    "INSERT INTO work_usage (work_id, fix_invocations_used, \
                     transport_retries_used, equivalent_failure_streak, \
                     equivalent_signature, automatic_seconds_used, \
                     first_dispatch_unix_seconds, last_progress_unix_seconds, \
                     human_wait_seconds_total, last_progress_basis, \
                     merge_check_services) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                    params![
                        usage.work_id.0,
                        usage.fix_invocations_used,
                        usage.transport_retries_used,
                        usage.equivalent_failure_streak,
                        usage.equivalent_signature,
                        usage.automatic_seconds_used as i64,
                        usage.first_dispatch_unix_seconds,
                        usage.last_progress_unix_seconds,
                        usage.human_wait_seconds_total as i64,
                        usage.last_progress_basis.map(|b| b.as_str()),
                        json(&usage.merge_check_services)?,
                    ],
                )?;
            }
            Effect::UpdateWork { work, expected } => {
                update_work(self, work, *expected)?;
            }
            Effect::InsertSpec { spec } => {
                insert_spec(self, spec)?;
            }
            Effect::InsertExecution { execution } => {
                write_execution(self, execution)?;
            }
            Effect::UpdateExecution {
                execution,
                expected_state,
            } => {
                update_execution(self, execution, expected_state)?;
            }
            Effect::ClaimSlot { execution_id } => {
                let limit = self.slot_limit()?;
                let n = self.exec(
                    "UPDATE capacity_slots SET execution_id=?1 \
                     WHERE slot_id = (SELECT slot_id FROM capacity_slots \
                                      WHERE execution_id IS NULL AND slot_id < ?2 \
                                      LIMIT 1)",
                    params![execution_id.0, i64::from(limit)],
                )?;
                if n == 0 {
                    return Err(StoreError::NoFreeSlot);
                }
            }
            Effect::ReleaseSlot { execution_id } => {
                release_slot(self, execution_id)?;
            }
            Effect::InsertReservation { reservation } => {
                self.exec(
                    "INSERT INTO resource_reservations (resource_key, resource, \
                     holder, expires_at_unix_seconds) VALUES (?1,?2,?3,?4)",
                    params![
                        reservation.resource_key,
                        json(&reservation.resource)?,
                        json(&reservation.holder)?,
                        reservation.expires_at_unix_seconds,
                    ],
                )?;
            }
            Effect::DeleteReservations {
                resource_keys,
                holder,
            } => {
                let holder_json = json(holder)?;
                for key in resource_keys {
                    self.exec(
                        "DELETE FROM resource_reservations \
                         WHERE resource_key=?1 AND holder=?2",
                        params![key, holder_json],
                    )?;
                }
            }
            Effect::RenewReservation {
                resource_key,
                holder,
                expires_at_unix_seconds,
            } => {
                self.exec(
                    "UPDATE resource_reservations SET expires_at_unix_seconds=?1 \
                     WHERE resource_key=?2 AND holder=?3",
                    params![expires_at_unix_seconds, resource_key, json(holder)?],
                )?;
            }
            Effect::InsertRequest { request } => {
                self.exec(
                    "INSERT INTO invocation_requests (request_id, work_id, \
                     execution_id, role, spec_revision, payload, adapter_binding, \
                     placement_binding) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![
                        request.request_id,
                        request.work_id.0,
                        request.execution_id.0,
                        tag(&request.role),
                        request.spec_revision as i64,
                        json(&request.payload)?,
                        request.adapter_binding.as_ref().map(json).transpose()?,
                        request.placement.as_ref().map(json).transpose()?,
                    ],
                )?;
            }
            Effect::BindRequestAdapter {
                request_id,
                binding,
            } => {
                // First binding wins: a request already dispatched under
                // one adapter is never migrated to another.
                self.exec(
                    "UPDATE invocation_requests SET adapter_binding=?2 \
                     WHERE request_id=?1 AND adapter_binding IS NULL",
                    params![request_id, json(&binding)?],
                )?;
            }
            Effect::InsertInvocation { invocation } => {
                self.exec(
                    "INSERT INTO invocations (id, request_id, execution_id, role, \
                     state, process_identity, descendants, required_artifacts, \
                     evidence_refs) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![
                        invocation.id.0,
                        invocation.request_id,
                        invocation.execution_id.0,
                        tag(&invocation.role),
                        tag(&invocation.state),
                        invocation.process_identity.as_ref().map(json).transpose()?,
                        json(&invocation.descendants)?,
                        json(&invocation.required_artifacts)?,
                        json(&invocation.evidence_refs)?,
                    ],
                )?;
            }
            Effect::InsertWorkerRequestExport { export } => {
                self.exec(
                    "INSERT INTO worker_request_exports \
                     (invocation_id, request_id, profile_id, workspace_root, \
                      digest, state, process_identity) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        export.invocation_id.0,
                        export.request_id,
                        export.profile_id,
                        export.workspace_root,
                        export.digest,
                        tag(&export.state),
                        export.process_identity,
                    ],
                )?;
            }
            Effect::BindWorkerRequestExport {
                request_id,
                process_identity,
            } => {
                let n = self.exec(
                    "UPDATE worker_request_exports \
                     SET state='bound', process_identity=?2 \
                     WHERE request_id=?1 AND state='exported'",
                    params![request_id, process_identity],
                )?;
                if n == 0 {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "worker request export {request_id} is absent or already bound"
                        ),
                    });
                }
            }
            Effect::InsertWorkerRequestBody { body } => {
                // The primary key makes a second insert conflict; the
                // effect resolves it rather than failing the
                // transaction — identical bytes are a replay, different
                // bytes mean the store is asked to replace a body an
                // already-launched worker may hold, which is refused
                // here rather than by the schema alone.
                if !body.verifies() {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "worker request body {} failed integrity verification",
                            body.request_id
                        ),
                    });
                }
                let existing: Option<(Vec<u8>, String, String)> = self.query_opt(
                    "SELECT canonical_body, format_version, body_digest \
                         FROM worker_request_bodies WHERE request_id=?1",
                    params![body.request_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                match existing {
                    Some((bytes, version, digest))
                        if bytes == body.canonical_body
                            && version == body.format_version
                            && digest == body.body_digest => {}
                    Some(..) => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "worker request body {} already recorded with different content",
                                body.request_id
                            ),
                        });
                    }
                    None => {
                        self.exec(
                            "INSERT INTO worker_request_bodies \
                             (request_id, format_version, canonical_body, body_digest) \
                             VALUES (?1,?2,?3,?4)",
                            params![
                                body.request_id,
                                body.format_version,
                                body.canonical_body,
                                body.body_digest
                            ],
                        )?;
                    }
                }
            }
            Effect::InsertAdoptedArtifact { artifact } => {
                // Same replay rule as the executor binding: the
                // primary key makes a second insert conflict and the
                // effect resolves it — identical content replays,
                // different content never silently rewrites the
                // recorded provenance of a bound adopted head.
                let existing: Option<(String, String, String, String, EventSequence)> = self
                    .query_opt(
                        "SELECT artifact_id, produced, base, manifest_digest, recorded_seq \
                         FROM adopted_artifacts WHERE artifact_id=?1",
                        params![artifact.artifact_id],
                        |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                            ))
                        },
                    )?;
                match existing {
                    Some((_, produced, base, manifest_digest, _))
                        if produced == artifact.produced
                            && base == artifact.base
                            && manifest_digest == artifact.manifest_digest => {}
                    Some(..) => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "adopted artifact {} already recorded with different content",
                                artifact.artifact_id
                            ),
                        });
                    }
                    None => {
                        self.exec(
                            "INSERT INTO adopted_artifacts \
                             (artifact_id, work_id, produced, base, manifest_digest, \
                              recorded_seq) \
                             VALUES (?1,?2,?3,?4,?5,?6)",
                            params![
                                artifact.artifact_id,
                                artifact.work_id.0,
                                artifact.produced,
                                artifact.base,
                                artifact.manifest_digest,
                                artifact.recorded_seq,
                            ],
                        )?;
                    }
                }
            }
            Effect::InsertExecutorBinding { binding } => {
                // Same replay rule as the Worker request body: the
                // primary key makes a second insert conflict and the
                // effect resolves it — identical content replays,
                // different content is the store's `conflicting_replay`
                // and never silently rebinds a request to another
                // endpoint, incarnation, or launch configuration.
                if !binding.verifies() {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor binding {} failed integrity verification",
                            binding.request_id
                        ),
                    });
                }
                let existing: Option<(Vec<u8>, String)> = self.query_opt(
                    "SELECT binding_body, binding_digest FROM executor_bindings \
                         WHERE request_id=?1",
                    params![binding.request_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                match existing {
                    Some((body, digest))
                        if body == binding.binding_body && digest == binding.binding_digest => {}
                    Some(..) => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "executor binding {} already recorded with different content",
                                binding.request_id
                            ),
                        });
                    }
                    None => {
                        self.exec(
                            "INSERT INTO executor_bindings \
                             (request_id, binding_body, binding_digest) \
                             VALUES (?1,?2,?3)",
                            params![
                                binding.request_id,
                                binding.binding_body,
                                binding.binding_digest
                            ],
                        )?;
                    }
                }
            }
            Effect::RecordExecutorCommand { operation } => {
                // Persist-before-send is enforced by construction: the
                // command's canonical bytes land in this table inside
                // the caller's transaction, before any endpoint
                // contact is possible. The row's embedded identity is
                // checked against the durable binding — a command
                // naming a foreign endpoint, a stale incarnation, or
                // a mismatched request is refused, never recorded.
                if !operation.verifies() {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor operation {}/{} failed integrity verification",
                            operation.request_id, operation.operation_id
                        ),
                    });
                }
                let binding_row: Option<(Vec<u8>, String)> = self.query_opt(
                    "SELECT binding_body, binding_digest FROM executor_bindings \
                         WHERE request_id=?1",
                    params![operation.request_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let Some((binding_body, binding_digest)) = binding_row else {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor operation {} names unbound request {}",
                            operation.operation_id, operation.request_id
                        ),
                    });
                };
                let binding = workloop_core::executor::ExecutorBinding {
                    request_id: operation.request_id.clone(),
                    binding_body,
                    binding_digest,
                };
                let fields = binding
                    .fields()
                    .map_err(|e| StoreError::ConstraintConflict {
                        detail: format!(
                            "executor binding {} is corrupt: {e}",
                            operation.request_id
                        ),
                    })?;
                let command =
                    workloop_core::executor::ExecutorCommandV1::parse(&operation.command_body)
                        .map_err(|e| StoreError::ConstraintConflict {
                            detail: format!(
                                "executor command {}/{} does not parse: {e}",
                                operation.request_id, operation.operation_id
                            ),
                        })?;
                let violations = command.binding_violations(&fields);
                if !violations.is_empty() {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor command {}/{} is foreign to the recorded binding: {}",
                            operation.request_id,
                            operation.operation_id,
                            violations.join(", ")
                        ),
                    });
                }
                let existing: Option<(Vec<u8>, String, String)> = self.query_opt(
                    "SELECT command_body, command_digest, operation_kind \
                         FROM executor_operations \
                         WHERE request_id=?1 AND operation_id=?2",
                    params![operation.request_id, operation.operation_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                match existing {
                    Some((body, digest, kind))
                        if body == operation.command_body
                            && digest == operation.command_digest
                            && kind == tag(&operation.operation_kind) => {}
                    Some(..) => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "conflicting_replay: executor operation {}/{} already \
                                 recorded with different content",
                                operation.request_id, operation.operation_id
                            ),
                        });
                    }
                    None => {
                        self.exec(
                            "INSERT INTO executor_operations \
                             (request_id, operation_id, operation_kind, command_digest, \
                              command_body) \
                             VALUES (?1,?2,?3,?4,?5)",
                            params![
                                operation.request_id,
                                operation.operation_id,
                                tag(&operation.operation_kind),
                                operation.command_digest,
                                operation.command_body
                            ],
                        )?;
                    }
                }
            }
            Effect::RecordExecutorReceipt {
                request_id,
                operation_id,
                receipt_body,
            } => {
                // A receipt attaches to its recorded command only: it
                // must parse as a complete v1 receipt and echo the
                // command's every identity field (contract §4). An
                // identical re-record replays; differing bytes are a
                // conflicting replay; a receipt for an unrecorded
                // operation is refused — the durable record never
                // holds an orphan receipt.
                type ReceiptRow = (Vec<u8>, Option<Vec<u8>>, Option<String>);
                let existing: Option<ReceiptRow> = self.query_opt(
                    "SELECT command_body, receipt_body, receipt_digest \
                         FROM executor_operations \
                         WHERE request_id=?1 AND operation_id=?2",
                    params![request_id, operation_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                let Some((command_body, receipt_stored, receipt_digest_stored)) = existing else {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor receipt for {request_id}/{operation_id} answers \
                             an unrecorded command"
                        ),
                    });
                };
                match (&receipt_stored, &receipt_digest_stored) {
                    (Some(stored), Some(_)) if stored == receipt_body => {
                        return Ok(());
                    }
                    (Some(_), _) => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "conflicting_replay: executor receipt for \
                                 {request_id}/{operation_id} already recorded \
                                 with different content"
                            ),
                        });
                    }
                    (None, Some(_)) => {
                        return Err(StoreError::Internal {
                            detail: format!(
                                "executor operation {request_id}/{operation_id} holds \
                                 a digest without a receipt body"
                            ),
                        });
                    }
                    (None, None) => {}
                }
                let command = workloop_core::executor::ExecutorCommandV1::parse(&command_body)
                    .map_err(|e| StoreError::Internal {
                        detail: format!(
                            "stored executor command {request_id}/{operation_id} \
                                 is corrupt: {e}"
                        ),
                    })?;
                let receipt = workloop_core::executor::verify_receipt(&command, receipt_body)
                    .map_err(|violations| StoreError::ConstraintConflict {
                        detail: format!(
                            "executor receipt for {request_id}/{operation_id} is \
                             foreign or malformed: {}",
                            violations.join(", ")
                        ),
                    })?;
                self.exec(
                    "UPDATE executor_operations SET receipt_body=?3, receipt_digest=?4 \
                         WHERE request_id=?1 AND operation_id=?2",
                    params![
                        request_id,
                        operation_id,
                        receipt_body,
                        receipt.receipt_digest
                    ],
                )?;
            }
            Effect::UpsertExecutorCollection {
                collection,
                expected_seq,
            } => {
                // One bound request admits one collection identity
                // (contract §6): a row naming a different collection,
                // invocation, or digest is a conflict — never an
                // overwrite. State moves are monotonic, and
                // `expected_seq` is the compare-and-set cursor so a
                // concurrent collector's commit lands as a conflict
                // instead of regressing the row it read.
                if !collection.verifies() {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor collection {} failed integrity verification",
                            collection.request_id
                        ),
                    });
                }
                let bound: Option<i64> = self.query_opt(
                    "SELECT 1 FROM executor_bindings WHERE request_id=?1",
                    params![collection.request_id],
                    |row| row.get(0),
                )?;
                if bound.is_none() {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor collection {} names unbound request {}",
                            collection.collection_id, collection.request_id
                        ),
                    });
                }
                let existing: Option<(String, String, String, String, i64)> = self.query_opt(
                    "SELECT invocation_id, collection_id, collection_digest, state, \
                     recorded_seq FROM executor_collections WHERE request_id=?1",
                    params![collection.request_id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )?;
                match existing {
                    Some((invocation_id, collection_id, collection_digest, _state, _))
                        if invocation_id != collection.invocation_id
                            || collection_id != collection.collection_id
                            || collection_digest != collection.collection_digest =>
                    {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "executor collection for {} already recorded under \
                                 a different identity or digest",
                                collection.request_id
                            ),
                        });
                    }
                    Some((_, _, _, state, _)) => {
                        let from: workloop_core::executor::ExecutorCollectionState = untag(&state)
                            .map_err(|e| StoreError::Internal {
                                detail: format!(
                                    "executor collection {} holds an unreadable state: {e}",
                                    collection.request_id
                                ),
                            })?;
                        if !workloop_core::executor::ExecutorCollection::transition_permitted(
                            from,
                            collection.state,
                        ) {
                            return Err(StoreError::ConstraintConflict {
                                detail: format!(
                                    "executor collection {} cannot move \
                                     {state} → {}",
                                    collection.request_id,
                                    tag(&collection.state)
                                ),
                            });
                        }
                    }
                    None if *expected_seq != 0 => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "executor collection {} was believed recorded at \
                                 seq {} but is absent",
                                collection.request_id, expected_seq
                            ),
                        });
                    }
                    None => {}
                }
                let n = self.exec(
                    "INSERT INTO executor_collections \
                     (request_id, invocation_id, collection_id, collection_digest, \
                      collection_body, body_digest, state, invalid_reason, recorded_seq) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) \
                     ON CONFLICT(request_id) DO UPDATE SET collection_body=?5, \
                     body_digest=?6, state=?7, invalid_reason=?8, recorded_seq=?9 \
                     WHERE executor_collections.recorded_seq=?10",
                    params![
                        collection.request_id,
                        collection.invocation_id,
                        collection.collection_id,
                        collection.collection_digest,
                        collection.collection_body,
                        collection.body_digest,
                        tag(&collection.state),
                        collection.invalid_reason,
                        collection.recorded_seq,
                        expected_seq,
                    ],
                )?;
                if n == 0 {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor collection {} advanced concurrently",
                            collection.request_id
                        ),
                    });
                }
            }
            Effect::UpsertExecutorReconcile {
                cursor,
                expected_seq,
            } => {
                let bound: Option<i64> = self.query_opt(
                    "SELECT 1 FROM executor_bindings WHERE request_id=?1",
                    params![cursor.request_id],
                    |row| row.get(0),
                )?;
                if bound.is_none() {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor reconcile cursor names unbound request {}",
                            cursor.request_id
                        ),
                    });
                }
                // The expectation is checked before the write: an
                // insert claims absence (expected_seq == 0), an
                // update names the seq it read — a mismatched
                // expectation conflicts instead of silently losing a
                // newer fault count.
                let existing_seq: Option<i64> = self.query_opt(
                    "SELECT updated_seq FROM executor_reconcile WHERE request_id=?1",
                    params![cursor.request_id],
                    |row| row.get(0),
                )?;
                match existing_seq {
                    None if *expected_seq != 0 => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "executor reconcile cursor {} was believed recorded at \
                                 seq {} but is absent",
                                cursor.request_id, expected_seq
                            ),
                        });
                    }
                    Some(seq) if seq != *expected_seq => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "executor reconcile cursor {} advanced concurrently",
                                cursor.request_id
                            ),
                        });
                    }
                    _ => {}
                }
                let n = self.exec(
                    "INSERT INTO executor_reconcile \
                     (request_id, consecutive_faults, fenced_class, \
                      next_attempt_unix_ms, updated_seq) \
                     VALUES (?1,?2,?3,?4,?5) \
                     ON CONFLICT(request_id) DO UPDATE SET \
                     consecutive_faults=?2, fenced_class=?3, \
                     next_attempt_unix_ms=?4, updated_seq=?5 \
                     WHERE executor_reconcile.updated_seq=?6",
                    params![
                        cursor.request_id,
                        cursor.consecutive_faults,
                        cursor.fenced_class,
                        cursor.next_attempt_unix_ms,
                        cursor.updated_seq,
                        expected_seq,
                    ],
                )?;
                if n == 0 {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "executor reconcile cursor {} advanced concurrently",
                            cursor.request_id
                        ),
                    });
                }
            }
            Effect::UpsertVerificationRun { run, expected_seq } => {
                let bound: Option<i64> = self.query_opt(
                    "SELECT 1 FROM artifact_handoffs WHERE artifact_id=?1",
                    params![run.artifact_id],
                    |row| row.get(0),
                )?;
                if bound.is_none() {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "verification run {} names un-handed-off artifact {}",
                            run.verification_id, run.artifact_id
                        ),
                    });
                }
                // Phase moves are monotonic forward along the closed
                // vocabulary: the write gate refuses a phase outside it,
                // a regression, or a move off a terminal
                // (`acknowledged`/`refused`/`lost`) row.
                if !workloop_core::executor::VERIFICATION_RUN_PHASES.contains(&run.phase.as_str()) {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "verification run {} carries unknown phase {:?}",
                            run.verification_id, run.phase
                        ),
                    });
                }
                let existing: Option<(String, i64, i64)> = self.query_opt(
                    "SELECT phase, stop_intent, updated_seq FROM verification_runs \
                     WHERE verification_id=?1",
                    params![run.verification_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                match existing {
                    None if *expected_seq != 0 => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "verification run {} was believed recorded at \
                                 seq {} but is absent",
                                run.verification_id, expected_seq
                            ),
                        });
                    }
                    Some((_, _, seq)) if seq != *expected_seq => {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "verification run {} advanced concurrently",
                                run.verification_id
                            ),
                        });
                    }
                    Some((old_phase, old_stop, _)) => {
                        let ordinal = |p: &str| {
                            workloop_core::executor::VERIFICATION_RUN_PHASES
                                .iter()
                                .position(|v| *v == p)
                                .unwrap_or(usize::MAX)
                        };
                        let terminal = |p: &str| matches!(p, "acknowledged" | "refused" | "lost");
                        if terminal(&old_phase)
                            || ordinal(&run.phase) < ordinal(&old_phase)
                            || (old_stop != 0 && !run.stop_intent)
                        {
                            return Err(StoreError::ConstraintConflict {
                                detail: format!(
                                    "verification run {} regressed from {old_phase} to {}",
                                    run.verification_id, run.phase
                                ),
                            });
                        }
                    }
                    _ => {}
                }
                let n = self.exec(
                    "INSERT INTO verification_runs \
                     (verification_id, artifact_id, endpoint_id, \
                      bound_incarnation_id, endpoint_identity_digest, protocol_version, \
                      capabilities_digest, launch_config_digest, request_digest, \
                      deadline_unix_seconds, phase, stop_intent, collection_body, \
                      collection_digest, detail, updated_seq) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16) \
                     ON CONFLICT(verification_id) DO UPDATE SET \
                     artifact_id=?2, endpoint_id=?3, bound_incarnation_id=?4, \
                     endpoint_identity_digest=?5, protocol_version=?6, \
                     capabilities_digest=?7, launch_config_digest=?8, request_digest=?9, \
                     deadline_unix_seconds=?10, phase=?11, stop_intent=?12, \
                     collection_body=?13, collection_digest=?14, detail=?15, \
                     updated_seq=?16 \
                     WHERE verification_runs.updated_seq=?17",
                    params![
                        run.verification_id,
                        run.artifact_id,
                        run.endpoint_id,
                        run.bound_incarnation_id,
                        run.endpoint_identity_digest,
                        run.protocol_version,
                        run.capabilities_digest,
                        run.launch_config_digest,
                        run.request_digest,
                        run.deadline_unix_seconds,
                        run.phase,
                        run.stop_intent as i64,
                        run.collection_body,
                        run.collection_digest,
                        run.detail,
                        run.updated_seq,
                        expected_seq,
                    ],
                )?;
                if n == 0 {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "verification run {} advanced concurrently",
                            run.verification_id
                        ),
                    });
                }
            }
            Effect::SetIntakeSettings {
                settings,
                expected_revision,
            } => {
                // The singleton row is compare-and-set on the
                // caller-observed revision: the first write requires an
                // explicit absent expectation (`None`), every later
                // write the exact revision it read. Anything else —
                // a stale reload snapshot, a missing row, a forged
                // expectation — conflicts instead of overwriting the
                // active limit (#213).
                let current: Option<String> = self
                    .tx
                    .query_row(
                        "SELECT settings_revision FROM intake_settings \
                         WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(map_err)?;
                let guard_ok = match (current.as_deref(), expected_revision.as_deref()) {
                    (None, None) => true,
                    (Some(c), Some(e)) => c == e,
                    _ => false,
                };
                if !guard_ok {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "intake settings revision guard failed: record is {}, \
                             caller expected {}",
                            current.as_deref().unwrap_or("<absent>"),
                            expected_revision.as_deref().unwrap_or("<absent>")
                        ),
                    });
                }
                self.exec(
                    "INSERT INTO intake_settings (singleton, settings_revision, \
                     pending_queue_limit, recorded_seq) \
                     VALUES (1, ?1, ?2, ?3) \
                     ON CONFLICT(singleton) DO UPDATE SET \
                     settings_revision=excluded.settings_revision, \
                     pending_queue_limit=excluded.pending_queue_limit, \
                     recorded_seq=excluded.recorded_seq",
                    params![
                        settings.settings_revision,
                        i64::from(settings.pending_queue_limit),
                        settings.recorded_seq,
                    ],
                )?;
            }
            Effect::UpsertChangeBinding {
                binding,
                expected_seq,
            } => {
                upsert_change_binding(self, binding, *expected_seq)?;
            }
            Effect::UpsertReviewArm { arm, expected_seq } => {
                upsert_review_arm(self, arm, *expected_seq)?;
            }
            Effect::InsertArmDecision { decision } => {
                self.exec(
                    "INSERT INTO review_arm_decisions \
                     (arm_id, seq, decision, reason, source) \
                     VALUES (?1,?2,?3,?4,?5)",
                    params![
                        decision.arm_id,
                        decision.seq,
                        decision.decision,
                        decision.reason,
                        tag(&decision.source),
                    ],
                )?;
            }
            Effect::UpdateInvocation {
                invocation,
                expected_state,
            } => {
                let n = self.exec(
                    "UPDATE invocations SET state=?2, process_identity=?3, \
                     descendants=?4, required_artifacts=?5, evidence_refs=?6 \
                     WHERE id=?1 AND state=?7",
                    params![
                        invocation.id.0,
                        tag(&invocation.state),
                        invocation.process_identity.as_ref().map(json).transpose()?,
                        json(&invocation.descendants)?,
                        json(&invocation.required_artifacts)?,
                        json(&invocation.evidence_refs)?,
                        tag(expected_state),
                    ],
                )?;
                if n == 0 {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "invocation {} no longer in state {:?}",
                            invocation.id.0, expected_state
                        ),
                    });
                }
            }
            Effect::InsertObservation { observation } => {
                let (scope, host, source, event_id) = match &observation.delivery {
                    Some(DeliveryId {
                        scope: DeliveryScope::Host { host },
                        source,
                        event_id,
                    }) => (
                        Some("host".to_string()),
                        Some(host.as_str().to_string()),
                        Some(source.clone()),
                        Some(event_id.clone()),
                    ),
                    Some(DeliveryId {
                        scope: DeliveryScope::Local,
                        source,
                        event_id,
                    }) => (
                        Some("local".to_string()),
                        // A NULL host key would dedupe nothing: SQLite
                        // treats NULLs as distinct in UNIQUE indexes, so
                        // every local redelivery would insert again.
                        Some(String::new()),
                        Some(source.clone()),
                        Some(event_id.clone()),
                    ),
                    None => (None, None, None, None),
                };
                self.exec(
                    "INSERT INTO observations (delivery_scope, delivery_host, \
                     delivery_source, delivery_event_id, subject_work_id, \
                     subject_execution_id, fact, observed_unix_seconds) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![
                        scope,
                        host,
                        source,
                        event_id,
                        observation.subject_work_id.as_ref().map(|w| w.0.clone()),
                        observation
                            .subject_execution_id
                            .as_ref()
                            .map(|e| e.0.clone()),
                        json(&observation.fact)?,
                        observation.observed_unix_seconds,
                    ],
                )?;
            }
            Effect::InsertStopIntent { intent } => {
                self.exec(
                    "INSERT INTO stop_intents (invocation_id, identities, \
                     recorded_seq) VALUES (?1,?2,?3)",
                    params![
                        intent.invocation_id.0,
                        json(&intent.identities)?,
                        intent.recorded_seq,
                    ],
                )?;
            }
            Effect::InsertHostActionIntent { intent } => {
                self.exec(
                    "INSERT INTO host_action_intents (action_id, work_id, host, \
                     repository, role, actor, action, payload_digest, status, \
                     authenticated_actor, effects, created_seq) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                    params![
                        intent.action_id,
                        intent.work_id.0,
                        intent.host.as_str(),
                        json(&intent.repository)?,
                        tag(&intent.role),
                        json(&intent.actor)?,
                        json(&intent.action)?,
                        intent.payload_digest,
                        json(&intent.status)?,
                        intent.authenticated_actor.as_ref().map(json).transpose()?,
                        json(&intent.effects)?,
                        intent.created_seq,
                    ],
                )?;
            }
            Effect::UpdateHostActionIntent {
                action_id,
                status,
                authenticated_actor,
                effects,
            } => {
                self.exec(
                    "UPDATE host_action_intents SET status=?2, \
                     authenticated_actor=?3, effects=?4 WHERE action_id=?1",
                    params![
                        action_id,
                        json(status)?,
                        authenticated_actor.as_ref().map(json).transpose()?,
                        json(effects)?,
                    ],
                )?;
                // A receipt is the intent's newest outcome: any
                // recorded hold is superseded on every settle path —
                // write drain, reconcile read, or manual record.
                self.exec(
                    "DELETE FROM outbox_holds WHERE action_id=?1",
                    params![action_id],
                )?;
            }
            Effect::InsertReviewRound { round, occurrences } => {
                self.exec(
                    "INSERT INTO review_rounds (id, work_id, target, source, \
                     source_revision, completeness, set_digest, generation, seq) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![
                        round.id,
                        round.work_id.0,
                        json(&round.target)?,
                        round.source,
                        round.source_revision,
                        round.completeness,
                        round.set_digest,
                        round.generation as i64,
                        round.seq,
                    ],
                )?;
                for o in occurrences {
                    self.exec(
                        "INSERT INTO finding_occurrences (id, round_id, \
                         source_key, content_digest, severity, position, \
                         thread_id, summary) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                        params![
                            o.id,
                            o.round_id,
                            o.source_key,
                            o.content_digest,
                            o.severity,
                            o.position,
                            o.thread_id,
                            o.summary,
                        ],
                    )?;
                }
            }
            Effect::InsertRoundJudgment { judgment } => {
                self.exec(
                    "INSERT INTO round_judgments (id, work_id, round_id, \
                     set_digest, decisions, actor_id, seq) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        judgment.id,
                        judgment.work_id.0,
                        judgment.round_id,
                        judgment.set_digest,
                        json(&judgment.decisions)?,
                        judgment.actor_id,
                        judgment.seq,
                    ],
                )?;
            }
            Effect::InsertIssueClaims { work_id, issues } => {
                insert_claims(self, work_id, issues)?;
            }
            Effect::ReleaseIssueClaims { work_id } => {
                self.exec(
                    "DELETE FROM issue_claims WHERE work_id=?1",
                    params![work_id.0],
                )?;
            }
            Effect::UpdateWorkUsage { usage } => {
                self.exec(
                    "UPDATE work_usage SET fix_invocations_used=?2, \
                     transport_retries_used=?3, equivalent_failure_streak=?4, \
                     equivalent_signature=?5, automatic_seconds_used=?6, \
                     first_dispatch_unix_seconds=?7, \
                     last_progress_unix_seconds=?8, \
                     human_wait_seconds_total=?9, last_progress_basis=?10, \
                     merge_check_services=?11 \
                     WHERE work_id=?1",
                    params![
                        usage.work_id.0,
                        usage.fix_invocations_used,
                        usage.transport_retries_used,
                        usage.equivalent_failure_streak,
                        usage.equivalent_signature,
                        usage.automatic_seconds_used as i64,
                        usage.first_dispatch_unix_seconds,
                        usage.last_progress_unix_seconds,
                        usage.human_wait_seconds_total as i64,
                        usage.last_progress_basis.map(|b| b.as_str()),
                        json(&usage.merge_check_services)?,
                    ],
                )?;
            }
            Effect::InsertRecoveryDecision { decision } => {
                self.exec(
                    "INSERT INTO recovery_decisions (id, work_id, execution_id, \
                     classification, signature, prerequisites, detail, \
                     usage_after, seq) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![
                        decision.id,
                        decision.work_id.0,
                        decision.execution_id.as_ref().map(|e| e.0.clone()),
                        decision.classification,
                        decision.signature,
                        json(&decision.prerequisites)?,
                        decision.detail,
                        json(&decision.usage_after)?,
                        decision.seq,
                    ],
                )?;
            }
            Effect::InsertRecoveryIntent { intent } => {
                self.exec(
                    "INSERT INTO recovery_intents (intent_id, work_id, \
                     execution_id, kind, due_at_unix_seconds, generation, \
                     evidence_basis, state, retirement_reason, \
                     retirement_generation, scheduled_seq) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                    params![
                        intent.intent_id,
                        intent.work_id.0,
                        intent.execution_id.as_ref().map(|e| e.0.clone()),
                        intent.kind,
                        intent.due_at_unix_seconds,
                        intent.generation as i64,
                        intent.evidence_basis,
                        tag(&intent.state),
                        intent.retirement_reason,
                        intent.retirement_generation.map(|g| g as i64),
                        intent.scheduled_seq,
                    ],
                )?;
            }
            Effect::UpdateRecoveryIntent {
                intent_id,
                state,
                retirement_reason,
                evidence_generation,
            } => {
                // Closed lifecycle with idempotent retirement: a repeat
                // of the recorded transition is a no-op, any other
                // transition is refused.
                let current: Option<(String, i64, String)> = self
                    .tx
                    .query_row(
                        "SELECT state, generation, work_id FROM recovery_intents \
                         WHERE intent_id=?1",
                        params![intent_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .map_err(map_err)?;
                let Some((current, intent_generation, work_id)) = current else {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!("recovery intent {intent_id} is absent"),
                    });
                };
                let target = tag(state);
                if current == target {
                    return Ok(());
                }
                if current != tag(&RecoveryIntentState::Pending) {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!("recovery intent {intent_id} is {current}, not pending"),
                    });
                }
                let retirement_generation = if matches!(state, RecoveryIntentState::Retired) {
                    let evidence = evidence_generation.ok_or_else(|| StoreError::Internal {
                        detail: format!(
                            "recovery intent {intent_id} retirement carries no evidence generation"
                        ),
                    })?;
                    // A decision made from evidence older than the
                    // intent's own scheduling generation, or older than
                    // the Work's current generation, is stale: it cannot
                    // retire an intent newer activity owns.
                    let work_generation: Option<i64> = self
                        .tx
                        .query_row(
                            "SELECT version FROM works WHERE id=?1",
                            params![work_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(map_err)?;
                    let required = work_generation
                        .map(|g| (g as u64).max(intent_generation as u64))
                        .unwrap_or(intent_generation as u64);
                    if evidence < required {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "recovery intent {intent_id} cannot be retired by evidence \
                                 generation {evidence} older than generation {required}"
                            ),
                        });
                    }
                    Some(evidence as i64)
                } else {
                    None
                };
                self.exec(
                    "UPDATE recovery_intents SET state=?2, retirement_reason=?3, \
                     retirement_generation=?4 WHERE intent_id=?1 AND state='pending'",
                    params![intent_id, target, retirement_reason, retirement_generation],
                )?;
            }
            Effect::InsertIntakeRun { run } => {
                // Runs are born `open` (invocation owned, adapter call
                // in flight) or `skipped` (recorded without a launch,
                // terminal at insert) — the only insert states the spec
                // table allows. Every other state is reached through
                // the guarded UpdateIntakeRun transition.
                if !matches!(run.state, IntakeRunState::Open | IntakeRunState::Skipped) {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "intake run {} cannot be inserted in state {}",
                            run.run_id,
                            tag(&run.state)
                        ),
                    });
                }
                // Field invariants match the state table: a live run
                // keeps `detail_code`/`finished_unix_seconds` NULL; a
                // terminal insert (`skipped`) records both its bounded
                // diagnostic and its finish time.
                match run.state {
                    IntakeRunState::Open
                        if run.detail_code.is_some() || run.finished_unix_seconds.is_some() =>
                    {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "live intake run {} must keep detail_code and finished_unix_seconds NULL",
                                run.run_id
                            ),
                        });
                    }
                    IntakeRunState::Skipped
                        if run.detail_code.is_none() || run.finished_unix_seconds.is_none() =>
                    {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "terminal intake run {} must record detail_code and finished_unix_seconds",
                                run.run_id
                            ),
                        });
                    }
                    _ => {}
                }
                // Single-active backstop: the intake lease is the real
                // mutex, but a second live run must conflict even if a
                // caller bypassed it — the partial unique index makes
                // the same guarantee structural. Terminal records
                // (`skipped`, `failed`, …) never occupy the active slot
                // and stay recordable while another run is live.
                if matches!(run.state, IntakeRunState::Open | IntakeRunState::Admitting) {
                    let active: i64 = self
                        .tx
                        .query_row(
                            "SELECT COUNT(*) FROM intake_runs \
                             WHERE state IN ('open', 'admitting')",
                            [],
                            |r| r.get(0),
                        )
                        .map_err(map_err)?;
                    if active > 0 {
                        return Err(StoreError::ConstraintConflict {
                            detail: "an intake run is already active".into(),
                        });
                    }
                }
                self.exec(
                    "INSERT INTO intake_runs (run_id, trigger, selector_id, \
                     selector_version, policy_revision, settings_revision, \
                     state, detail_code, request_payload, request_digest, \
                     owner_pid, owner_started_at, owner_nonce, \
                     created_unix_seconds, finished_unix_seconds, \
                     recorded_seq) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
                    params![
                        run.run_id,
                        tag(&run.trigger),
                        run.selector_id.as_str(),
                        i64::from(run.selector_version),
                        run.policy_revision as i64,
                        run.settings_revision,
                        tag(&run.state),
                        run.detail_code,
                        run.request_payload,
                        run.request_digest,
                        run.owner_pid,
                        run.owner_started_at,
                        run.owner_nonce,
                        run.created_unix_seconds,
                        run.finished_unix_seconds,
                        run.recorded_seq,
                    ],
                )?;
            }
            Effect::AdmitIntakeBatch { run_id, candidates } => {
                // Commit boundary B1 in one apply: the validated batch
                // and the run's `open` → `admitting` transition commit
                // together, so a crash can never leave candidates
                // without their run state, an `open` run holding
                // candidates, or `admitting` with a partial batch
                // (`docs/intake-identity-storage.md`).
                let run_state: Option<String> = self
                    .tx
                    .query_row(
                        "SELECT state FROM intake_runs WHERE run_id=?1",
                        params![run_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(map_err)?;
                let Some(state_tag) = run_state else {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!("intake run {run_id} is absent"),
                    });
                };
                let state: IntakeRunState = untag(&state_tag).map_err(map_err)?;
                if state != IntakeRunState::Open {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!("intake run {run_id} is {}, not open", tag(&state)),
                    });
                }
                for c in candidates {
                    // A validated batch is persisted all-`pending` with
                    // no decision links; every other status and every
                    // link is reached through the guarded
                    // UpdateIntakeCandidate transition after its submit
                    // resolves.
                    if c.run_id != run_id.as_str() {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "intake candidate ordinal {} belongs to run {}, not {run_id}",
                                c.ordinal, c.run_id
                            ),
                        });
                    }
                    if c.status != IntakeCandidateStatus::Pending
                        || c.command_id.is_some()
                        || c.work_id.is_some()
                        || c.committed_seq.is_some()
                    {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "intake candidate {}/{} must be pending with no decision links",
                                c.run_id, c.ordinal
                            ),
                        });
                    }
                    self.exec(
                        "INSERT INTO intake_candidates (run_id, ordinal, \
                         proposal_key, replay_key, payload, payload_digest, \
                         status, status_reason, command_id, work_id, \
                         committed_seq, recorded_seq) \
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                        params![
                            run_id,
                            i64::from(c.ordinal),
                            c.proposal_key,
                            c.replay_key,
                            c.payload,
                            c.payload_digest,
                            tag(&c.status),
                            c.status_reason,
                            c.command_id.as_ref().map(|id| id.0.clone()),
                            c.work_id.as_ref().map(|id| id.0.clone()),
                            c.committed_seq,
                            c.recorded_seq,
                        ],
                    )?;
                }
                self.exec(
                    "UPDATE intake_runs SET state='admitting' \
                     WHERE run_id=?1 AND state='open'",
                    params![run_id],
                )?;
            }
            Effect::UpdateIntakeRun {
                run_id,
                state,
                detail_code,
                finished_unix_seconds,
                expected_state,
            } => {
                // Closed lifecycle plus an expected-state guard: the
                // store enforces both so a coordinator bug cannot
                // regress a terminal run or skip the admitting phase.
                // `docs/intake-identity-storage.md` is the table.
                let current: Option<String> = self
                    .tx
                    .query_row(
                        "SELECT state FROM intake_runs WHERE run_id=?1",
                        params![run_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(map_err)?;
                let Some(current) = current else {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!("intake run {run_id} is absent"),
                    });
                };
                let current_state: IntakeRunState = untag(&current).map_err(map_err)?;
                if current_state != *expected_state {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!("intake run {run_id} is {current}, not the expected state"),
                    });
                }
                let legal = matches!(
                    (current_state, *state),
                    (IntakeRunState::Open, IntakeRunState::Admitting)
                        | (IntakeRunState::Open, IntakeRunState::Failed)
                        | (IntakeRunState::Open, IntakeRunState::Interrupted)
                        | (IntakeRunState::Admitting, IntakeRunState::Completed)
                        | (IntakeRunState::Admitting, IntakeRunState::Interrupted)
                );
                if !legal {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "intake run {run_id} cannot move {current} -> {}",
                            tag(state)
                        ),
                    });
                }
                // Field invariants match the state table: live runs
                // keep both columns NULL, every terminal transition
                // records a finish time, and only `failed`/`interrupted`
                // carry a failure diagnostic.
                let fields_ok = match state {
                    IntakeRunState::Open | IntakeRunState::Admitting => {
                        detail_code.is_none() && finished_unix_seconds.is_none()
                    }
                    IntakeRunState::Completed => {
                        detail_code.is_none() && finished_unix_seconds.is_some()
                    }
                    IntakeRunState::Failed | IntakeRunState::Interrupted => {
                        detail_code.is_some() && finished_unix_seconds.is_some()
                    }
                    IntakeRunState::Skipped => false,
                };
                if !fields_ok {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "intake run {run_id} transition to {} carries an inconsistent detail/finish field set",
                            tag(state)
                        ),
                    });
                }
                // `completed` means every candidate reached a resolved
                // terminal status; a coordinator that still holds a
                // `pending`/`unknown` candidate must close the run
                // `interrupted` instead. An `interrupted` candidate is
                // terminal but unresolved: recovery never closes such a
                // run `completed`, so the store refuses it too.
                if *state == IntakeRunState::Completed {
                    let unresolved: i64 = self
                        .tx
                        .query_row(
                            "SELECT COUNT(*) FROM intake_candidates WHERE run_id=?1 \
                             AND status NOT IN ('accepted', 'replayed', 'rejected', \
                             'capacity_deferred')",
                            params![run_id],
                            |r| r.get(0),
                        )
                        .map_err(map_err)?;
                    if unresolved > 0 {
                        return Err(StoreError::ConstraintConflict {
                            detail: format!(
                                "intake run {run_id} cannot complete with {unresolved} unresolved or interrupted candidates"
                            ),
                        });
                    }
                }
                self.exec(
                    "UPDATE intake_runs SET state=?2, detail_code=?3, \
                     finished_unix_seconds=?4 \
                     WHERE run_id=?1 AND state=?5",
                    params![
                        run_id,
                        tag(state),
                        detail_code,
                        finished_unix_seconds,
                        tag(expected_state),
                    ],
                )?;
            }
            Effect::UpdateIntakeCandidate {
                candidate,
                expected_status,
            } => {
                // Identity fields are immutable: the UPDATE names only
                // the status and decision-link columns. The closed
                // transition table plus the expected-status guard mean
                // a stale or terminal writer conflicts instead of
                // regressing the row
                // (`docs/intake-identity-storage.md`).
                let current: Option<(String, String)> = self
                    .tx
                    .query_row(
                        "SELECT status, replay_key FROM intake_candidates \
                         WHERE run_id=?1 AND ordinal=?2",
                        params![candidate.run_id, i64::from(candidate.ordinal)],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(map_err)?;
                let Some((current, replay_key)) = current else {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "intake candidate {}/{} is absent",
                            candidate.run_id, candidate.ordinal
                        ),
                    });
                };
                let current_status: IntakeCandidateStatus = untag(&current).map_err(map_err)?;
                if current_status != *expected_status {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "intake candidate {}/{} is {current}, not the expected status",
                            candidate.run_id, candidate.ordinal
                        ),
                    });
                }
                use IntakeCandidateStatus as S;
                let legal = matches!(
                    (current_status, candidate.status),
                    (S::Pending, S::Accepted)
                        | (S::Pending, S::Replayed)
                        | (S::Pending, S::Rejected)
                        | (S::Pending, S::CapacityDeferred)
                        | (S::Pending, S::Unknown)
                        | (S::Pending, S::Interrupted)
                        | (S::Unknown, S::Accepted)
                        | (S::Unknown, S::Replayed)
                        | (S::Unknown, S::Rejected)
                        | (S::Unknown, S::Interrupted)
                );
                if !legal {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "intake candidate {}/{} cannot move {current} -> {}",
                            candidate.run_id,
                            candidate.ordinal,
                            tag(&candidate.status)
                        ),
                    });
                }
                // The spec's Links column is enforced, not just
                // documented: unresolved statuses keep every decision
                // link NULL (a deferred candidate must never look
                // decided), a rejection never creates Work, and the
                // decided statuses carry the command identity their
                // outcome came from. The linked ledger row itself must
                // agree: a status can never contradict the saved
                // decision it points at, and `committed_seq` is that
                // decision's `committed_at`, not an arbitrary value.
                // A replay must mirror the saved decision: when that
                // decision accepted and created a Work, the candidate
                // links the original Work; when it rejected, the
                // candidate links no Work. The linked ledger row is
                // the decision stored under *this candidate's* replay
                // key, not merely some command with the same shape — an
                // accepted decision from another proposal's key cannot
                // back this candidate.
                let saved_decision = match candidate.command_id.as_ref() {
                    Some(id) => self.command_decision_for_replay(id, &replay_key)?,
                    None => None,
                };
                let links_clear = candidate.command_id.is_none()
                    && candidate.work_id.is_none()
                    && candidate.committed_seq.is_none();
                let links_ok = match candidate.status {
                    IntakeCandidateStatus::Pending
                    | IntakeCandidateStatus::CapacityDeferred
                    | IntakeCandidateStatus::Unknown
                    | IntakeCandidateStatus::Interrupted => links_clear,
                    IntakeCandidateStatus::Rejected => match &saved_decision {
                        Some(CommandDecision::Rejected {
                            reason,
                            committed_at,
                            ..
                        }) => {
                            candidate.command_id.is_some()
                                && candidate.work_id.is_none()
                                && candidate.committed_seq == Some(*committed_at)
                                && candidate.status_reason.as_deref() == Some(tag(reason).as_str())
                        }
                        _ => false,
                    },
                    IntakeCandidateStatus::Accepted => match &saved_decision {
                        Some(CommandDecision::Accepted {
                            work_id,
                            committed_at,
                            ..
                        }) => {
                            candidate.command_id.is_some()
                                && work_id.is_some()
                                && candidate.work_id == *work_id
                                && candidate.committed_seq == Some(*committed_at)
                                && candidate.status_reason.is_none()
                        }
                        _ => false,
                    },
                    IntakeCandidateStatus::Replayed => match &saved_decision {
                        Some(CommandDecision::Accepted {
                            work_id,
                            committed_at,
                            ..
                        }) => {
                            candidate.command_id.is_some()
                                && work_id.is_some()
                                && candidate.work_id == *work_id
                                && candidate.committed_seq == Some(*committed_at)
                                && candidate.status_reason.is_none()
                        }
                        Some(CommandDecision::Rejected {
                            reason,
                            committed_at,
                            ..
                        }) => {
                            candidate.command_id.is_some()
                                && candidate.work_id.is_none()
                                && candidate.committed_seq == Some(*committed_at)
                                && candidate.status_reason.as_deref() == Some(tag(reason).as_str())
                        }
                        // An absent ledger row is refused here as well as
                        // by the command_id foreign key.
                        None => false,
                    },
                };
                if !links_ok {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "intake candidate {}/{} status {} carries an inconsistent decision-link set",
                            candidate.run_id,
                            candidate.ordinal,
                            tag(&candidate.status)
                        ),
                    });
                }
                // `replayed` reports the saved decision's outcome, so
                // the Work link is whatever that decision recorded:
                // an accepted decision that created Work must surface
                // the same `work_id` here — the link can never be
                // silently dropped — and a rejected decision never
                // carries one. The command ledger is the authority.
                if candidate.status == IntakeCandidateStatus::Replayed {
                    let command_id = candidate
                        .command_id
                        .as_ref()
                        .expect("links_ok guarantees a replayed command_id");
                    match self.command_decision(command_id)? {
                        Some(CommandDecision::Accepted { work_id, .. }) => {
                            if candidate.work_id != work_id {
                                return Err(StoreError::ConstraintConflict {
                                    detail: format!(
                                        "intake candidate {}/{} replayed link does not \
                                         match the saved decision's work",
                                        candidate.run_id, candidate.ordinal
                                    ),
                                });
                            }
                        }
                        Some(CommandDecision::Rejected { .. }) => {
                            if candidate.work_id.is_some() {
                                return Err(StoreError::ConstraintConflict {
                                    detail: format!(
                                        "intake candidate {}/{} replayed a rejection \
                                         but carries a work link",
                                        candidate.run_id, candidate.ordinal
                                    ),
                                });
                            }
                        }
                        None => {
                            return Err(StoreError::ConstraintConflict {
                                detail: format!(
                                    "intake candidate {}/{} replays an absent command \
                                     decision",
                                    candidate.run_id, candidate.ordinal
                                ),
                            });
                        }
                    }
                }
                self.exec(
                    "UPDATE intake_candidates SET status=?3, \
                     status_reason=?4, command_id=?5, work_id=?6, \
                     committed_seq=?7 \
                     WHERE run_id=?1 AND ordinal=?2 AND status=?8",
                    params![
                        candidate.run_id,
                        i64::from(candidate.ordinal),
                        tag(&candidate.status),
                        candidate.status_reason,
                        candidate.command_id.as_ref().map(|id| id.0.clone()),
                        candidate.work_id.as_ref().map(|id| id.0.clone()),
                        candidate.committed_seq,
                        tag(expected_status),
                    ],
                )?;
            }
            Effect::RecordDeferral {
                execution_id,
                reason,
                diagnostic,
            } => {
                self.exec(
                    "INSERT INTO deferrals (execution_id, reason, diagnostic, \
                     since_seq) VALUES (?1,?2,?3,?4) \
                     ON CONFLICT(execution_id) DO UPDATE SET \
                     reason=?2, diagnostic=?3",
                    params![execution_id.0, reason, diagnostic, self.last_seq()?],
                )?;
            }
            Effect::ClearDeferral { execution_id } => {
                self.exec(
                    "DELETE FROM deferrals WHERE execution_id=?1",
                    params![execution_id.0],
                )?;
            }
            Effect::RecordOutboxHold {
                action_id,
                work_id,
                hold_kind,
                reason,
            } => {
                self.exec(
                    "INSERT INTO outbox_holds (action_id, work_id, \
                     kind, reason, since_seq, last_seen_seq) \
                     VALUES (?1,?2,?3,?4,?5,?5) \
                     ON CONFLICT(action_id) DO UPDATE SET work_id=?2, \
                     kind=?3, reason=?4, last_seen_seq=?5",
                    params![
                        action_id,
                        work_id.0,
                        tag(hold_kind),
                        reason,
                        self.last_seq()?,
                    ],
                )?;
            }
            Effect::ClearOutboxHold { action_id } => {
                self.exec(
                    "DELETE FROM outbox_holds WHERE action_id=?1",
                    params![action_id],
                )?;
            }
            Effect::InsertAttentionAck {
                work_id,
                attention_id,
                actor_id,
            } => {
                // Acknowledgement is a no-op upsert: a repeat of the same
                // (work, attention, actor) key is idempotent, never a
                // constraint conflict.
                self.exec(
                    "INSERT OR IGNORE INTO attention_acks (work_id, attention_id, \
                     actor_id, seq) VALUES (?1,?2,?3,?4)",
                    params![work_id.0, attention_id, actor_id, self.last_seq()?],
                )?;
            }
            Effect::MarkRequestConsumed { request_id } => {
                self.exec(
                    "UPDATE invocation_requests SET consumed=1 WHERE request_id=?1",
                    params![request_id],
                )?;
            }
            Effect::UpsertHandoff {
                handoff,
                expected_seq,
            } => {
                // Compare-and-set on recorded_seq: a concurrent
                // supervisor's write first lands here, and the loser's
                // write becomes a conflict instead of regressing the
                // row it read before doing its git work.
                let n = self.exec(
                    "INSERT INTO artifact_handoffs (artifact_id, invocation_id, \
                     request_id, work_id, execution_id, base, produced, \
                     manifest_digest, state, invalid_reason, attempt, \
                     verification_placement, recorded_seq) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13) \
                     ON CONFLICT(artifact_id) DO UPDATE SET base=?6, produced=?7, \
                     manifest_digest=?8, state=?9, invalid_reason=?10, \
                     attempt=?11, verification_placement=?12, recorded_seq=?13 \
                     WHERE artifact_handoffs.recorded_seq=?14",
                    params![
                        handoff.artifact_id,
                        handoff.invocation_id.0,
                        handoff.request_id,
                        handoff.work_id.0,
                        handoff.execution_id.0,
                        handoff.base,
                        handoff.produced,
                        handoff.manifest_digest,
                        tag(&handoff.state),
                        handoff.invalid_reason,
                        handoff.attempt,
                        handoff
                            .verification_placement
                            .as_ref()
                            .map(serde_json::to_string)
                            .transpose()
                            .map_err(|e| internal(Box::new(e)))?,
                        handoff.recorded_seq,
                        expected_seq,
                    ],
                )?;
                if n == 0 {
                    return Err(StoreError::ConstraintConflict {
                        detail: format!(
                            "artifact_handoffs {} advanced concurrently",
                            handoff.artifact_id
                        ),
                    });
                }
            }
            Effect::InsertVerificationResult { result } => {
                // One row per (artifact, requirement): a retried
                // inconclusive run replaces its previous record so the
                // latest result is the evidence of record.
                self.exec(
                    "INSERT INTO verification_results (id, artifact_id, \
                     requirement, argv, produced, environment_digest, result, \
                     output, recorded_seq) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) \
                     ON CONFLICT (artifact_id, requirement) DO UPDATE SET \
                     id=excluded.id, argv=excluded.argv, produced=excluded.produced, \
                     environment_digest=excluded.environment_digest, \
                     result=excluded.result, output=excluded.output, \
                     recorded_seq=excluded.recorded_seq",
                    params![
                        result.id,
                        result.artifact_id,
                        result.requirement,
                        json(&result.argv)?,
                        result.produced,
                        result.environment_digest,
                        tag(&result.result),
                        result.output,
                        result.recorded_seq,
                    ],
                )?;
            }
        }
        Ok(())
    }

    fn save_decision(
        &mut self,
        origin: &Origin,
        actor: &Actor,
        idempotency_key: &str,
        payload_digest: &str,
        canonical_payload: &[u8],
        decision: &CommandDecision,
    ) -> Result<(), StoreError> {
        let command_id = match decision {
            CommandDecision::Accepted { command_id, .. } => command_id.0.clone(),
            CommandDecision::Rejected { command_id, .. } => command_id.0.clone(),
        };
        self.exec(
            "INSERT INTO commands (origin, actor_kind, actor_id, \
             idempotency_key, payload_digest, canonical_payload, command_id, \
             decision, seq) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                origin.0,
                tag(&actor.kind),
                actor.external_id,
                idempotency_key,
                payload_digest,
                canonical_payload,
                command_id,
                json(decision)?,
                self.last_seq()?,
            ],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_tables_cover_the_declared_schema() {
        let declared: std::collections::BTreeSet<String> = SCHEMA
            .lines()
            .filter_map(|l| l.strip_prefix("CREATE TABLE IF NOT EXISTS "))
            .map(|l| l.split('(').next().unwrap().trim().to_string())
            .collect();
        let expected: std::collections::BTreeSet<&str> = EXPECTED_TABLES.iter().copied().collect();
        assert_eq!(
            declared,
            expected.into_iter().map(String::from).collect(),
            "EXPECTED_TABLES drifted from schema.sql"
        );
    }
}
