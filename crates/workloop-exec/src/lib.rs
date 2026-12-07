//! The `execution` module: consumes approved Invocation requests, supervises
//! real child processes via `ProcessControlPort`, collects artifacts, and
//! reports process/artifact Observations. It never decides lifecycle state —
//! that stays in `work`.

pub mod adapter;
pub mod assessment_v2;
pub mod bindings;
pub mod bodies;
pub mod boundary;
pub mod bounded;
pub mod containment;
pub mod credentials;
pub mod egress;
pub mod handoff;
pub mod isolation;
pub(crate) mod launcher;
pub mod remote_collect;
pub mod remote_custody;
pub mod remote_dispatch;
pub mod remote_driver;
pub mod remote_export;
pub mod remote_prepare;
pub mod remote_reconcile;
pub mod remote_transfer;
pub mod remote_verify;
pub mod report_v2;
pub mod request_v2;
pub mod scripted;
pub mod self_effect;
pub(crate) mod spawn_retry;
pub mod supervisor;
pub mod verify_cmd;
pub mod workspace;
