//! `taisan-verifier`: the endpoint-configured verification runner
//! (#383). Distinct from the Worker adapter — a `verify-task/1`
//! request's staged task drives the declared command set inside the
//! managed produced-commit workspace, under the task's own bounds.
//!
//! Subcommands:
//!
//! - `run --task <path> --workspace <dir> --out <dir> --enforcement
//!   <contained|hygiene> [--toolchain <path>] [--cache <path>]...
//!   [--egress-proxy <url>] [--sandbox <spec>]` — run the task and
//!   write `verification.json` evidence. `--sandbox` names the
//!   endpoint-written per-command containment spec: each declared
//!   argv is spawned through its argv prefix, so the evidence dir —
//!   and the staged task — stay outside every command's write and
//!   read reach.
//! - `__sandbox-relay <proxy-sock> <listen> -- <command>` — the
//!   in-sandbox egress relay the endpoint wraps the run in when the
//!   task declares egress hosts.

use std::path::PathBuf;

use workloop_executor::verify_run::{self, VerifyRun};

fn main() {
    let code = run();
    std::process::exit(code);
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("__sandbox-relay") => verify_run::relay(&args[1..]),
        Some("run") => {
            let mut params = VerifyRun {
                task_path: PathBuf::new(),
                workspace: PathBuf::new(),
                out_dir: PathBuf::new(),
                enforcement: String::new(),
                toolchain: None,
                caches: Vec::new(),
                egress_proxy: None,
                sandbox: None,
            };
            let mut i = 1;
            while i < args.len() {
                let Some(value) = args.get(i + 1) else {
                    eprintln!("taisan-verifier: {} requires a value", args[i]);
                    return 2;
                };
                match args[i].as_str() {
                    "--task" => params.task_path = PathBuf::from(value),
                    "--workspace" => params.workspace = PathBuf::from(value),
                    "--out" => params.out_dir = PathBuf::from(value),
                    "--enforcement" => params.enforcement = value.clone(),
                    "--toolchain" => params.toolchain = Some(PathBuf::from(value)),
                    "--cache" => params.caches.push(PathBuf::from(value)),
                    "--egress-proxy" => params.egress_proxy = Some(value.clone()),
                    "--sandbox" => params.sandbox = Some(PathBuf::from(value)),
                    other => {
                        eprintln!("taisan-verifier: unknown argument {other:?}");
                        return 2;
                    }
                }
                i += 2;
            }
            if params.task_path.as_os_str().is_empty()
                || params.workspace.as_os_str().is_empty()
                || params.out_dir.as_os_str().is_empty()
                || !matches!(params.enforcement.as_str(), "contained" | "hygiene")
            {
                eprintln!(
                    "usage: taisan-verifier run --task <path> --workspace <dir> \
                     --out <dir> --enforcement <contained|hygiene> \
                     [--toolchain <path>] [--cache <path>]... [--egress-proxy <url>] \
                     [--sandbox <spec>]"
                );
                return 2;
            }
            verify_run::run(&params)
        }
        _ => {
            eprintln!("usage: taisan-verifier <run|__sandbox-relay> ...");
            2
        }
    }
}
