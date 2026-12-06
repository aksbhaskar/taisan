# Runtime adapter contract: the neutral shim↔runtime boundary

Status: normative contract for the boundary *inside* the reference
Worker (`crates/taisan-worker-claude`). Implemented by
`src/runtime_adapter.rs` (the boundary and the closed registry) and
`src/runtime_adapter/claude.rs` (the first adapter). Issue #635.

The Worker wire — `taisan.worker.declaration/1` +
`request/2` + `report/2` over argv-v2 — is already runtime-neutral on
the supervisor side: no member names a runtime product, model API, or
session format. This document fixes the matching boundary on the
other side, between the shim and the coding-agent runtime it spawns,
so the runtime (claude today, pi/opencode later) is swappable behind
one neutral contract. It sits below
[runtime-bindings.md](runtime-bindings.md): the supervisor delivers
bindings to the *Worker*; the Worker adapter delivers them to the
*runtime*.

## Ownership split

| Shim owns (runtime-neutral) | Adapter owns (per runtime) |
| --- | --- |
| Request file read, closed-schema parse, digest verification | Translating the bound request into the runtime's argv tail (`launch_argv`) |
| The prompt: task→text translation including the `taisan-result` block contract and the `produce-commit` helper spelling; delivery on the child's stdin, never on argv (bound-legal requests exceed the OS per-argument limit, and argv is visible in process listings) | Selecting launch arguments for a runtime that accepts the prompt on stdin; the runtime process receives the bytes, not the adapter trait |
| Workspace cwd, `runtime.log` (bounded), the deadline and process-group kill | Mapping the staged credential and provider contract onto the child's environment (`environment`) |
| `provider-config` mount validation (`taisan.worker.bindings/1`), the staged `runtime-auth` file read | Which env names carry the credential (`credential_env_names`) — stripped from every verification command's environment |
| The declared verification argv, run by the shim itself after the runtime exits | Naming the default executable (`default_runtime`), the version probe argv (`version_args`), and the product label (`product`) |
| `report.json`, the workspace `artifact.json` manifest, `handoff.json` | Reading the runtime's stdout dialect back into the neutral result (`observe_stdout_line` → `result`) and saying which runtime-reported subtype means its own turn bound was hit (`maps_max_turns` → `max_turns_reached`) |

## Selection

`--adapter <name>` on `worker_argv` selects from the closed
`AdapterKind` registry at flag-parse time; an unknown name is a
parse-time refusal, never a silent default. The default is `claude`,
so an existing `worker_argv` — `taisan-worker-claude --runtime
<argv0> ...` — keeps working unchanged: identical runtime argv,
identical environment, identical report. `--runtime <argv0>` and
`--runtime-arg <arg>` still name the executable and its leading argv
within the selected adapter; they no longer need to emulate another
runtime's flags, because the adapter — not the substitute binary —
owns the flag spelling.

The declaration's `adapter` member and the workspace manifest's
`worker` member carry `taisan-worker-<name>` — `taisan-worker-claude`
for the default adapter, byte-identical to previous releases.

## The neutral contract

An adapter implements `RuntimeAdapter`:

- `name` / `product` / `default_runtime` / `version_args` — identity
  and probe surface. The shim's version probe runs
  `<runtime_argv...> <version_args>` under a 10-second deadline with
  an 8 KiB output cap; the first non-empty stdout line is the
  reported runtime version.
- `launch_argv(&LaunchSpec) -> Result<Vec<String>, String>` — the
  argv tail after `runtime_argv`. The spec carries the workspace's
  `read_only` grant, `max_turns`, the provider contract's `model`,
  the `produce_commit` helper spelling, and `out_dir` — the only
  writable place an adapter may stage runtime config files (the
  claude adapter stages its strict empty MCP config there).
- `environment(&mut env, credential, provider)` — edits the shim's
  filtered child environment in place: where the staged credential
  lands, which endpoint/proxy variables the runtime reads.
- `observe_stdout_line(&mut self, line)` — consumes each bounded
  stdout line (never more than `MAX_STREAM_LINE` bytes) in order;
  stderr never reaches this hook.
- `result() -> AdapterResult` — called once after the runtime exits
  and the stream drains. The neutral result shape:

  | Field | Meaning |
  | --- | --- |
  | `subtype` | The runtime's own outcome label (`success`, `error_max_turns`, ...), when its dialect carries one |
  | `is_error` | The runtime's own error verdict |
  | `result_text` | The runtime's final text — the only place a ` ```taisan-result ` block may live |
  | `turns` / `elapsed_ms` | `runtime_usage` members when the dialect reports them |

- `maps_max_turns(subtype)` — whether a reported subtype means the
  runtime stopped on its own turn bound; the shim reports it as the
  neutral `limit_reached`/`max_turns_reached` reason.

The result is the runtime's *self-report*. Everything the shim claims
mechanically — exit status, the produced `HEAD`, check outcomes, the
bounded log and its digest, the deadline/output limits it imposed —
is observed by the shim itself and never comes from the adapter.

## Bounded log and deadline (shim-owned)

`runtime.log` captures both runtime streams, capped at the request's
`max_log_bytes`; crossing the cap truncates the log and SIGTERMs the
runtime's process group (SIGKILL after grace) with the
`output_limit_reached` limit recorded. The request's deadline —
`min(max_runtime_seconds, deadline_unix_seconds - now)` — kills the
same group with `deadline_reached`. Stdout lines reach the adapter's
parser only while individually inside `MAX_STREAM_LINE`; an oversized
line is logged truncated and never parsed.

## Adding a runtime (e.g. pi)

A second adapter is a new module implementing `RuntimeAdapter` plus
one `AdapterKind` variant and its `select`/`instance` arms — no shim
change. It must spell how the runtime is launched headless
(`launch_argv`), where the staged credential and the provider
contract's `model`/`endpoint`/`proxy_endpoint` members land in the
child's environment, which env names are credential-bearing, and how
its stdout dialect yields `AdapterResult` — including emitting (or
extracting) the `result_text` a `taisan-result` block can be read
from. The prompt, the `produce-commit` helper, the verification argv,
and the report schema are already neutral and come for free.
