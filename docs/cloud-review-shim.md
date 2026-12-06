# Cloud-review worker shim (`taisan-worker-cloud-review`)

Issue #644. A `taisan.worker.declaration/1` + `taisan.worker.request/2`
+ `taisan.worker.report/2` Worker over the argv-v2 transport that
executes **review-role invocations on the Cloud Run review lane**
(the proven `cw-review-pilot` path: portable bundle → GCS → Cloud Run
job → collected results) instead of a local model runtime.

The endpoint's `worker_argv` is a single descriptor for every remote
role, so the shim fronts all of them:

| `task.kind` | Executes |
| --- | --- |
| `code_review` | Cloud Run review lane (bundle → submit → poll → collect) |
| `coding` / `fix` / `invariant_check` | The configured `--delegate` argv (e.g. `taisan-worker-claude`), spawned in-sandbox with the same `--request`/`--out` tail |

A review **never** falls back to a local runtime. Every failure —
missing config, missing credential, stale review target, transport or
cloud failure — is a typed `report.json` with a closed §6.2 reason code.

## Where submission happens

The executor's mount plan refuses socket/device/fifo bind sources, so a
host-side submission helper is impossible without an executor-contract
change (out of scope). Submission therefore runs **inside containment**:
the shim drives `gh` (node-id resolution only), `git` (the sealed
workspace diff), `coding-worker` (`shadow snapshot` — a pure local
transform), and `cwctl` (→ `gcloud`/`curl`) as bounded children, all
egressing through the granted CONNECT proxy
(`/taisan/proxy.sock`, `:443` only). Review input is never fetched
remotely — the capture is built from the supervisor-bound checkout
(R78/WS-24).

## Flow (review role)

1. Parse `request/2` (closed schema + `request_digest` verification —
   `workloop-core`'s `WorkerRequestV2::parse`).
2. Load the bindings/1 mount's adapter-owned **`cloud_review`**
   extension member (lane config) and the staged env-style credential
   file.
3. Resolve `target.change` — the GitHub PR **node/database id** — to
   the display number plus `baseRefOid`/`headRefOid` via
   `gh api graphql`. The live refs must equal `target.head` and
   `target.target_revision`; a moved target reports
   `unavailable/missing_required_input`.
4. Verify the sealed review input: `input/review-source.json` must
   parse as `taisan.review-source/1`, digest to `review_source.digest`,
   and bind the same `target` (transitively binding `diff_digest`) —
   an absent, stale, or foreign source reports
   `unavailable/missing_required_input`.
5. Build `capture/capture.json` (`live-pr-capture` v1) from the
   sealed workspace: `git diff <target.base> <target.head>` under the
   upstream file-count and patch-byte bounds. Evidence that exists
   only remotely (threads, CI checks) is named in the capture's
   `missing` list rather than invented — the upstream honesty
   convention. `pull_request.head_pinned` is set: the SHAs are
   caller-pinned, never read live.
6. `coding-worker shadow snapshot --capture <dir>` →
   `snapshot/snapshot.json`.
7. Write `request/review-request.json` (cloud-review-request v1) and
   `profile/cw-profile.json` (provenance: taisan invocation identity),
   then `manifest.json` (every member declared, sha256+bytes+kind).
8. `cwctl review-pilot verify-bundle` — the proven validator enforces
   the request↔capture↔snapshot identity binding end to end.
9. `cwctl review-pilot submit <job> <run>` where
   `job = <repo-slug>-cloud-pr-<N>` and `run` is derived from
   `invocation_id` + a request-digest tail (a re-minted invocation can
   never reuse a live run's state prefix).
10. Poll `cwctl review-pilot status` every 30 s to a terminal remote
    state (`succeeded|failed|cancelled`) or the request deadline; on
    deadline, `cwctl review-pilot cancel` is attempted best-effort and
    the report is `limit_reached/deadline_reached`.
11. `cwctl review-pilot collect` → `status.json` + `verdict.json` →
    `report/2`.

## Request ↔ cloud-request mapping

| request/2 field | cloud-review-request field | Notes |
| --- | --- | --- |
| `repository.repository` (`owner/name`, `host` must be `github.com`) | `repo` | bound into the capture; a cross-repo node resolution is refused |
| `target.change` (PR node id) | `pr` | resolved via `gh api graphql` |
| `target.target_revision` | `base_sha` | the base-branch head — cross-checked vs `baseRefOid` and capture |
| `target.head` | `head_sha` | cross-checked vs `headRefOid` and capture |
| `target.base` | capture diff base | the workspace fork point — `git diff <base> <head>` produces the capture's files/patches |
| `task.review_source` | — | verified: the materialized `input/review-source.json` must digest-match `review_source.digest` and bind the same `target` (transitively `diff_digest`) |
| `budget.max_runtime_seconds` | `timeout_seconds` | clamped to `1..=3600` |
| `budget.max_turns` | `judge.max_steps` | only when `cloud_review.judge` does not pin it |
| bindings `cloud_review.*` | `adapter`, `model.*`, `repo_checkout`, `judge.*`, GCP endpoint fields | adapter-owned extension member |

**Unmapped by design** (documented gaps):

- `spec`, `continuation`, and the review-source `prior_round` context
  have no cloud contract slot — the cloud judge sees only the
  capture+snapshot pair. Prior-round dedup remains a taisan-side
  judgment concern, and remote-only evidence (threads, CI checks) is
  named in the capture's `missing` list.
- `publication_mode` is always `dry-run`: verdicts return through
  `collect` only; posting is never attempted.

## Outcome → report mapping

| Condition | `status` / `reason.code` |
| --- | --- |
| verdict `completed`, findings present | `negative` / `findings_reported` |
| verdict `completed`, no findings | `success` / `completed` |
| verdict `inconclusive`/`failed`, cloud `failed`/`cancelled`, or any submission/transport/collection error | `unavailable` / `provider_unavailable` |
| admission refusal / capacity-full on submit | `refused` / `provider_refused` |
| missing/unreadable staged credential, auth-classified tool failure | `unavailable` / `auth_unavailable` |
| stale review target (live refs ≠ bound), non-PR node id, missing bindings | `unavailable` / `missing_required_input` |
| request deadline or cloud `timed_out` | `limit_reached` / `deadline_reached` |
| non-review role with no `--delegate` configured | `failed` / `unsupported_role` |

Only `disposition == "finding"` verdict members map to `findings[]`:
`key = path:line:category` (bounded 256), `summary = claim` (bounded
4096), `severity = category`, `position = path:line`.
`inconclusive` candidates are logged, never claimed.

## Endpoint configuration (Track B)

The change touches two sides: the endpoint's `endpoint.toml`
(`EndpointConfig`, `deny_unknown_fields` — flat keys only) and the
coordinator's installation record (where `worker_credential_ref` /
`worker_provider_config` / `worker_model_api_hosts` live, as top-level
installation fields — `docs/v0.4-acceptance-plan.md` §config).

`endpoint.toml` — relevant keys (alongside the existing identity keys):

```toml
worker_argv = [
  "/usr/local/bin/taisan-worker-cloud-review",
  "--provider-config", "/taisan/provider-config",
  "--runtime-auth", "/taisan/runtime-auth",
  # delegate for non-review roles — the proven local worker
  "--delegate", "/usr/local/bin/taisan-worker-claude",
  "--delegate", "--runtime", "--delegate", "claude",
  # tools outside /usr, /bin, /sbin, /lib, /lib64 must be named (or
  # --bind'ed) so the mount plan binds them into containment:
  "--cwctl", "/usr/local/bin/cwctl",
  "--gh", "/usr/bin/gh",
  "--coding-worker", "/usr/bin/node",
  "--coding-worker-arg", "/usr/local/coding-worker/dist/src/cli.js",
  "--bind", "/opt/google-cloud-sdk",
]
worker_model_api_hosts = [
  "api.anthropic.com",          # existing delegate/model egress
  "api.github.com",             # gh api (graphql node-id resolution)
  "iamcredentials.googleapis.com",
  "oauth2.googleapis.com",      # GCP token endpoints
  "run.googleapis.com",         # gcloud run jobs
  "storage.googleapis.com",     # GCS JSON-API bundle/results IO
]
```

`worker_model_api_hosts` entries must be bare lowercase host names,
sorted and deduplicated, and the endpoint's `isolation_profile_id`
must resolve to a profile carrying a sandbox primitive — an
uncontained profile refuses a launch declaring egress or runtime-auth
at prepare (`capability_missing`).

Coordinator installation record — top-level fields:

```toml
worker_credential_ref = "file:/home/taisan/secrets/cloud-review.env"
worker_provider_config = "/home/taisan/worker-bindings.json"
worker_model_api_hosts = [
  # must be a subset of the endpoint's worker_model_api_hosts
]
```

`/home/taisan/worker-bindings.json` (`taisan.worker.bindings/1`):

```json
{
  "format_version": "taisan.worker.bindings/1",
  "model": "opencode",
  "cloud_review": {
    "adapter": "opencode",
    "model_provider": "anthropic",
    "model_id": "claude-opus-4-6",
    "gcp_project": "<gcp-project>",
    "region": "us-central1",
    "job_name": "cw-review-pilot",
    "bundle_uri": "gs://<bucket>/review-pilot/bundles",
    "results_uri": "gs://<bucket>/review-pilot/results",
    "repo_checkout": false,
    "judge": {"verdict_reserve_seconds": 24, "verdict_attempt_seconds": 480}
  }
}
```

`cloud_review` is an adapter-owned extension member; required keys are
`adapter`, `gcp_project`, `region`, `job_name`, `bundle_uri`,
`results_uri` (plus `model_provider`/`model_id` for non-`fixture`
adapters). `transport` defaults to `gcloud`; with `transport`:
`"fake"` the optional `fake_root` key is forwarded to cwctl as
`CWCTL_CLOUD_FAKE_ROOT` (dry runs only — see below). The optional
`cloudsdk_config` key names a bound, pre-activated gcloud config dir
and is forwarded as `CLOUDSDK_CONFIG` for builds lacking
`CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE` (see below).

`/home/taisan/secrets/cloud-review.env` (staged by the credential
provider to `/taisan/runtime-auth`, mode 0600, ≤ 4096 bytes):

```
GH_TOKEN=<read-scoped token for gh api>
GOOGLE_APPLICATION_CREDENTIALS_JSON={"type":"service_account",...}
```

Alternatively `GOOGLE_APPLICATION_CREDENTIALS=<path>` names a
pre-staged SA key file (add its path as a `--bind` hint so the mount
plan binds it). The shim writes the inline JSON to a mode-0600 scratch
file and sets `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE` only on `cwctl`'s
environment; `GH_TOKEN` reaches only `gh` children (the `shadow
snapshot` transform is pure-local and runs on the sanitized ambient);
the delegate child receives neither — and it never consumes
`/taisan/runtime-auth` either: one `credential_ref` serves every role
on the endpoint, so that file is cloud-lane material, not a delegate
credential. The delegate is pointed at its own
`--delegate-runtime-auth` path (default `/taisan/delegate-runtime-auth`,
absent unless the operator stages a distinct credential file there);
a coding role on a cloud-cred-bound endpoint therefore fails
credential-missing rather than leaking the lane's secrets into its
model API call (INV-001). `gcloud` builds lacking
`CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE` need the `CLOUDSDK_CONFIG`
fallback instead: stage a **pre-activated** gcloud config dir (one
`gcloud auth activate-service-account` was run into on the operator
side), bind it into the sandbox via `--bind`, and name it in the
optional `cloud_review.cloudsdk_config` bindings member — the shim
then sets `CLOUDSDK_CONFIG` on `cwctl`'s environment. Ambient
`CLOUDSDK*` names stay deny-listed, so the fallback can only observe
the explicitly configured directory, never operator config.

`repo_checkout: true` additionally needs either a **pre-staged GH_TOKEN
secret version** on the Cloud Run job's secret binding (preferred) or
the `CW_REVIEW_GH_*` mint trio (`APP_KEY`/`APP_ID`/`SECRET`, optional
`INSTALLATION_ID`) — when used, stage them as extra `KEY=VALUE` lines
in the runtime-auth file and the shim forwards them to `cwctl`
(ambient `CW_REVIEW_GH_*` names stay deny-listed; note the trio plus
the SA key can exceed the 4096-byte runtime-auth bound).

### Sandbox tool visibility

Children run inside the same containment: tool paths under
`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64` are bound wholesale; anything
else must appear in `worker_argv` (as a flag value or `--bind` hint) to
be bound. `gcloud` also needs `python3` and its SDK directory; the
coding-worker node install needs `node` + its `dist/` tree. `cwctl`
needs local state — `--state-root` defaults under `/tmp`.

## describe

`describe` probes `cwctl --version` under a 10 s bound (fail-closed —
no fabricated declaration), then, when `--delegate` is configured,
unions the delegate's declared `roles`/`capabilities`/
`protocol_versions` into its own so the endpoint keeps serving
non-review roles. A failed delegate probe degrades to a review-only
declaration; launches for other roles then fail closed at the binding
check.

## Local development / testing

```bash
cargo test -p taisan-worker-cloud-review
```

Unit tests use synthetic requests and fixture delegates — no real GCP.
A full-lane dry run is possible on a workstation by setting the
bindings member `"transport": "fake"` + `"fake_root": "<dir>"` in
`cloud_review` and putting stub `gh`/`coding-worker` shims on PATH —
ambient env vars never reach the cwctl child (`CWCTL_CLOUD_*` names
are deny-listed and `CWCTL_CLOUD_TRANSPORT` is always set from the
bindings member), so the transport selection is configuration, not
environment. Production requires the real tool set and the egress
hosts above.
