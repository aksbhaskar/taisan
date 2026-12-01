# v0.4 remote executor quickstart examples

Sanitized reference files for
[remote-executor-quickstart.md](../../remote-executor-quickstart.md) —
one coordinator host driving one static remote Linux executor endpoint,
Docker-free, on a memory-constrained Mac or Linux operator host.
Every `<guest-user>` and `0000…0000` digest placeholder must be replaced
per the quickstart; the files are reference shapes, not drop-in
credentials.

| File | Role | Referenced by |
| --- | --- | --- |
| `lima-taisan-exec.yaml` | Lima/vz guest recipe — the #373-pinned environment plus `git` | §4.1 |
| `endpoint.toml` | Endpoint config — `taisan-reference-v0.1` (bwrap), fixture Worker, commented `[verification]` | §4.4, §7 |
| `workloop.config.json` | Coordinator installation record — deterministic smoke placement | §4.6 |
| `workloop.config-review-first.json` | Review-first placement (Mode A) | §7.1 |
| `workloop.config-all-remote.json` | All-remote placement + remote verification (Mode B) | §7.2 |
| `ssh-config.example` | Coordinator `~/.ssh/config` Host block | §4.5 |
| `authorized_keys.example` | Endpoint forced-command line | §4.5 |
| `taisan-executor.service` | Systemd user unit for `serve` | §5 |
| `selector-snapshot.json` | Deterministic `propose --snapshot` input | §6 |
