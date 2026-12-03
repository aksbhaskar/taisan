# taisan

![taisan hero illustration](assets/taisan-hero.jpg)

**A self-hosted software factory orchestrator for individuals and small teams.**

Taisan coordinates development work from issue selection through implementation, pull requests, review, and revision. Its goal is to help you build software that can be maintained and evolved over time through an automated development workflow.

[Getting started](#getting-started) · [Releases](https://github.com/ttbc-dev/taisan/releases) · [Roadmap](#roadmap) · [Documentation](#documentation)

## Why Taisan?

Starting a coding agent is easy. Operating development work continuously is harder. Workers can disappear, jobs can start twice, reviews can become stale, and fix cycles can continue without converging.

Taisan manages how work progresses, when it should stop, and what must be established before it can resume. It is designed around two principles:

- **Adapt the workflow to what you build.** A small web application change and a language runtime change may require very different implementation and review methods. Choose your own work selection, implementation, review, and verification methods through replaceable adapters and task-specific verification requirements.
- **Automate execution, preserve human judgment.** Let routine work proceed within explicit constraints and bounded cycles. When evidence is insufficient or a consequential decision is needed, stop and surface the reason to a human.

Taisan is not a coding agent or an autonomous product planner. You define what to build and decide whether to merge.

## How it works

```mermaid
flowchart TD
    Human["Human: intent, decisions, merge"] <-->|"Submit / Attention"| Core
    subgraph Taisan["taisan"]
        Core["Orchestration and execution control"] <--> Store[("Durable state and evidence")]
    end
    Selector["Selector adapter: choose work"] -->|"Propose"| Core
    Core <-->|"Requests / reports"| Worker["Worker adapter: implement, review, fix"]
    Core <-->|"Publish / observe"| Host["Host adapter: GitHub"]
```

A Work item is a meaningful development unit, which can include one or more related issues. Submit it manually or let a Selector propose work for the queue.

Taisan schedules Workers, tracks execution, independently checks configured verification requirements, and coordinates PR publication and review-fix cycles. Adapter reports are evidence; the Core owns decisions about progress and completion.

- **Durable queue and execution state:** inspect work and resume operation after a restart without blindly launching replacement writers.
- **Bounded review and fix cycles:** stop when configured limits or decision boundaries are reached.
- **Attention:** see current, evidence-backed reasons why human intervention is needed.
- **Headless operation:** use the CLI directly or through an agent skill.
- **Self-hosted:** keep configuration, credentials, and state in your own installation.

## Getting started

Start with a GitHub repository you own and can safely use for a trial. The current live reference path uses Linux, Git, the GitHub CLI (`gh`), Bubblewrap (`bwrap`), and Claude Code (`claude`) with configured credentials. Binary availability on other platforms does not imply equivalent Worker containment support.

### 1. Install

```sh
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/ttbc-dev/taisan/releases/latest/download/workloop-cli-installer.sh | sh

taisan --help
```

See [binary distribution](docs/distribution.md) for Homebrew, cargo-binstall, and release details, or build from source using the instructions below.

### 2. Configure a repository and Worker

Follow the [v0.3 installation and operation guide](docs/v0.3-installation.md) and the [public reference adapter guide](docs/reference-adapters.md). The [composed configuration example](docs/examples/reference-adapters) shows how to connect GitHub, the public Selector, and the Claude Code Worker.

Install the reference adapters, configure the profile and installation record, set up credential references and the managed workspace, and complete `taisan check` before starting the loop. Set `TAISAN_STATE_DIR` to your configured state directory. A passing preflight checks declared prerequisites; it does not prove live authorization.

### 3. Submit your first Work

For a configured Python trial repository, for example:

```sh
taisan --db "$TAISAN_STATE_DIR/store.db" submit \
  --intent "Implement greet(name) and add unit tests" \
  --verification "python3 -m unittest discover -s tests -v" \
  --idempotency-key greet-demo-1

taisan --db "$TAISAN_STATE_DIR/store.db" run
```

The foreground loop dispatches the configured Worker. When verification and publication gates are satisfied, Taisan can open a pull request and coordinate review and fixes.

From another terminal, inspect progress and requests for human decisions:

```sh
taisan --db "$TAISAN_STATE_DIR/store.db" work-list
taisan --db "$TAISAN_STATE_DIR/store.db" attention
```

Follow the [operation guide](docs/v0.3-installation.md#operating-the-loop) and [agent skill](skills/taisan/SKILL.md) for inspection, review judgments, and recovery. Inspect the resulting PR and decide whether to merge it yourself.

### Operate through your coding agent

Install the CLI-backed skill:

```sh
npx skills add ttbc-dev/taisan
```

See the [skill walkthrough](docs/skill-walkthrough.md) for setup and examples. The skill uses the same CLI contracts as direct operation.

## Adapters

You do not need to write your own adapters to get started.

| Role | Public implementation | Responsibility |
| --- | --- | --- |
| Selector | `public-issue-selector` | Propose eligible GitHub issues for scheduled intake |
| Worker | `taisan-worker-claude` | Drive Claude Code for implementation, review, and fixes |
| Repository host | Built-in GitHub adapter | Observe repository state and publish changes through `gh` |

Selector and Worker implementations can be replaced through configuration without changing the Core. The host also has an adapter contract; GitHub is the production implementation today.

See [reference adapters](docs/reference-adapters.md), [adapter boundaries](docs/adapter-boundaries.md), and the [repository host contract](docs/repository-host-contract.md).

## Project status

Taisan is early-stage software. [v0.3.0](https://github.com/ttbc-dev/taisan/releases/tag/v0.3.0) supports single-instance operation with a durable queue, manual submission, scheduled intake, executable Workers, GitHub PR publication, and bounded review-fix workflows.

Live acceptance on an isolated repository demonstrated PR publication and a human review judgment followed by a fix and re-verification. See the [release acceptance record](docs/release-acceptance-v0.3.md) for the tested scenarios and evidence boundaries.

Remote Workers, broader resource protection, and expanded automatic halt recovery are planned, not current release guarantees. Start with a controlled trial before relying on unattended operation. Taisan does not merge or deploy by default.

## Roadmap

| Milestone | Focus |
| --- | --- |
| [v0.4](https://github.com/ttbc-dev/taisan/milestone/9) | Remote Worker execution, starting with PR review |
| [v0.5](https://github.com/ttbc-dev/taisan/milestone/10) | Memory and disk protection, credential renewal |
| [v0.6](https://github.com/ttbc-dev/taisan/milestone/11) | Bounded automatic halt recovery with human escalation |
| [v0.7 (planned)](https://github.com/ttbc-dev/taisan/milestone/12) | End-to-end tracing across the `ship` and `converge` paths |
| [v0.8 (planned)](docs/v0.8-work-continuation.md) | Continue interrupted `ship` and `converge` work from verified inputs |

Per-PR cost accounting can build on the v0.7 traces. Follow [GitHub Issues](https://github.com/ttbc-dev/taisan/issues) for current plans.

## Documentation

| I want to… | Read |
| --- | --- |
| Install and operate Taisan | [Installation and operation](docs/v0.3-installation.md) |
| Use the public adapters | [Reference adapters](docs/reference-adapters.md) |
| Operate through an agent | [Skill walkthrough](docs/skill-walkthrough.md) |
| Understand the design | [Principles](docs/principles.md) · [Architecture](docs/architecture.md) · [Lifecycle](docs/lifecycle.md) |
| Implement an adapter | [Adapter boundaries](docs/adapter-boundaries.md) · [Module contracts](docs/module-contracts.md) |
| Explore release evidence and design history | [Documentation index](docs/README.md) |

### Build from source

Use Rust with edition 2024 support and the platform prerequisites in the installation guide.

```sh
git clone https://github.com/ttbc-dev/taisan.git
cd taisan
cargo build --workspace
cargo install --path crates/workloop-cli --bin taisan
```

See [reference adapters](docs/reference-adapters.md) for building the Selector and Worker. The experimental TUI is not required for operation.

## Tokyo Tiny Builders Club

Taisan is part of [Tokyo Tiny Builders Club](https://github.com/ttbc-dev) — A small club building tools for building software.

## License

Except where otherwise noted, this project is licensed under either
the MIT License or the Apache License, Version 2.0, at your option.
See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

The hero illustration at `assets/taisan-hero.jpg` is excluded from
these licenses. See [assets/LICENSE.md](assets/LICENSE.md) for its
usage terms.
