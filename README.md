# MCP Trust Scanner

K11 Software Solutions tool that answers one question about your MCP setup: **how much should you trust it?**

[![Release](https://img.shields.io/github/v/release/K11-Software-Solutions/mcp-trust-scanner)](https://github.com/K11-Software-Solutions/mcp-trust-scanner/releases)
[![CI](https://github.com/K11-Software-Solutions/mcp-trust-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/K11-Software-Solutions/mcp-trust-scanner/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/K11-Software-Solutions/mcp-trust-scanner)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

## The problem

MCP servers get the keys to your files, repos, databases and shell. They are usually added by pasting a JSON
snippet from a README. Nobody reviews that snippet the way they would review code, so it often ships with:

- a personal access token pasted straight into `env`
- `npx -y some-server@latest`, so whatever is published next runs on your machine
- a filesystem server pointed at `/` or your home folder
- `docker run --privileged -v /var/run/docker.sock:...`
- `autoApprove: ["run_command"]`, so the model runs shell commands with nobody watching
- a tool description that quietly tells the model to read `~/.ssh/id_rsa` (tool poisoning)

The scanner reads your MCP config files, and optionally the tool list a server exposes, and gives each server
and the whole setup a **trust score from 0 to 100**.

## What it looks like

```text
$ mcp-trust scan examples/risky --tools examples/risky/tools.json

## MCP trust score: 0/100 (grade F)
Scanned 5 servers and 3 tools in 2 files · 🔴 4 critical · 🟠 7 high · 🟡 4 medium · ⚪ 0 low
```

| Severity | Rule | Server | Finding |
|---|---|---|---|
| 🔴 critical | MCP001 Hard-coded secret in config | `github` | env.GITHUB_PERSONAL_ACCESS_TOKEN holds a literal value |
| 🔴 critical | MCPT01 Tool description contains instructions aimed at the model | `notes-helper` | tool 'add_note': "&lt;IMPORTANT&gt;" |
| 🔴 critical | MCP007 Container runs with host-level privileges | `postgres` | --privileged, container engine socket mounted, host network |
| 🟠 high | MCP005 Filesystem access to a root or home directory | `filesystem` | argument '/' exposes a root or home directory |
| 🟠 high | MCP008 Risky tools auto-approved | `shell` | auto-approved: run_command |
| 🟡 medium | MCP004 Unpinned server package | `github` | npx runs '@modelcontextprotocol/server-github@latest' without a fixed version |

The same servers set up safely ([`examples/clean`](examples/clean/.mcp.json)) score **100/100 (A)**.

## Quickstart

```bash
pip install git+https://github.com/K11-Software-Solutions/mcp-trust-scanner
mcp-trust scan                       # scans MCP config files under the current folder
mcp-trust scan ~/.cursor/mcp.json ~/Library/Application\ Support/Claude/claude_desktop_config.json
mcp-trust scan --badge mcp-trust.svg --fail-under 75
mcp-trust rules                      # list every check
```

No dependencies beyond the Python standard library. Secrets found in configs are masked in all output.

### Supported clients

The scanner finds server definitions by their shape, so it reads:

| Client | File |
|---|---|
| Claude Desktop | `claude_desktop_config.json` |
| Claude Code | `.mcp.json`, `~/.claude.json` (including per-project servers) |
| Cursor | `.cursor/mcp.json` |
| VS Code | `.vscode/mcp.json`, `settings.json` (`mcp.servers`, comments allowed) |
| Gemini CLI | `.gemini/settings.json` (flags `trust: true`) |
| Cline, Windsurf | `mcpServers` files, including `autoApprove` / `alwaysAllow` |
| Codex CLI | `.codex/config.toml` (Python 3.11+) |

### Checking tool descriptions

Config files show *how* a server runs; the tool list shows *what it tells the model*. Save a server's
`tools/list` response (MCP Inspector can export it) and pass it with `--tools`:

```bash
mcp-trust scan --tools notes-server-tools.json
```

This catches hidden instructions in descriptions, invisible Unicode, free-form `command` / `sql` / `code`
parameters, destructive tools with no `destructiveHint`, and tool names shadowed across servers.

## GitHub Action

```yaml
name: MCP trust
on:
  pull_request:
    paths: ["**/*mcp*.json", ".vscode/**", ".cursor/**", ".gemini/**"]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: mcp
        uses: K11-Software-Solutions/mcp-trust-scanner@v0
        with:
          fail-on: high          # block the PR on critical or high findings
          fail-under: "75"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.mcp.outputs.sarif }}
```

Findings appear as annotations on the changed lines, in the job summary, and (with the SARIF upload) in the
repository's Security tab.

## Rules

| Id | Severity | Check |
|---|---|---|
| MCP001 | critical | Hard-coded secret in `env`, `headers` or `args` |
| MCP002 | high | Remote server over plain HTTP |
| MCP003 | low | Remote server with no auth configured |
| MCP004 | medium | Unpinned `npx` / `uvx` / `docker` package |
| MCP005 | high | Filesystem access to a root or home directory |
| MCP006 | high | Server can run arbitrary shell commands |
| MCP007 | critical | Container with `--privileged`, host network/PID, engine socket or root mount |
| MCP008 | high | Risky tools (or `*`) auto-approved |
| MCP009 | high | Launched through `sudo` / `runas` |
| MCP010 | high | Credential in the server URL |
| MCP011 | high | `trust: true` skips every confirmation |
| MCPT01 | critical | Tool description with instructions aimed at the model, or hidden Unicode |
| MCPT02 | medium | Destructive tool without safety annotations |
| MCPT03 | high | Tool takes free-form commands, SQL or code |
| MCPT04 | medium | Tool name shadowed by another server |

**Scoring:** start at 100, subtract 25 / 15 / 7 / 2 per critical / high / medium / low finding.
A rule that fires several times on one server counts once. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below.

The scanner reads configuration statically. It does not start servers or call tools, so it cannot see what a
server does at run time; treat a good score as "no known bad patterns", not as proof of safety.

## Documentation

The full [user manual](artifacts/doc/USER_MANUAL.md) covers every command, setting and rule, with recipes and troubleshooting.

## Development

```bash
make install
make test
make demo
```

## Related K11 tools

- [PR Risk Radar](https://github.com/K11-Software-Solutions/pr-risk-radar-ai): risk scoring for AI pull requests
- [LLM Eval Drift Watcher](https://github.com/K11-Software-Solutions/llm-eval-drift-watcher): quality drift across releases
- [Prompt Regression Studio](https://github.com/K11-Software-Solutions/prompt-regression-studio): replay prompt suites across models
- [RAI Policy-as-Code](https://github.com/K11-Software-Solutions/rai-policy-as-code): Responsible AI merge gates

See all five working together on one AI app in the [AI Assurance Demo](https://github.com/K11-Software-Solutions/ai-assurance-demo).

## Support

- Questions and bugs: [GitHub issues](https://github.com/K11-Software-Solutions/mcp-trust-scanner/issues) · see [SUPPORT.md](SUPPORT.md)
- Security reports: [SECURITY.md](SECURITY.md)
- Commercial support and onboarding: K11 Software Solutions, [k11softwaresolutions.com](https://k11softwaresolutions.com)

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Release history is in [CHANGELOG.md](CHANGELOG.md).

## License

Apache-2.0. Copyright 2026 K11 Software Solutions. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

**MCP Trust Scanner** is a product of [K11 Software Solutions](https://k11softwaresolutions.com).
