# Kytheos command line tool

`kytheos` runs Kytheos security checks from your terminal. Most checks run offline: the file you
check never leaves your computer.

Made by [Kytheos](https://kytheos.com), the Ai and cybersecurity company of Soft Task.
Licensed under the [Apache License 2.0](LICENSE).

## Install

```bash
brew install kytheos/tap/kytheos                     # macOS and Linux
curl -fsSL https://kytheos.com/install.sh | sh       # macOS and Linux
irm https://kytheos.com/install.ps1 | iex            # Windows PowerShell
npm install -g @kytheos/cli                          # any system with Node.js
```

Every release file has a SHA-256 checksum, a Sigstore signature, GitHub build provenance and a
CycloneDX SBOM.

## Checks

| Command | What it checks | Network |
| --- | --- | --- |
| `kytheos domain-check example.com` | Email, DNS and website security of a domain | yes |
| `kytheos headers-check <url>` | Security headers and cookies of one public page, loaded over HTTPS | yes |
| `kytheos lookalike example.com` | Registered look-alike domains | yes |
| `kytheos guardian link <url>` | Scam signs in a link | yes |
| `kytheos guardian message <file or ->` | Scam signs in a message | yes |
| `kytheos prompt-check <file or ->` | Weaknesses in an Ai system prompt | no |
| `kytheos mcp-check <file or ->` | Risks in an MCP server configuration | no |
| `kytheos agent-check [paths]` | Ai agent setup: instruction files, settings, hooks, MCP | no |
| `kytheos email-header-check <file or ->` | Spoofing and phishing signs in email headers | no |
| `kytheos jwt-check -` | Weak settings in a JSON web token (decoded locally, never verified or sent) | no |
| `kytheos mcp` | A local MCP server that gives Ai assistants these checks | no |

Every check shows what it found, the evidence and how to fix it.

## Flags

| Flag | Effect |
| --- | --- |
| `--json` | The full result as JSON |
| `--sarif` | SARIF 2.1.0 for GitHub code scanning (`prompt-check`, `mcp-check`) |
| `--fail-on <severity>` | Exit code 1 when a finding is at least `info`, `low`, `medium`, `high` or `critical` |
| `--no-color` | Plain text output |

Exit codes: `0` ran with nothing at or above `--fail-on`, `1` findings, `2` bad input, `3`
internal error.

## In CI

Every offline check runs the same in a pipeline as on your computer. Use `--fail-on` to choose
which findings fail the build.

### GitHub Actions

```yaml
name: Kytheos
on: [push, pull_request]
permissions:
  contents: read
jobs:
  kytheos:
    runs-on: ubuntu-latest   # or macos-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kytheos/kytheos@v0.1.3
        with:
          command: agent-check      # AGENTS.md, CLAUDE.md, rules files, agent settings, MCP
          fail-on: high
```

Send MCP config findings to GitHub code scanning (the job then also needs
`security-events: write`):

```yaml
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: kytheos/kytheos@v0.1.3
        with:
          command: mcp-check
          args: .mcp.json
          sarif: true
```

| Input | Default | Meaning |
| --- | --- | --- |
| `command` | required | `agent-check`, `mcp-check`, `prompt-check`, `email-header-check`, `jwt-check`, `domain-check`, `headers-check`, `lookalike` or `guardian` |
| `args` | none | Arguments after the command, split on spaces (no quoting) |
| `fail-on` | `high` | `info`, `low`, `medium`, `high`, `critical`, or `none` to never fail |
| `sarif` | `false` | Write SARIF and upload it to code scanning (`prompt-check` and `mcp-check`) |
| `sarif-file` | `kytheos.sarif` | Where the SARIF file is written |
| `upload-sarif` | `true` | Set to `false` to keep the SARIF file without uploading it |
| `version` | the action's tag | CLI release to install; with `@main` or a commit, the latest release |
| `verify` | `true` | Refuse to install unless `gh` verifies the GitHub build attestation |

Outputs: `exit-code`, `sarif-file`, `version`. The action installs with
`packaging/install/install.sh` from the same tag, so the action and the program it runs are the
same release. It runs on Linux and macOS runners; Windows runners are not supported yet (install
with `install.ps1` and run `kytheos` in a step). On self hosted runners without `gh`, set
`verify: false` (the SHA-256 checksum is still checked). Pull requests from forks skip the SARIF
upload, because their token cannot write security events. Pin by commit SHA if your policy needs
it: `uses: kytheos/kytheos@<commit> # v0.1.1` with `version: v0.1.1`.

### pre-commit

Install `kytheos` first (the hooks use the program on your PATH), then add to
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/kytheos/kytheos
    rev: v0.1.1
    hooks:
      - id: kytheos-agent-check    # agent instruction files, settings and MCP configs
      - id: kytheos-mcp-check      # .mcp.json, mcp.json, claude_desktop_config.json
      - id: kytheos-prompt-check   # opt in: files with "prompt" in the name
        files: ^prompts/.*\.txt$  # point it at your system prompts
```

Each hook fails on findings at `high` or above; change it with `args: [--fail-on, medium]`.

### GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/kytheos/kytheos/v0.1.1/ci/gitlab/kytheos.gitlab-ci.yml

kytheos-agent-check:
  extends: .kytheos
  variables:
    KYTHEOS_COMMAND: agent-check

kytheos-mcp-check:
  extends: .kytheos
  variables:
    KYTHEOS_COMMAND: mcp-check
    KYTHEOS_ARGS: .mcp.json
    KYTHEOS_SARIF: "true"          # keeps kytheos.sarif as an artifact
```

Variables: `KYTHEOS_COMMAND`, `KYTHEOS_ARGS`, `KYTHEOS_FAIL_ON` (default `high`),
`KYTHEOS_SARIF`, `KYTHEOS_VERSION` (default latest). The job keeps `kytheos.json` or
`kytheos.sarif` as an artifact. GitLab does not read SARIF as a security report, so it is a plain
download.

### Any other CI

```bash
curl -fsSL https://kytheos.com/install.sh | KYTHEOS_VERSION=v0.1.1 sh
export PATH="$HOME/.kytheos/bin:$PATH"
kytheos agent-check --fail-on high
kytheos mcp-check .mcp.json --sarif > kytheos.sarif
```

## Build from source

```bash
cargo build --release -p kytheos-cli
```

Rust 1.85 or newer.

## Security

Report a vulnerability to security@kytheos.com. This repository is published from the Kytheos
monorepo; pull requests are welcome and are carried over by hand.

## Need more than a free check?

Kytheos tests and secures Ai systems, applications and companies: penetration testing, Ai red
teaming, incident response and a dedicated security team. [Talk to our team](https://kytheos.com/contact).
