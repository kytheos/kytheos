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
| `kytheos login` / `whoami` / `logout` | Sign in to your Kytheos organisation | yes |
| `kytheos credits` | Your organisation's credits, plan and recent use | yes |
| `kytheos secrets-check [path]` | Signed in plan, paid: leaked keys and tokens in a folder, file or zip | yes, uploads |
| `kytheos dependency-check [path]` | Signed in plan, paid: known vulnerable packages (OSV) | yes, uploads |
| `kytheos config-check [path]` | Signed in plan, paid: misconfigured Docker, Kubernetes, Terraform, cloud templates | yes, uploads |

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

## Sign in to your organisation

Sign in to use your Kytheos organisation from the terminal. Checks you run signed in count in the
organisation's usage in the console, and run with your plan's higher limits.

```sh
kytheos login      # shows a code and opens app.kytheos.com/device; approve it there
kytheos whoami     # organisation, plan and scopes
kytheos credits    # credits available, monthly free credits and recent use
kytheos logout     # ends the sign in at Kytheos and removes it from this computer
```

`kytheos login` uses the OAuth device flow: the terminal shows a short code, you check it matches
the one in the browser, pick the organisation and approve. Add `--no-browser` to only print the
link (for a remote shell). The sign in is kept in the system keychain (macOS Keychain, Windows
Credential Manager, or the Secret Service on Linux). Where no keychain is available, it is kept in
`credentials.json` in your config folder (`~/.config/kytheos`, `~/Library/Application Support/kytheos`
or `%APPDATA%\kytheos`), readable only by you, and the command says so. Access tokens last one
hour and renew themselves; the sign in lasts 30 days from its last use.

Signed in, `domain-check` and `headers-check` run on the Kytheos API for your organisation. Add
`--local` to run them on this computer instead. The offline checks (`prompt-check`, `mcp-check`,
`agent-check`, `email-header-check`, `jwt-check`) stay on this computer, signed in or not.

In CI, create an organisation API token on the API tokens page of the console and set it as
`KYTHEOS_TOKEN`. It takes precedence over a `kytheos login` on the same machine.

| Variable | Effect |
| --- | --- |
| `KYTHEOS_TOKEN` | An organisation API token (`kx_live_...`) for CI. Used instead of a stored sign in |
| `KYTHEOS_CONSOLE_URL` | Console to sign in to (default `https://app.kytheos.com`) |
| `KYTHEOS_API_URL` | API for signed in checks (default `https://api.kytheos.com`) |
| `KYTHEOS_CREDENTIAL_STORE` | `keychain`, `file` or `auto` (default): where `kytheos login` keeps the sign in |
| `KYTHEOS_CONFIG_DIR` | Config folder for the credentials file |

Tokens only travel over HTTPS: a console or API address with plain `http://` is accepted only for
`localhost`.

## Paid checks (signed in plan)

Part of the signed in plan, in development: they work once the Kytheos console opens. Each run
uses your organisation's credits.

```sh
kytheos secrets-check                         # this folder, zipped here, respecting .gitignore
kytheos dependency-check package-lock.json
kytheos config-check infra/ --json --fail-on high
kytheos secrets-check repo.zip --yes          # in CI: start without asking
```

- A folder is zipped on your computer first. Files ignored by `.gitignore`, `.ignore`,
  `.kytheosignore` and git's excludes are left out, and so is `.git`; dot files such as `.env`
  are kept, because that is where secrets hide. Symbolic links are not followed. A zip is sent as
  it is. Uploads are capped at 25 MB and 20,000 files.
- Before anything is sent, the command prints what the run costs and what your organisation has
  available. Runs of 10 credits or more ask first; `--yes` answers in scripts and CI.
- It waits for the report and prints it like any other check (`--json` for the whole result,
  `--fail-on` for the exit code). A run that does not finish is refunded. The upload is deleted
  when the scan ends.
- You need a sign in with the `scans:run` scope: `kytheos login` (Owners, Admins and Members get
  it), or an organisation API token with `scans:run` in `KYTHEOS_TOKEN`.

When several kytheos commands start at once, they take turns renewing the sign in through a lock
file in the config folder, so a parallel CI job never ends your sign in by using a refresh token
twice.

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
      - uses: kytheos/kytheos@v0.1.4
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
      - uses: kytheos/kytheos@v0.1.4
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
| `kytheos-token` | none | Organisation API token, given to the check as `KYTHEOS_TOKEN`: `${{ secrets.KYTHEOS_TOKEN }}` |
| `token` | job token | Token `gh` uses to read the build attestation (not your Kytheos token) |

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
download. For signed in checks, add `KYTHEOS_TOKEN` (an organisation API token) in Settings, CI/CD,
Variables as a masked and protected variable; the job passes it to `kytheos` unchanged. The job
runs the check once, prints its JSON to the log and ends with its exit code; paid checks
(`secrets-check`, `dependency-check`, `config-check`) start with `--yes`, so each pipeline uses
credits once.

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
