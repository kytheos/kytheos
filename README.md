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

```yaml
- run: kytheos agent-check --fail-on high
- run: kytheos mcp-check .mcp.json --sarif > kytheos.sarif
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
