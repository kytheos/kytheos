# Kytheos MCP server

Use the Kytheos free checks from an AI assistant, an IDE or your own agent through the Model Context
Protocol (MCP). Ask in plain words ("is this text message a scam?", "grade the email security of
example.com", "check my MCP config") and the assistant calls the matching Kytheos tool.

Status: in development. The local server (`kytheos mcp`) is built and tested. The remote server
(`https://mcp.kytheos.com/mcp`) is built and tested locally but not deployed yet. Not yet listed in
the MCP Registry.

## Tools

| Tool | What it does | Network |
| --- | --- | --- |
| `guardian_check` | Is this link or message a scam? Verdict with the evidence | Public DNS, domain registry (RDAP), link shorteners. Never opens the link |
| `domain_check` | Email, DNS and web security grade of a domain, with fixes | Public DNS and three GET requests to the domain |
| `lookalike_domains` | Registered lookalikes of a domain, in pages | Public DNS only |
| `prompt_check` | Weaknesses in an AI system prompt | None |
| `mcp_config_check` | Risky servers, tools and secrets in an MCP config or tool list | None |

Every tool is read only. Results are the same evidence model as the website, the CLI and the API:
each check has a status, a severity, the evidence it was based on and a fix. Incomplete checks are
never graded.

Agent check (`agent_check`) comes later.

### Paid tools for signed in organisations

Status: in development (platform plan M4; they need the console to be deployed). Offered only
when the server holds a Kytheos organisation token:

| Tool | What it does |
| --- | --- |
| `secrets_check` | Leaked keys and tokens in code |
| `dependency_check` | Known vulnerable packages (OSV) in lockfiles, SBOMs or a project |
| `config_check` | Misconfigured Dockerfiles, Kubernetes, Terraform and cloud templates |
| `scan_result` | The report of a scan that was still running when its tool returned |

- **Local** (`kytheos mcp`): set `KYTHEOS_TOKEN` (an organisation API token with the `scans:run`
  scope) in the server's environment. The tools take `files` (path and text content) or a `path`
  on your computer, which is zipped there respecting `.gitignore`.
- **Remote** (`mcp.kytheos.com`): send `Authorization: Bearer kx_live_...`. The token is
  forwarded only to api.kytheos.com, which checks it, applies the plan's limits and charges the
  credits; the Worker keeps nothing. Only `files` work (a remote server cannot read your
  folders). OAuth sign in through app.kytheos.com comes later.
- Each run uses the organisation's credits at the price on its Credits page, the same as
  `kytheos secrets-check` and the API, and a run that does not finish is refunded. A call waits up
  to a minute (local) or 25 seconds (remote) for the report, then returns the job id for
  `scan_result`. These tools are not marked read only or idempotent, because they spend credits.
- The signed in tool list is pinned by a hash in `crates/kytheos-mcp/src/tests.rs` and passes our
  own `mcp-check`, like the free list.

## Local or remote

| | Local: `kytheos mcp` | Remote: `https://mcp.kytheos.com/mcp` |
| --- | --- | --- |
| Install | The `kytheos` CLI | Nothing |
| Transport | stdio | Streamable HTTP |
| Prompt and config checks | Run on your computer; nothing leaves it | Run on Kytheos servers; never logged, cached or stored |
| Account | None (paid tools: `KYTHEOS_TOKEN`) | None (paid tools: a bearer token) |
| Limits | None | 20 tool calls per minute per network |

Use the local server for system prompts and MCP configs: they often hold business rules and
secrets. `kytheos mcp --offline` offers only the two offline tools, so nothing at all leaves your
computer.

## Set up

Each snippet below was checked against the vendor's documentation on 28 Nov 2026 and passes our own
`kytheos mcp-check`.

### Claude Desktop

Local: open Claude, Settings, Developer, Edit Config. The file is
`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS,
`%APPDATA%\Claude\claude_desktop_config.json` on Windows and `~/.config/Claude/claude_desktop_config.json`
on Linux. Restart Claude after saving.

```json
{
  "mcpServers": {
    "kytheos": {
      "command": "kytheos",
      "args": ["mcp"]
    }
  }
}
```

Remote: remote servers are added as a custom connector, not in the config file. Free, Pro, Max and
Ultra: Customize, Connectors, Add, Add custom connector, enter the name `Kytheos` and the URL
`https://mcp.kytheos.com/mcp`, choose No sign-in, Add. Team and Enterprise: an owner adds it under
Organization settings, Connectors; members then click Connect. Connections come from Anthropic's
servers, so this works only once the remote server is live.

### Claude Code

```sh
# Local, for you in this project (add --scope user for every project)
claude mcp add --transport stdio kytheos -- kytheos mcp

# Remote
claude mcp add --transport http kytheos https://mcp.kytheos.com/mcp
```

To share with your team, commit a `.mcp.json` in the project root:

```json
{
  "mcpServers": {
    "kytheos": {
      "type": "stdio",
      "command": "kytheos",
      "args": ["mcp"]
    }
  }
}
```

```json
{
  "mcpServers": {
    "kytheos": {
      "type": "http",
      "url": "https://mcp.kytheos.com/mcp"
    }
  }
}
```

### Cursor

Global `~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project.

```json
{
  "mcpServers": {
    "kytheos": {
      "type": "stdio",
      "command": "kytheos",
      "args": ["mcp"]
    }
  }
}
```

```json
{
  "mcpServers": {
    "kytheos": {
      "url": "https://mcp.kytheos.com/mcp"
    }
  }
}
```

### VS Code (GitHub Copilot agent mode)

Workspace `.vscode/mcp.json`, or run MCP: Open User Configuration for all workspaces. VS Code uses
`servers`, not `mcpServers`.

```json
{
  "servers": {
    "kytheos": {
      "type": "stdio",
      "command": "kytheos",
      "args": ["mcp"]
    }
  }
}
```

```json
{
  "servers": {
    "kytheos": {
      "type": "http",
      "url": "https://mcp.kytheos.com/mcp"
    }
  }
}
```

Or from a terminal:

```sh
code --add-mcp '{"name":"kytheos","type":"stdio","command":"kytheos","args":["mcp"]}'
```

### Windsurf

Windsurf became Devin Desktop in June 2026 and its documentation is moving, so check the current
page if these paths do not match. Windsurf reads `~/.codeium/windsurf/mcp_config.json`; Devin Desktop
opens `~/.config/devin/mcp_config.json` (`%APPDATA%\devin\mcp_config.json` on Windows). Windsurf
names the remote address `serverUrl`.

```json
{
  "mcpServers": {
    "kytheos": {
      "command": "kytheos",
      "args": ["mcp"]
    }
  }
}
```

```json
{
  "mcpServers": {
    "kytheos": {
      "serverUrl": "https://mcp.kytheos.com/mcp"
    }
  }
}
```

### Any other client

Local: start `kytheos mcp` as a stdio server. Remote: Streamable HTTP at
`https://mcp.kytheos.com/mcp`, no authentication.

## Protocol

- MCP revision `2026-07-28` (stateless, per request `_meta`, `server/discover`), checked on
  modelcontextprotocol.io on 28 Nov 2026.
- Older clients that open with `initialize` (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`)
  are answered under those revisions, as the 2026-07-28 versioning rules allow. No sessions are
  kept in either case.
- Methods: `server/discover`, `initialize`, `ping` (older revisions only), `tools/list`,
  `tools/call`. No resources, prompts, sampling or server instructions.
- Remote: POST only. `GET` and `DELETE` answer `405`. A browser `Origin` that is not on the
  allowed list answers `403`. Modern requests must send matching `MCP-Protocol-Version`,
  `Mcp-Method` and `Mcp-Name` headers.
- Built on our own small JSON-RPC implementation in `crates/kytheos-mcp`. The official Rust SDK
  (`rmcp` 3.12.0, Apache-2.0) supports this revision but depends on tokio and does not build for
  Cloudflare Workers, so one hand written core serves both the CLI and the Worker.

## Safety

- Tool names, descriptions and input schemas are fixed in code. Nothing from a request or a result
  is ever written into them, and a test pins their hash so any change is visible in review.
- Input schemas are strict: no unknown fields, every string has a length limit. The server checks
  the same rules again before any engine runs.
- Results are data. The text block is a fixed summary built from our grades and counts, followed
  by the JSON result. Text copied from a checked source (DNS records, headers, the message or prompt)
  appears only inside JSON strings, with control and invisible characters shown as `[U+XXXX]`.
  Strings are cut at 1,000 characters and a result at 64 KB.
- Secrets found in prompts and configs are masked in every result.
- The remote server keeps no state, needs no account, rate limits tool calls per network, and never
  logs, caches or stores what you send.

## Test it yourself

```sh
# The official MCP Inspector against the local server
npx -y @modelcontextprotocol/inspector@2.17.0 --cli kytheos mcp --method tools/list

# A local copy of the remote server (from apps/mcp)
wrangler dev --env dev
npx -y @modelcontextprotocol/inspector@2.17.0 --cli http://127.0.0.1:8787/mcp --method tools/list
```

## Publishing to the MCP Registry (later)

The official registry (`registry.modelcontextprotocol.io`) is in preview. Not published yet; this is
the plan for when the remote server is live.

1. Pick the name `com.kytheos/mcp`. Reverse DNS names are proved by domain: add a TXT record on
   `kytheos.com` (`v=MCPv1; k=ed25519; p=<public key>`) or serve the same text at
   `https://kytheos.com/.well-known/mcp-registry-auth`. Ed25519 keys need OpenSSL 3.
2. Install the publisher: `brew install mcp-publisher`.
3. Write `server.json`:

   ```json
   {
     "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
     "name": "com.kytheos/mcp",
     "description": "Kytheos security checks: scams, domain security, lookalikes, prompts, MCP configs.",
     "version": "0.1.0",
     "remotes": [{ "type": "streamable-http", "url": "https://mcp.kytheos.com/mcp" }]
   }
   ```

   The description must stay under 100 characters. When the CLI ships on a package registry, add a
   `packages` entry for it (for npm, `mcpName` in `package.json` must equal the server name; for a
   `.mcpb` bundle, a release URL and its SHA-256).
4. `mcp-publisher validate`, then `mcp-publisher login dns --domain kytheos.com --private-key <key>`
   and `mcp-publisher publish`. Each of these is a separate approval.
