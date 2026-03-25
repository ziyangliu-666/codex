# Agent Trust Integration

This branch adds an optional Agent Trust verification layer on top of Codex `rust-v0.116.0`.

## Registry

Managed components are verified against an Agent Trust registry before Codex enables them.

- Default registry: `https://agent-trust-registry.fly.dev`
- Override: `[agent_trust].registry_url` in `~/.codex/config.toml`

This integration trusts the registry's live HTTPS response. It does not pin the server public key and does not verify `serverEnvelope` locally.

## Configuration

Enable Agent Trust in `~/.codex/config.toml`:

```toml
[agent_trust]
enabled = true
registry_url = "https://agent-trust-registry.fly.dev"
request_timeout_sec = 10
```

Directly configured MCP servers can opt into verification by attaching a manifest path:

```toml
[mcp_servers.docs]
command = "echo"
args = ["hello"]

[mcp_servers.docs.agent_trust]
manifest_path = "/absolute/path/to/component-manifest.json"
```

`manifest_path` may also be provided at add time:

```shell
codex mcp add docs --agent-trust-manifest /absolute/path/to/component-manifest.json -- echo hello
```

## Manifest discovery

Managed component identity comes from the local `component-manifest.json`.

- Direct MCP: explicit `manifest_path`
- Standalone skill: `<skill_root>/agents/component-manifest.json`
- Plugin bundle: `<plugin_root>/agents/component-manifest.json`

Codex reads `subject` first and falls back to `component` for `namespace`, `name`, and `version`.

## Verification behavior

Codex canonicalizes the local manifest JSON, computes a SHA-256 digest, and calls:

```text
GET /verify/:namespace/:name/:version?digest=sha256:...
```

The registry result controls whether the component can load:

- `allow`: load the component
- `warn`: load the component and surface a warning
- `deny`: block the component
- `found=false`, digest mismatch, request failure, timeout, or non-200: block the component

Managed components fail closed. Unmanaged components keep existing Codex behavior.

## Verification lifecycle

- MCP servers: verified on `mcp add` when a manifest is provided, and verified again before startup/load
- Plugins: verified during install and verified again before payload load
- Standalone skills: verified when discovered/loaded

## User-visible status

`codex mcp list --json` and `codex mcp get --json` include:

- `agent_trust_status`
- `agent_trust_message`

Possible statuses are `unmanaged`, `verified`, `warned`, and `failed`.
