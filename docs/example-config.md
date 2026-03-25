# Sample configuration

For the upstream sample configuration file, see [this documentation](https://developers.openai.com/codex/config-sample).

## Agent Trust example

This branch adds an optional Agent Trust registry integration for managed MCP servers, standalone skills, and plugins.

```toml
[agent_trust]
enabled = true
registry_url = "https://agent-trust-registry.fly.dev"
request_timeout_sec = 10

[mcp_servers.docs]
command = "node"
args = ["server.js"]

[mcp_servers.docs.agent_trust]
manifest_path = "/Users/alice/project/agent-trust/component-manifest.json"
```

Standalone skills and plugin bundles do not need an explicit config entry when they place their manifest at `agents/component-manifest.json`.
