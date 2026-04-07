# Agent Trust Integration

This branch adds an optional Agent Trust verification layer on top of Codex `rust-v0.116.0`.

## Registry

Managed components are verified against an Agent Trust registry before Codex enables them.

- Default registry: `https://agent-trust-registry.fly.dev`
- Override: `[agent_trust].registry_url` in `~/.codex/config.toml`

When the registry returns a `TrustCertificate` in the `/verify` response, Codex
verifies its `serverEnvelope` locally as a DSSE Ed25519 signature against a
pinned registry public key (see [Server identity & DSSE verification](#server-identity--dsse-verification)
below). If the registry omits the certificate (legacy/stub deployments) Codex
falls back to trusting the live `/verify` decision alone.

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

## Server identity & DSSE verification

When the registry returns `certificate.serverEnvelope` in a `/verify` response,
Codex performs additional offline-style checks before accepting the component:

1. Fetch `GET /identity` to obtain the registry's `publicKeyPem`.
2. Trust-on-first-use (TOFU): if no key is pinned yet, persist the fetched key
   to `<CODEX_HOME>/agent-trust/registry-key.pem`. On subsequent verifications,
   compare the freshly-fetched key against the pinned one and fail if they
   differ.
3. Reconstruct the DSSE pre-authentication encoding from
   `serverEnvelope.payloadType` and the base64url-decoded `payload`, then
   Ed25519-verify each entry in `serverEnvelope.signatures` against the pinned
   key. At least one signature must verify.
4. Decode the signed payload and confirm:
   - `subject.{namespace,name,version}` matches the component being verified;
   - `signedManifest.objectDigest.value` matches the SHA-256 of the local
     canonical manifest (the same digest sent in the `?digest=` query).

Any failure in steps 1–4 surfaces as an `AgentTrustStatus::Failed` and blocks
component loading. The pin directory can be overridden for tests via the
`CODEX_AGENT_TRUST_PIN_DIR` environment variable.

What is still **not** implemented in this branch:

- Transparency-log inclusion-proof verification for the `publicationProofs`
  bundle (Spec §6 trust-anchor binding layer).
- Periodic background revocation re-check while a verified component remains
  loaded.

## User-visible status

`codex mcp list --json` and `codex mcp get --json` include:

- `agent_trust_status`
- `agent_trust_message`

Possible statuses are `unmanaged`, `verified`, `warned`, and `failed`.
