use crate::config::Config;
use crate::config::ConfigToml;
use crate::config::find_codex_home;
use crate::config::types::AgentTrustConfig;
use crate::config::types::ManagedComponentConfig;
use crate::default_client::build_reqwest_client;
use crate::plugins::LoadedPlugin;
use crate::skills::SkillMetadata;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signature;
use ed25519_dalek::VerifyingKey;
use ed25519_dalek::pkcs8::DecodePublicKey;
use serde::Deserialize;
use serde_json::Map as JsonMap;
use serde_json::Value as JsonValue;
use sha2::Digest;
use sha2::Sha256;
use std::env;
use std::fmt;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

pub const DEFAULT_REGISTRY_URL: &str = "https://agent-trust-registry.fly.dev";
pub const COMPONENT_MANIFEST_DIR: &str = "agents";
pub const COMPONENT_MANIFEST_FILENAME: &str = "component-manifest.json";
pub const PINNED_KEY_DIR: &str = "agent-trust";
pub const PINNED_KEY_FILENAME: &str = "registry-key.pem";
pub const PIN_DIR_OVERRIDE_ENV: &str = "CODEX_AGENT_TRUST_PIN_DIR";
const DSSE_PREFIX: &str = "DSSEv1";
const TRUST_CERTIFICATE_PAYLOAD_TYPE: &str = "application/vnd.aegis-protocol.trustcertificate+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentTrustStatus {
    Unmanaged,
    Verified,
    Warning(String),
    Failed(String),
}

impl AgentTrustStatus {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Unmanaged => "unmanaged",
            Self::Verified => "verified",
            Self::Warning(_) => "warned",
            Self::Failed(_) => "failed",
        }
    }

    pub fn message(&self) -> Option<&str> {
        match self {
            Self::Warning(message) | Self::Failed(message) => Some(message.as_str()),
            Self::Unmanaged | Self::Verified => None,
        }
    }

    pub fn allows_loading(&self) -> bool {
        !matches!(self, Self::Failed(_))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AgentTrustError {
    #[error("failed to read manifest `{path}`: {source}")]
    ReadManifest {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse manifest `{path}`: {source}")]
    ParseManifest {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("manifest `{path}` is missing a valid component identity")]
    InvalidManifestIdentity { path: PathBuf },

    #[error("invalid agent trust registry URL `{url}`: {source}")]
    InvalidRegistryUrl {
        url: String,
        #[source]
        source: url::ParseError,
    },

    #[error("failed to build agent trust registry request URL: {0}")]
    InvalidVerifyUrl(url::ParseError),

    #[error("agent trust verification request failed: {0}")]
    Request(#[from] reqwest::Error),

    #[error("agent trust registry returned HTTP {status}: {body}")]
    UnexpectedStatus {
        status: reqwest::StatusCode,
        body: String,
    },

    #[error("agent trust registry did not find the component")]
    NotFound,

    #[error("agent trust digest mismatch: expected sha256:{expected}, got {provided}")]
    DigestMismatch { expected: String, provided: String },

    #[error("agent trust verification denied the component: {0}")]
    Denied(String),

    #[error("failed to run blocking verification thread")]
    ThreadJoin,

    #[error("agent trust registry omitted the trust certificate")]
    MissingCertificate,

    #[error("agent trust registry returned a malformed trust certificate: {0}")]
    MalformedCertificate(String),

    #[error("agent trust registry public key was not pinned and could not be fetched: {0}")]
    IdentityFetch(String),

    #[error(
        "agent trust registry public key changed; pinned `{pinned_fingerprint}`, server now offers `{server_fingerprint}`"
    )]
    PinnedKeyMismatch {
        pinned_fingerprint: String,
        server_fingerprint: String,
    },

    #[error("agent trust failed to read pinned registry key `{path}`: {source}")]
    ReadPinnedKey {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("agent trust failed to write pinned registry key `{path}`: {source}")]
    WritePinnedKey {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("agent trust could not resolve the pinned key directory: {0}")]
    PinDir(String),

    #[error("agent trust DSSE verification failed: {0}")]
    DsseVerification(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestIdentity {
    namespace: String,
    name: String,
    version: String,
}

impl fmt::Display for ManifestIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}@{}", self.namespace, self.name, self.version)
    }
}

#[derive(Debug, Deserialize)]
struct ManifestIdentityRef {
    namespace: String,
    name: String,
    version: String,
}

#[derive(Debug, Deserialize)]
struct ManifestSubject {
    #[serde(rename = "type")]
    subject_type: String,
    namespace: String,
    name: String,
    version: String,
}

#[derive(Debug, Deserialize)]
struct ComponentManifest {
    subject: Option<ManifestSubject>,
    component: Option<ManifestIdentityRef>,
}

#[derive(Debug, Deserialize)]
struct VerifyResponse {
    found: bool,
    reason: Option<String>,
    expected: Option<String>,
    provided: Option<String>,
    verification: Option<VerificationSummary>,
    certificate: Option<JsonValue>,
}

#[derive(Debug, Deserialize)]
struct IdentityResponse {
    #[serde(rename = "publicKeyPem")]
    public_key_pem: String,
}

#[derive(Debug, Deserialize)]
struct VerificationSummary {
    decision: String,
    #[serde(default)]
    checks: Vec<VerificationCheck>,
}

#[derive(Debug, Deserialize)]
struct VerificationCheck {
    code: String,
    status: String,
}

pub fn component_manifest_path(component_root: &Path) -> PathBuf {
    component_root
        .join(COMPONENT_MANIFEST_DIR)
        .join(COMPONENT_MANIFEST_FILENAME)
}

pub fn agent_trust_config_from_stack(
    config_layer_stack: &crate::config_loader::ConfigLayerStack,
) -> AgentTrustConfig {
    config_layer_stack
        .effective_config()
        .clone()
        .try_into::<ConfigToml>()
        .ok()
        .and_then(|cfg| cfg.agent_trust)
        .unwrap_or_default()
}

pub fn mcp_server_status(config: &Config, server: &crate::config::types::McpServerConfig) -> AgentTrustStatus {
    if !config.agent_trust.enabled {
        return AgentTrustStatus::Unmanaged;
    }

    let Some(managed) = server.agent_trust.as_ref() else {
        return AgentTrustStatus::Unmanaged;
    };

    verify_managed_component_blocking(&config.agent_trust, managed)
}

pub fn plugin_status(config: &AgentTrustConfig, plugin: &LoadedPlugin) -> AgentTrustStatus {
    if !config.enabled {
        return AgentTrustStatus::Unmanaged;
    }

    let manifest_path = component_manifest_path(plugin.root.as_path());
    if !manifest_path.is_file() {
        return AgentTrustStatus::Unmanaged;
    }

    verify_manifest_path_blocking(config, &manifest_path)
}

pub fn skill_status(config: &AgentTrustConfig, skill: &SkillMetadata) -> AgentTrustStatus {
    if !config.enabled {
        return AgentTrustStatus::Unmanaged;
    }

    let Some(skill_root) = skill.path_to_skills_md.parent() else {
        return AgentTrustStatus::Unmanaged;
    };
    let manifest_path = component_manifest_path(skill_root);
    if !manifest_path.is_file() {
        return AgentTrustStatus::Unmanaged;
    }

    verify_manifest_path_blocking(config, &manifest_path)
}

pub fn verify_managed_component_blocking(
    config: &AgentTrustConfig,
    managed: &ManagedComponentConfig,
) -> AgentTrustStatus {
    verify_manifest_path_blocking(config, managed.manifest_path.as_path())
}

pub fn verify_manifest_path_blocking(
    config: &AgentTrustConfig,
    manifest_path: &Path,
) -> AgentTrustStatus {
    if !config.enabled {
        return AgentTrustStatus::Unmanaged;
    }

    let config = config.clone();
    let manifest_path = manifest_path.to_path_buf();
    let handle = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| AgentTrustError::Denied(err.to_string()))?;
        runtime.block_on(verify_manifest_path(&config, &manifest_path))
    });

    match handle.join() {
        Ok(Ok(result)) => result,
        Ok(Err(err)) => AgentTrustStatus::Failed(err.to_string()),
        Err(_) => AgentTrustStatus::Failed(AgentTrustError::ThreadJoin.to_string()),
    }
}

async fn verify_manifest_path(
    config: &AgentTrustConfig,
    manifest_path: &Path,
) -> Result<AgentTrustStatus, AgentTrustError> {
    let manifest_bytes = fs::read(manifest_path).map_err(|source| AgentTrustError::ReadManifest {
        path: manifest_path.to_path_buf(),
        source,
    })?;
    let manifest_value: JsonValue =
        serde_json::from_slice(&manifest_bytes).map_err(|source| AgentTrustError::ParseManifest {
            path: manifest_path.to_path_buf(),
            source,
        })?;
    let identity =
        manifest_identity(&manifest_value, manifest_path).ok_or_else(|| AgentTrustError::InvalidManifestIdentity {
            path: manifest_path.to_path_buf(),
        })?;
    let digest = manifest_digest(&manifest_value);
    let verify_url = build_verify_url(config, &identity, &digest)?;
    let client = build_reqwest_client();
    let response = client
        .get(verify_url)
        .timeout(Duration::from_secs_f64(config.request_timeout_sec))
        .send()
        .await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(AgentTrustError::UnexpectedStatus { status, body });
    }

    let verify: VerifyResponse = response.json().await?;
    if !verify.found {
        if verify.reason.as_deref() == Some("digest-mismatch") {
            return Err(AgentTrustError::DigestMismatch {
                expected: verify.expected.unwrap_or_default(),
                provided: verify.provided.unwrap_or_else(|| format!("sha256:{digest}")),
            });
        }
        return Err(AgentTrustError::NotFound);
    }

    let verification = verify
        .verification
        .ok_or_else(|| AgentTrustError::Denied("registry response omitted verification".to_string()))?;
    let message = flagged_checks_message(&verification);

    // Spec §10.4 item 4: when the registry returns a TrustCertificate, the client
    // MUST verify the server envelope locally against a pinned public key. If the
    // certificate is omitted (e.g. legacy or stub registry) we fall back to trusting
    // the live verification decision alone.
    if let Some(certificate) = verify.certificate.as_ref() {
        verify_trust_certificate(&client, config, certificate, &identity, &digest).await?;
    }

    match verification.decision.as_str() {
        "allow" => Ok(AgentTrustStatus::Verified),
        "warn" => Ok(AgentTrustStatus::Warning(
            message.unwrap_or_else(|| "registry returned warning".to_string()),
        )),
        "deny" => Err(AgentTrustError::Denied(
            message.unwrap_or_else(|| "registry denied the component".to_string()),
        )),
        other => Err(AgentTrustError::Denied(format!(
            "registry returned unexpected decision `{other}`"
        ))),
    }
}

async fn verify_trust_certificate(
    client: &reqwest::Client,
    config: &AgentTrustConfig,
    certificate: &JsonValue,
    expected_identity: &ManifestIdentity,
    expected_manifest_digest: &str,
) -> Result<(), AgentTrustError> {
    let envelope = certificate
        .get("serverEnvelope")
        .ok_or(AgentTrustError::MissingCertificate)?;

    let pinned_pem = ensure_pinned_registry_key(client, config).await?;
    verify_dsse_envelope(envelope, &pinned_pem)?;

    // Defense-in-depth: confirm the signed payload binds to the same component
    // identity and manifest digest the client requested. The DSSE signature alone
    // only proves the registry signed *something*; this anchors the signature to
    // the specific verify request that triggered it.
    let payload_certificate = decode_envelope_payload(envelope)?;
    enforce_certificate_subject(&payload_certificate, expected_identity)?;
    enforce_certificate_manifest_digest(&payload_certificate, expected_manifest_digest)?;
    Ok(())
}

fn pin_directory() -> Result<PathBuf, AgentTrustError> {
    if let Ok(override_dir) = env::var(PIN_DIR_OVERRIDE_ENV)
        && !override_dir.is_empty()
    {
        return Ok(PathBuf::from(override_dir));
    }
    let codex_home = find_codex_home().map_err(|err| AgentTrustError::PinDir(err.to_string()))?;
    Ok(codex_home.join(PINNED_KEY_DIR))
}

pub fn pinned_key_path() -> Result<PathBuf, AgentTrustError> {
    Ok(pin_directory()?.join(PINNED_KEY_FILENAME))
}

async fn ensure_pinned_registry_key(
    client: &reqwest::Client,
    config: &AgentTrustConfig,
) -> Result<String, AgentTrustError> {
    let pin_path = pinned_key_path()?;
    let fetched_pem = fetch_server_identity(client, config).await?;

    if pin_path.is_file() {
        let pinned_pem = fs::read_to_string(&pin_path).map_err(|source| {
            AgentTrustError::ReadPinnedKey {
                path: pin_path.clone(),
                source,
            }
        })?;
        let pinned_key = parse_public_key_pem(&pinned_pem)?;
        let fetched_key = parse_public_key_pem(&fetched_pem)?;
        if pinned_key.to_bytes() != fetched_key.to_bytes() {
            return Err(AgentTrustError::PinnedKeyMismatch {
                pinned_fingerprint: fingerprint_public_key(&pinned_key),
                server_fingerprint: fingerprint_public_key(&fetched_key),
            });
        }
        return Ok(pinned_pem);
    }

    // TOFU: validate the fetched key parses, then persist it.
    let _ = parse_public_key_pem(&fetched_pem)?;
    if let Some(parent) = pin_path.parent() {
        fs::create_dir_all(parent).map_err(|source| AgentTrustError::WritePinnedKey {
            path: pin_path.clone(),
            source,
        })?;
    }
    fs::write(&pin_path, fetched_pem.as_bytes()).map_err(|source| {
        AgentTrustError::WritePinnedKey {
            path: pin_path.clone(),
            source,
        }
    })?;
    Ok(fetched_pem)
}

async fn fetch_server_identity(
    client: &reqwest::Client,
    config: &AgentTrustConfig,
) -> Result<String, AgentTrustError> {
    let base = Url::parse(config.registry_url.as_str()).map_err(|source| {
        AgentTrustError::InvalidRegistryUrl {
            url: config.registry_url.clone(),
            source,
        }
    })?;
    let identity_url = base
        .join("identity")
        .map_err(AgentTrustError::InvalidVerifyUrl)?;
    let response = client
        .get(identity_url)
        .timeout(Duration::from_secs_f64(config.request_timeout_sec))
        .send()
        .await
        .map_err(|err| AgentTrustError::IdentityFetch(err.to_string()))?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(AgentTrustError::IdentityFetch(format!(
            "HTTP {status}: {body}"
        )));
    }

    let identity: IdentityResponse = response
        .json()
        .await
        .map_err(|err| AgentTrustError::IdentityFetch(err.to_string()))?;
    if identity.public_key_pem.trim().is_empty() {
        return Err(AgentTrustError::IdentityFetch(
            "registry returned an empty publicKeyPem".to_string(),
        ));
    }
    Ok(identity.public_key_pem)
}

fn parse_public_key_pem(pem: &str) -> Result<VerifyingKey, AgentTrustError> {
    VerifyingKey::from_public_key_pem(pem).map_err(|err| {
        AgentTrustError::DsseVerification(format!("invalid Ed25519 public key PEM: {err}"))
    })
}

fn fingerprint_public_key(key: &VerifyingKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.to_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("sha256:{hex}")
}

fn verify_dsse_envelope(envelope: &JsonValue, public_key_pem: &str) -> Result<(), AgentTrustError> {
    let payload_type = envelope
        .get("payloadType")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            AgentTrustError::MalformedCertificate(
                "serverEnvelope is missing payloadType".to_string(),
            )
        })?;
    if payload_type != TRUST_CERTIFICATE_PAYLOAD_TYPE {
        return Err(AgentTrustError::MalformedCertificate(format!(
            "unexpected serverEnvelope payloadType `{payload_type}`"
        )));
    }
    let payload_b64 = envelope
        .get("payload")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            AgentTrustError::MalformedCertificate(
                "serverEnvelope is missing payload".to_string(),
            )
        })?;
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()).map_err(|err| {
        AgentTrustError::MalformedCertificate(format!("invalid base64url payload: {err}"))
    })?;
    let signatures = envelope
        .get("signatures")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            AgentTrustError::MalformedCertificate(
                "serverEnvelope is missing signatures".to_string(),
            )
        })?;
    if signatures.is_empty() {
        return Err(AgentTrustError::MalformedCertificate(
            "serverEnvelope contains no signatures".to_string(),
        ));
    }

    let pae = build_dsse_pae(payload_type, &payload_bytes);
    let verifying_key = parse_public_key_pem(public_key_pem)?;

    for signature_value in signatures {
        let sig_b64 = signature_value
            .get("sig")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                AgentTrustError::MalformedCertificate(
                    "serverEnvelope signature missing `sig`".to_string(),
                )
            })?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64.as_bytes())
            .map_err(|err| {
                AgentTrustError::MalformedCertificate(format!("invalid base64url signature: {err}"))
            })?;
        let signature = Signature::from_slice(&sig_bytes).map_err(|err| {
            AgentTrustError::DsseVerification(format!("malformed Ed25519 signature: {err}"))
        })?;
        if verifying_key.verify_strict(&pae, &signature).is_ok() {
            return Ok(());
        }
    }

    Err(AgentTrustError::DsseVerification(
        "no DSSE signature verified against the pinned registry key".to_string(),
    ))
}

fn build_dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "{DSSE_PREFIX} {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut pae = Vec::with_capacity(header.len() + payload.len());
    pae.extend_from_slice(header.as_bytes());
    pae.extend_from_slice(payload);
    pae
}

fn decode_envelope_payload(envelope: &JsonValue) -> Result<JsonValue, AgentTrustError> {
    let payload_b64 = envelope
        .get("payload")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            AgentTrustError::MalformedCertificate(
                "serverEnvelope is missing payload".to_string(),
            )
        })?;
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()).map_err(|err| {
        AgentTrustError::MalformedCertificate(format!("invalid base64url payload: {err}"))
    })?;
    serde_json::from_slice(&payload_bytes).map_err(|err| {
        AgentTrustError::MalformedCertificate(format!("payload is not valid JSON: {err}"))
    })
}

fn enforce_certificate_subject(
    payload: &JsonValue,
    expected: &ManifestIdentity,
) -> Result<(), AgentTrustError> {
    let subject = payload.get("subject").ok_or_else(|| {
        AgentTrustError::MalformedCertificate("certificate payload is missing subject".to_string())
    })?;
    let namespace = subject
        .get("namespace")
        .and_then(JsonValue::as_str)
        .unwrap_or_default();
    let name = subject
        .get("name")
        .and_then(JsonValue::as_str)
        .unwrap_or_default();
    let version = subject
        .get("version")
        .and_then(JsonValue::as_str)
        .unwrap_or_default();
    if namespace != expected.namespace || name != expected.name || version != expected.version {
        return Err(AgentTrustError::MalformedCertificate(format!(
            "certificate subject `{namespace}/{name}@{version}` does not match requested `{expected}`"
        )));
    }
    Ok(())
}

fn enforce_certificate_manifest_digest(
    payload: &JsonValue,
    expected_digest: &str,
) -> Result<(), AgentTrustError> {
    let signed_manifest = payload.get("signedManifest").ok_or_else(|| {
        AgentTrustError::MalformedCertificate(
            "certificate payload is missing signedManifest".to_string(),
        )
    })?;
    let manifest_digest = signed_manifest
        .get("objectDigest")
        .and_then(|digest| digest.get("value"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            AgentTrustError::MalformedCertificate(
                "signedManifest.objectDigest.value is missing".to_string(),
            )
        })?;
    if manifest_digest != expected_digest {
        return Err(AgentTrustError::DigestMismatch {
            expected: format!("sha256:{expected_digest}"),
            provided: format!("sha256:{manifest_digest}"),
        });
    }
    Ok(())
}

fn build_verify_url(
    config: &AgentTrustConfig,
    identity: &ManifestIdentity,
    digest: &str,
) -> Result<Url, AgentTrustError> {
    let base = Url::parse(config.registry_url.as_str()).map_err(|source| {
        AgentTrustError::InvalidRegistryUrl {
            url: config.registry_url.clone(),
            source,
        }
    })?;
    let mut url = base
        .join(&format!(
            "verify/{}/{}/{}",
            identity.namespace, identity.name, identity.version
        ))
        .map_err(AgentTrustError::InvalidVerifyUrl)?;
    url.query_pairs_mut()
        .append_pair("digest", &format!("sha256:{digest}"));
    Ok(url)
}

fn manifest_identity(manifest: &JsonValue, manifest_path: &Path) -> Option<ManifestIdentity> {
    let parsed: ComponentManifest = serde_json::from_value(manifest.clone()).map_err(|source| {
        AgentTrustError::ParseManifest {
            path: manifest_path.to_path_buf(),
            source,
        }
    }).ok()?;

    if let Some(subject) = parsed.subject
        && subject.subject_type == "component"
    {
        return Some(ManifestIdentity {
            namespace: subject.namespace,
            name: subject.name,
            version: subject.version,
        });
    }

    parsed.component.map(|component| ManifestIdentity {
        namespace: component.namespace,
        name: component.name,
        version: component.version,
    })
}

fn manifest_digest(manifest: &JsonValue) -> String {
    let canonical = canonicalize_json(manifest);
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn canonicalize_json(value: &JsonValue) -> String {
    serde_json::to_string(&canonicalize_json_value(value)).expect("canonical JSON should serialize")
}

fn canonicalize_json_value(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Array(items) => {
            JsonValue::Array(items.iter().map(canonicalize_json_value).collect())
        }
        JsonValue::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|(left, _), (right, _)| left.cmp(right));
            let mut sorted = JsonMap::with_capacity(map.len());
            for (key, child) in entries {
                sorted.insert(key.clone(), canonicalize_json_value(child));
            }
            JsonValue::Object(sorted)
        }
        _ => value.clone(),
    }
}

fn flagged_checks_message(verification: &VerificationSummary) -> Option<String> {
    let flagged: Vec<String> = verification
        .checks
        .iter()
        .filter(|check| check.status != "passed")
        .map(|check| format!("{}={}", check.code, check.status))
        .collect();
    (!flagged.is_empty()).then(|| flagged.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::pkcs8::EncodePublicKey;
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use pretty_assertions::assert_eq;
    use serial_test::serial;
    use tempfile::TempDir;
    use wiremock::Mock;
    use wiremock::MockServer;
    use wiremock::ResponseTemplate;
    use wiremock::matchers::method;
    use wiremock::matchers::path;
    use wiremock::matchers::query_param;

    fn sample_manifest() -> &'static str {
        r#"{
  "kind": "ComponentManifest",
  "subject": {
    "type": "component",
    "namespace": "examples",
    "name": "sample-mcp-server",
    "version": "0.1.0"
  },
  "component": {
    "namespace": "examples",
    "name": "sample-mcp-server",
    "version": "0.1.0"
  }
}"#
    }

    fn write_manifest(tmp: &TempDir) -> PathBuf {
        let path = tmp.path().join(COMPONENT_MANIFEST_FILENAME);
        fs::write(&path, sample_manifest()).expect("write manifest");
        path
    }

    #[test]
    fn canonical_json_sorts_object_keys() {
        let value = serde_json::json!({
            "b": 2,
            "a": { "d": 4, "c": 3 },
        });
        assert_eq!(canonicalize_json(&value), r#"{"a":{"c":3,"d":4},"b":2}"#);
    }

    #[test]
    fn manifest_digest_matches_prototype_reference() {
        let value: JsonValue = serde_json::from_str(sample_manifest()).expect("parse manifest");
        assert_eq!(
            manifest_digest(&value),
            "4137ed16b0d2e10d9cca50a0d8a503beec02d8ddcef18efe0c44d96f408f2195"
        );
    }

    #[tokio::test]
    async fn verify_manifest_path_allows_on_allow_decision() {
        let server = MockServer::start().await;
        let tmp = TempDir::new().expect("tempdir");
        let manifest_path = write_manifest(&tmp);
        let value: JsonValue = serde_json::from_str(sample_manifest()).expect("parse manifest");
        let digest = manifest_digest(&value);

        Mock::given(method("GET"))
            .and(path("/verify/examples/sample-mcp-server/0.1.0"))
            .and(query_param("digest", format!("sha256:{digest}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "found": true,
                "verification": {
                    "decision": "allow",
                    "checks": []
                }
            })))
            .mount(&server)
            .await;

        let status = verify_manifest_path(
            &AgentTrustConfig {
                enabled: true,
                registry_url: server.uri(),
                request_timeout_sec: 5.0,
            },
            &manifest_path,
        )
        .await
        .expect("verification should pass");
        assert_eq!(status, AgentTrustStatus::Verified);
    }

    #[tokio::test]
    async fn verify_manifest_path_denies_digest_mismatch() {
        let server = MockServer::start().await;
        let tmp = TempDir::new().expect("tempdir");
        let manifest_path = write_manifest(&tmp);

        Mock::given(method("GET"))
            .and(path("/verify/examples/sample-mcp-server/0.1.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "found": false,
                "reason": "digest-mismatch",
                "expected": "deadbeef",
                "provided": "sha256:beadfeed"
            })))
            .mount(&server)
            .await;

        let err = verify_manifest_path(
            &AgentTrustConfig {
                enabled: true,
                registry_url: server.uri(),
                request_timeout_sec: 5.0,
            },
            &manifest_path,
        )
        .await
        .expect_err("verification should fail");
        assert!(err.to_string().contains("digest mismatch"));
    }

    /// RAII guard that sets `CODEX_AGENT_TRUST_PIN_DIR` to a tempdir on
    /// construction and clears it on drop. Tests using this guard MUST be
    /// `#[serial]` because the env var is process-global.
    struct PinDirGuard {
        _dir: TempDir,
    }

    impl PinDirGuard {
        fn new() -> Self {
            let dir = TempDir::new().expect("pin tempdir");
            // SAFETY: tests serialized via #[serial] so no concurrent env mutation.
            unsafe {
                std::env::set_var(PIN_DIR_OVERRIDE_ENV, dir.path());
            }
            Self { _dir: dir }
        }

        fn path(&self) -> &Path {
            self._dir.path()
        }
    }

    impl Drop for PinDirGuard {
        fn drop(&mut self) {
            // SAFETY: tests serialized via #[serial].
            unsafe {
                std::env::remove_var(PIN_DIR_OVERRIDE_ENV);
            }
        }
    }

    fn fixed_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn alternate_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn public_key_pem(signing_key: &SigningKey) -> String {
        signing_key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("encode public key as PEM")
    }

    /// Build a synthetic TrustCertificate body and DSSE-sign it with `signing_key`.
    /// `manifest_digest_value` is embedded into `signedManifest.objectDigest.value`
    /// so that the verifier can confirm end-to-end binding.
    fn sign_certificate(
        signing_key: &SigningKey,
        manifest_digest_value: &str,
    ) -> JsonValue {
        let certificate_body = serde_json::json!({
            "kind": "TrustCertificate",
            "subject": {
                "type": "component",
                "namespace": "examples",
                "name": "sample-mcp-server",
                "version": "0.1.0"
            },
            "signedManifest": {
                "objectDigest": {
                    "algorithm": "sha256",
                    "value": manifest_digest_value
                }
            }
        });
        let canonical = canonicalize_json(&certificate_body);
        let payload_bytes = canonical.into_bytes();
        let pae = build_dsse_pae(TRUST_CERTIFICATE_PAYLOAD_TYPE, &payload_bytes);
        let signature = signing_key.sign(&pae);

        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

        serde_json::json!({
            "kind": "TrustCertificate",
            "subject": certificate_body["subject"].clone(),
            "signedManifest": certificate_body["signedManifest"].clone(),
            "serverEnvelope": {
                "envelopeType": "dsse",
                "payloadType": TRUST_CERTIFICATE_PAYLOAD_TYPE,
                "payload": payload_b64,
                "signatures": [{ "sig": sig_b64 }]
            }
        })
    }

    async fn mount_identity(server: &MockServer, public_key: &str) {
        Mock::given(method("GET"))
            .and(path("/identity"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "publicKeyPem": public_key,
                "identity": {"type": "test", "issuer": "test", "subject": "test"},
                "serverVersion": "0.1.0"
            })))
            .mount(server)
            .await;
    }

    use ed25519_dalek::Signer;

    #[tokio::test]
    #[serial]
    async fn verify_manifest_path_accepts_valid_dsse_certificate() {
        let server = MockServer::start().await;
        let pin_dir = PinDirGuard::new();

        let signing_key = fixed_signing_key();
        let pem = public_key_pem(&signing_key);

        let tmp = TempDir::new().expect("manifest tempdir");
        let manifest_path = write_manifest(&tmp);
        let manifest_value: JsonValue = serde_json::from_str(sample_manifest()).expect("manifest");
        let digest = manifest_digest(&manifest_value);
        let certificate = sign_certificate(&signing_key, &digest);

        mount_identity(&server, &pem).await;
        Mock::given(method("GET"))
            .and(path("/verify/examples/sample-mcp-server/0.1.0"))
            .and(query_param("digest", format!("sha256:{digest}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "found": true,
                "verification": {"decision": "allow", "checks": []},
                "certificate": certificate
            })))
            .mount(&server)
            .await;

        let status = verify_manifest_path(
            &AgentTrustConfig {
                enabled: true,
                registry_url: server.uri(),
                request_timeout_sec: 5.0,
            },
            &manifest_path,
        )
        .await
        .expect("verification should pass");
        assert_eq!(status, AgentTrustStatus::Verified);

        // TOFU side effect: pinned key file written.
        let pinned = fs::read_to_string(pin_dir.path().join(PINNED_KEY_FILENAME))
            .expect("pinned key file written");
        assert_eq!(pinned, pem);
    }

    #[tokio::test]
    #[serial]
    async fn verify_manifest_path_rejects_dsse_signed_with_wrong_key() {
        let server = MockServer::start().await;
        let _pin_dir = PinDirGuard::new();

        let registry_key = fixed_signing_key();
        let attacker_key = alternate_signing_key();
        let pem = public_key_pem(&registry_key);

        let tmp = TempDir::new().expect("manifest tempdir");
        let manifest_path = write_manifest(&tmp);
        let manifest_value: JsonValue = serde_json::from_str(sample_manifest()).expect("manifest");
        let digest = manifest_digest(&manifest_value);
        // Certificate signed by an attacker key the registry has not endorsed.
        let certificate = sign_certificate(&attacker_key, &digest);

        mount_identity(&server, &pem).await;
        Mock::given(method("GET"))
            .and(path("/verify/examples/sample-mcp-server/0.1.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "found": true,
                "verification": {"decision": "allow", "checks": []},
                "certificate": certificate
            })))
            .mount(&server)
            .await;

        let err = verify_manifest_path(
            &AgentTrustConfig {
                enabled: true,
                registry_url: server.uri(),
                request_timeout_sec: 5.0,
            },
            &manifest_path,
        )
        .await
        .expect_err("verification should fail");
        assert!(
            err.to_string().contains("DSSE verification failed"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn verify_manifest_path_detects_pinned_key_rotation() {
        let server = MockServer::start().await;
        let pin_dir = PinDirGuard::new();

        // Pre-pin a different key (simulating an earlier TOFU on a different server).
        let prior_key = fixed_signing_key();
        fs::create_dir_all(pin_dir.path()).expect("create pin dir");
        fs::write(
            pin_dir.path().join(PINNED_KEY_FILENAME),
            public_key_pem(&prior_key),
        )
        .expect("write pinned key");

        let new_key = alternate_signing_key();
        let pem = public_key_pem(&new_key);

        let tmp = TempDir::new().expect("manifest tempdir");
        let manifest_path = write_manifest(&tmp);
        let manifest_value: JsonValue = serde_json::from_str(sample_manifest()).expect("manifest");
        let digest = manifest_digest(&manifest_value);
        let certificate = sign_certificate(&new_key, &digest);

        mount_identity(&server, &pem).await;
        Mock::given(method("GET"))
            .and(path("/verify/examples/sample-mcp-server/0.1.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "found": true,
                "verification": {"decision": "allow", "checks": []},
                "certificate": certificate
            })))
            .mount(&server)
            .await;

        let err = verify_manifest_path(
            &AgentTrustConfig {
                enabled: true,
                registry_url: server.uri(),
                request_timeout_sec: 5.0,
            },
            &manifest_path,
        )
        .await
        .expect_err("verification should fail");
        assert!(
            err.to_string().contains("public key changed"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn verify_manifest_path_rejects_certificate_without_envelope() {
        let server = MockServer::start().await;
        let _pin_dir = PinDirGuard::new();

        let tmp = TempDir::new().expect("manifest tempdir");
        let manifest_path = write_manifest(&tmp);
        let manifest_value: JsonValue = serde_json::from_str(sample_manifest()).expect("manifest");
        let digest = manifest_digest(&manifest_value);

        Mock::given(method("GET"))
            .and(path("/verify/examples/sample-mcp-server/0.1.0"))
            .and(query_param("digest", format!("sha256:{digest}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "found": true,
                "verification": {"decision": "allow", "checks": []},
                "certificate": {"kind": "TrustCertificate"}
            })))
            .mount(&server)
            .await;

        let err = verify_manifest_path(
            &AgentTrustConfig {
                enabled: true,
                registry_url: server.uri(),
                request_timeout_sec: 5.0,
            },
            &manifest_path,
        )
        .await
        .expect_err("verification should fail");
        assert!(
            err.to_string().contains("omitted the trust certificate"),
            "unexpected error: {err}"
        );
    }
}
