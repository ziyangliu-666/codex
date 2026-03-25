use crate::config::Config;
use crate::config::ConfigToml;
use crate::config::types::AgentTrustConfig;
use crate::config::types::ManagedComponentConfig;
use crate::default_client::build_reqwest_client;
use crate::plugins::LoadedPlugin;
use crate::skills::SkillMetadata;
use serde::Deserialize;
use serde_json::Map as JsonMap;
use serde_json::Value as JsonValue;
use sha2::Digest;
use sha2::Sha256;
use std::fmt;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

pub const DEFAULT_REGISTRY_URL: &str = "https://agent-trust-registry.fly.dev";
pub const COMPONENT_MANIFEST_DIR: &str = "agents";
pub const COMPONENT_MANIFEST_FILENAME: &str = "component-manifest.json";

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
    use pretty_assertions::assert_eq;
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
}
