//! Live-swappable view of the active secrets configuration.
//!
//! The proxy layers load the current [`SecretsConfig`] snapshot when they build a per-connection
//! [`SecretsHandler`](super::handler::SecretsHandler), so swapping the snapshot here makes
//! rotation, removal, and allowed-host updates take effect for all future guest connections
//! without restarting the sandbox. In-flight connections keep the snapshot they started with.

use std::sync::{Arc, RwLock};

use microsandbox_types::SecretSource;

use crate::secrets::config::{HostPattern, SecretsConfig};

use super::file_source;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Shared handle to the secrets configuration consumed by the network stack.
///
/// Cloning is cheap; all clones observe the same swappable snapshot.
#[derive(Clone)]
pub struct SecretsHandle {
    inner: Arc<RwLock<Arc<SecretsConfig>>>,
}

/// A live secrets update that could not be applied.
///
/// Errors carry secret identities only, never values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretsUpdateError {
    /// No secret with this name exists in the active configuration.
    #[error("no secret named {name} is configured")]
    UnknownSecret {
        /// Secret identity (the guest environment variable name).
        name: String,
    },

    /// An allowed-host update would leave the secret with no allowed hosts.
    #[error("secret {name}: at least one allowed host is required")]
    MissingAllowedHosts {
        /// Secret identity (the guest environment variable name).
        name: String,
    },

    /// A live passthrough host pattern is not a valid hostname or wildcard.
    #[error("invalid placeholder passthrough host pattern: {pattern}")]
    InvalidHostPattern {
        /// The rejected pattern without any secret material.
        pattern: String,
    },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SecretsHandle {
    /// Create a handle over the boot-time secrets configuration.
    pub fn new(mut config: SecretsConfig) -> Self {
        for entry in &mut config.secrets {
            if let Some(SecretSource::File { path }) = &mut entry.source {
                *path = file_source::resolve_file_secret_path(path);
            }
        }
        Self {
            inner: Arc::new(RwLock::new(Arc::new(config))),
        }
    }

    /// Load the current snapshot.
    pub fn load(&self) -> Arc<SecretsConfig> {
        self.inner.read().expect("secrets lock poisoned").clone()
    }

    /// Replace the value of an existing secret. The guest-visible placeholder
    /// and host allow-list are unchanged.
    pub fn rotate_value(&self, name: &str, value: String) -> Result<(), SecretsUpdateError> {
        self.update(name, |entry| {
            entry.value = zeroize::Zeroizing::new(value);
        })
    }

    /// Stop resolving and injecting a secret for future connections. Removing
    /// an already-absent secret is a no-op: the goal state is reached.
    pub fn remove(&self, name: &str) {
        let mut guard = self.inner.write().expect("secrets lock poisoned");
        if !guard.secrets.iter().any(|entry| entry.env_var == name) {
            return;
        }
        let mut config = (**guard).clone();
        config.secrets.retain(|entry| entry.env_var != name);
        *guard = Arc::new(config);
    }

    /// Replace the sandbox-wide placeholder passthrough hosts for future connections.
    ///
    /// All patterns are validated before the snapshot changes. Existing connections
    /// keep the snapshot they loaded; new connections observe the replacement.
    pub fn set_passthrough_hosts(
        &self,
        hosts: Option<Vec<HostPattern>>,
    ) -> Result<(), SecretsUpdateError> {
        if let Some(hosts) = &hosts {
            self.validate_passthrough_hosts(hosts)?;
        }
        let mut guard = self.inner.write().expect("secrets lock poisoned");
        let mut config = (**guard).clone();
        config.passthrough_hosts = hosts;
        *guard = Arc::new(config);
        Ok(())
    }

    /// Validate sandbox-wide passthrough host patterns without mutating any state.
    pub fn validate_passthrough_hosts(
        &self,
        hosts: &[HostPattern],
    ) -> Result<(), SecretsUpdateError> {
        for pattern in hosts {
            if !valid_host_pattern(pattern) {
                return Err(SecretsUpdateError::InvalidHostPattern {
                    pattern: display_host_pattern(pattern),
                });
            }
        }
        Ok(())
    }

    /// Replace the allowed hosts of an existing secret.
    pub fn set_allowed_hosts(
        &self,
        name: &str,
        hosts: &[String],
    ) -> Result<(), SecretsUpdateError> {
        if hosts.is_empty() {
            return Err(SecretsUpdateError::MissingAllowedHosts {
                name: name.to_string(),
            });
        }
        let hosts: Vec<HostPattern> = hosts.iter().map(|host| HostPattern::parse(host)).collect();
        self.update(name, |entry| entry.allowed_hosts = hosts)
    }

    /// Swap in a new snapshot with `mutate` applied to the named secret.
    fn update(
        &self,
        name: &str,
        mutate: impl FnOnce(&mut crate::secrets::config::SecretEntry),
    ) -> Result<(), SecretsUpdateError> {
        let mut guard = self.inner.write().expect("secrets lock poisoned");
        let mut config = (**guard).clone();
        let entry = config
            .secrets
            .iter_mut()
            .find(|entry| entry.env_var == name)
            .ok_or_else(|| SecretsUpdateError::UnknownSecret {
                name: name.to_string(),
            })?;
        mutate(entry);
        *guard = Arc::new(config);
        Ok(())
    }
}

fn valid_host_pattern(pattern: &HostPattern) -> bool {
    match pattern {
        HostPattern::Any => true,
        HostPattern::Exact(host) => {
            valid_host_label(host) && host != "*" && !host.starts_with("*.")
        }
        HostPattern::Wildcard(host) => host
            .strip_prefix("*.")
            .is_some_and(|suffix| valid_host_label(suffix) && !suffix.contains('*')),
    }
}

fn valid_host_label(host: &str) -> bool {
    let bytes = host.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 255
        && !bytes
            .iter()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
}

fn display_host_pattern(pattern: &HostPattern) -> String {
    match pattern {
        HostPattern::Any => "*".to_string(),
        HostPattern::Exact(host) | HostPattern::Wildcard(host) => host.clone(),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::config::{SecretEntry, SecretSubstitution};

    fn config_with_secret(name: &str, value: &str) -> SecretsConfig {
        SecretsConfig {
            secrets: vec![SecretEntry {
                env_var: name.to_string(),
                value: zeroize::Zeroizing::new(value.to_string()),
                source: None,
                placeholder: format!("$MSB_{name}"),
                allowed_hosts: vec![HostPattern::Exact("api.example.com".into())],
                substitution: SecretSubstitution::default(),
                passthrough_hosts: Vec::new(),
                violation_action: None,
                require_tls_identity: true,
            }],
            ..SecretsConfig::default()
        }
    }

    #[test]
    fn rotate_swaps_value_for_future_loads() {
        let handle = SecretsHandle::new(config_with_secret("API_KEY", "old"));
        let before = handle.load();

        handle.rotate_value("API_KEY", "new".into()).unwrap();

        // The pre-rotation snapshot is untouched; new loads see the new value.
        assert_eq!(before.secrets[0].value.as_str(), "old");
        assert_eq!(handle.load().secrets[0].value.as_str(), "new");
        assert_eq!(handle.load().secrets[0].placeholder, "$MSB_API_KEY");
    }

    #[test]
    fn rotate_unknown_secret_is_an_error() {
        let handle = SecretsHandle::new(config_with_secret("API_KEY", "old"));

        assert_eq!(
            handle.rotate_value("MISSING", "new".into()),
            Err(SecretsUpdateError::UnknownSecret {
                name: "MISSING".into()
            })
        );
    }

    #[test]
    fn remove_drops_entry_and_is_idempotent() {
        let handle = SecretsHandle::new(config_with_secret("API_KEY", "old"));

        handle.remove("API_KEY");
        handle.remove("API_KEY");

        assert!(handle.load().secrets.is_empty());
    }

    #[test]
    fn set_allowed_hosts_replaces_patterns() {
        let handle = SecretsHandle::new(config_with_secret("API_KEY", "old"));

        handle
            .set_allowed_hosts("API_KEY", &["*.example.org".into(), "one.test".into()])
            .unwrap();

        assert_eq!(
            handle.load().secrets[0].allowed_hosts,
            vec![
                HostPattern::Wildcard("*.example.org".into()),
                HostPattern::Exact("one.test".into()),
            ]
        );
    }

    #[test]
    fn set_allowed_hosts_rejects_empty_list() {
        let handle = SecretsHandle::new(config_with_secret("API_KEY", "old"));

        assert_eq!(
            handle.set_allowed_hosts("API_KEY", &[]),
            Err(SecretsUpdateError::MissingAllowedHosts {
                name: "API_KEY".into()
            })
        );
        assert_eq!(handle.load().secrets[0].allowed_hosts.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn admission_resolves_symlinked_parent_but_rejects_final_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let token = real.join("token");
        std::fs::write(&token, b"tok-AAA\n").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let handle = SecretsHandle::new(file_secret_config(&link.join("token")));
        let resolved = match handle.load().secrets[0].source.as_ref().unwrap() {
            SecretSource::File { path } => path.clone(),
            other => panic!("expected file source, got {other:?}"),
        };
        assert_eq!(resolved, real.canonicalize().unwrap().join("token"));
        assert_eq!(
            file_source::read_file_secret(&resolved).unwrap().as_str(),
            "tok-AAA"
        );

        let final_link = real.join("token-link");
        std::os::unix::fs::symlink(&token, &final_link).unwrap();
        let handle = SecretsHandle::new(file_secret_config(&final_link));
        let resolved = match handle.load().secrets[0].source.as_ref().unwrap() {
            SecretSource::File { path } => path.clone(),
            other => panic!("expected file source, got {other:?}"),
        };
        assert_eq!(
            file_source::read_file_secret(&resolved)
                .unwrap_err()
                .kind_str(),
            "symlink"
        );
    }

    fn file_secret_config(path: &std::path::Path) -> SecretsConfig {
        let mut config = config_with_secret("API_KEY", "");
        let entry = &mut config.secrets[0];
        entry.value = zeroize::Zeroizing::new(String::new());
        entry.source = Some(SecretSource::File {
            path: path.to_path_buf(),
        });
        config
    }
}
