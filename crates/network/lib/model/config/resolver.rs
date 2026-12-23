//! Resolution of source-backed network configuration values.

use microsandbox_types::SecretSource;
use zeroize::Zeroizing;

use crate::proxy::{
    OutboundProxy, OutboundProxyBuildError, ResolvedHttpConnectCredentials, ResolvedOutboundProxy,
    ResolvedProxyCredentials, ResolvedSocks5Credentials,
};

use super::types::{NetworkConfig, ResolvedNetworkConfig};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resolves one host-side source into secret material for a network launch.
#[doc(hidden)]
pub trait NetworkSecretResolver {
    /// Resolves the configured source.
    fn resolve(
        &self,
        source: &SecretSource,
    ) -> Result<Zeroizing<String>, NetworkSecretResolveError>;
}

/// Resolves environment-backed sources for local sandbox launches.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default)]
pub struct EnvNetworkSecretResolver;

/// Error returned by a network secret resolver.
#[doc(hidden)]
#[derive(Debug, thiserror::Error)]
pub enum NetworkSecretResolveError {
    /// A required host environment variable is not set.
    #[error("host environment variable {var} is not set")]
    MissingEnvironmentVariable {
        /// Missing host environment variable.
        var: String,
    },

    /// A required host environment variable is empty.
    #[error("host environment variable {var} is empty")]
    EmptyEnvironmentVariable {
        /// Empty host environment variable.
        var: String,
    },

    /// The configured source type cannot be resolved by this resolver.
    #[error("store-backed secret sources are not supported by this resolver")]
    UnsupportedStoreSource,

    /// A file-backed secret source is resolved per connection by the network
    /// engine, not at config-resolution time.
    #[error("file-backed secret sources are resolved per connection")]
    UnsupportedFileSource,

    /// A resolver-specific source lookup failed.
    #[error("{message}")]
    ResolutionFailed {
        /// Resolver-provided failure description.
        message: String,
    },
}

/// Error returned when resolving source-backed network configuration.
#[doc(hidden)]
#[derive(Debug, thiserror::Error)]
pub enum NetworkConfigResolveError {
    /// A source-backed network setting could not be resolved.
    #[error("{subject}: {source}")]
    SecretSource {
        /// Network setting whose value could not be resolved.
        subject: String,
        /// Underlying source-resolution failure.
        #[source]
        source: NetworkSecretResolveError,
    },

    /// The resolved proxy configuration is invalid.
    #[error(transparent)]
    OutboundProxy(#[from] OutboundProxyBuildError),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkConfig {
    /// Returns whether resolving this configuration reads a host-side secret store.
    #[doc(hidden)]
    pub fn uses_store_secret_source(&self) -> bool {
        if !self.enabled {
            return false;
        }
        let secret_uses_store = self
            .secrets
            .secrets
            .iter()
            .any(|secret| matches!(secret.source, Some(SecretSource::Store { .. })));
        let proxy_uses_store = match self.outbound_proxy.as_ref() {
            Some(OutboundProxy::Socks5 {
                credentials: Some(credentials),
                ..
            }) => matches!(credentials.password_source(), SecretSource::Store { .. }),
            Some(OutboundProxy::HttpConnect {
                credentials: Some(credentials),
                ..
            }) => matches!(credentials.password_source(), SecretSource::Store { .. }),
            _ => false,
        };
        secret_uses_store || proxy_uses_store
    }

    /// Resolves source-backed values into a configuration ready for the network runtime.
    #[doc(hidden)]
    pub fn resolve(
        mut self,
        resolver: &impl NetworkSecretResolver,
    ) -> Result<ResolvedNetworkConfig, NetworkConfigResolveError> {
        if !self.enabled {
            return Ok(ResolvedNetworkConfig::new(self, None));
        }

        for secret in &mut self.secrets.secrets {
            // File-backed secret contents are read per connection by the
            // network engine so a rotated file is picked up without restarting
            // the sandbox. Pin the operator-owned parent once at launch
            // admission; later reads enforce no-follow beneath that anchor.
            if let Some(SecretSource::File { path }) = &mut secret.source {
                *path = super::host_file::resolve_file_secret_path(path);
                continue;
            }
            if let Some(source) = &secret.source {
                secret.value =
                    Self::resolve_source(resolver, &format!("secret {}", secret.env_var), source)?;
            }
        }

        let outbound_proxy_credentials = match self.outbound_proxy.as_ref() {
            Some(OutboundProxy::Socks5 {
                credentials: Some(credentials),
                ..
            }) => {
                let password =
                    Self::resolve_source(resolver, "SOCKS5 proxy", credentials.password_source())?;
                Some(ResolvedProxyCredentials::Socks5(
                    ResolvedSocks5Credentials::new(credentials.username(), password.as_str()),
                ))
            }
            Some(OutboundProxy::HttpConnect {
                credentials: Some(credentials),
                ..
            }) => {
                let password = Self::resolve_source(
                    resolver,
                    "HTTP CONNECT proxy",
                    credentials.password_source(),
                )?;
                Some(ResolvedProxyCredentials::HttpConnect(
                    ResolvedHttpConnectCredentials::new(credentials.username(), password.as_str()),
                ))
            }
            _ => None,
        };
        let outbound_proxy =
            ResolvedOutboundProxy::build(self.outbound_proxy.as_ref(), outbound_proxy_credentials)?;

        Ok(ResolvedNetworkConfig::new(self, outbound_proxy))
    }

    fn resolve_source(
        resolver: &impl NetworkSecretResolver,
        subject: &str,
        source: &SecretSource,
    ) -> Result<Zeroizing<String>, NetworkConfigResolveError> {
        resolver
            .resolve(source)
            .map_err(|source| NetworkConfigResolveError::SecretSource {
                subject: subject.to_string(),
                source,
            })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl NetworkSecretResolver for EnvNetworkSecretResolver {
    fn resolve(
        &self,
        source: &SecretSource,
    ) -> Result<Zeroizing<String>, NetworkSecretResolveError> {
        match source {
            SecretSource::Store { .. } => Err(NetworkSecretResolveError::UnsupportedStoreSource),
            SecretSource::File { .. } => Err(NetworkSecretResolveError::UnsupportedFileSource),
            SecretSource::Env { var } => {
                let value = std::env::var(var).map_err(|_| {
                    NetworkSecretResolveError::MissingEnvironmentVariable { var: var.clone() }
                })?;
                if value.is_empty() {
                    return Err(NetworkSecretResolveError::EmptyEnvironmentVariable {
                        var: var.clone(),
                    });
                }
                Ok(Zeroizing::new(value))
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox_types::SecretSource;

    use super::EnvNetworkSecretResolver;
    use crate::config::NetworkConfig;
    use crate::config::builder::NetworkBuilder;
    use crate::proxy::{OutboundProxyBuilder, OutboundProxyConfig};
    use microsandbox_types::{SecretEntry, SecretsConfig};

    #[test]
    fn network_resolution_reads_authenticated_proxy_credentials() {
        const PASSWORD_VAR: &str = "MSB_NETWORK_CONFIG_RESOLVE_TEST_SOCKS5_PASSWORD";
        let config = NetworkConfig {
            outbound_proxy: Some(
                OutboundProxyBuilder::new()
                    .socks5("127.0.0.1:1080")
                    .credentials("sandbox", SecretSource::env(PASSWORD_VAR))
                    .build()
                    .unwrap(),
            ),
            ..Default::default()
        };

        assert!(config.clone().resolve(&EnvNetworkSecretResolver).is_err());

        // SAFETY: this test owns a purpose-specific environment variable.
        unsafe { std::env::set_var(PASSWORD_VAR, "hunter2-socks5-sentinel") };
        let resolved = config.resolve(&EnvNetworkSecretResolver).unwrap();
        unsafe { std::env::remove_var(PASSWORD_VAR) };

        let rendered = format!("{resolved:?}");
        assert!(rendered.contains("[REDACTED]"), "password was not redacted");
        assert!(
            !rendered.contains("hunter2-socks5-sentinel"),
            "password appeared in debug output"
        );
    }

    #[test]
    fn network_resolution_reads_authenticated_http_connect_credentials() {
        const PASSWORD_VAR: &str = "MSB_NETWORK_CONFIG_RESOLVE_TEST_HTTP_CONNECT_PASSWORD";
        let config = NetworkConfig {
            outbound_proxy: Some(
                OutboundProxyBuilder::new()
                    .http_connect("127.0.0.1:3128")
                    .credentials("sandbox", SecretSource::env(PASSWORD_VAR))
                    .build()
                    .unwrap(),
            ),
            ..Default::default()
        };

        assert!(config.clone().resolve(&EnvNetworkSecretResolver).is_err());

        // SAFETY: this test owns a purpose-specific environment variable.
        unsafe { std::env::set_var(PASSWORD_VAR, "hunter2-http-connect-sentinel") };
        let resolved = config.resolve(&EnvNetworkSecretResolver).unwrap();
        unsafe { std::env::remove_var(PASSWORD_VAR) };

        let rendered = format!("{resolved:?}");
        assert!(rendered.contains("[REDACTED]"), "password was not redacted");
        assert!(
            !rendered.contains("hunter2-http-connect-sentinel"),
            "password appeared in debug output"
        );
    }

    #[cfg(unix)]
    #[test]
    fn builder_admission_pins_symlinked_parent_and_keeps_final_component_checked() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let token = real.join("token");
        std::fs::write(&token, b"tok-AAA\n").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let config = NetworkBuilder::new()
            .secret(|s| {
                s.env("API_KEY")
                    .source(SecretSource::File {
                        path: link.join("token"),
                    })
                    .allow("api.example.com")
            })
            .build()
            .unwrap();
        let resolved = match config.secrets.secrets[0].source.as_ref().unwrap() {
            SecretSource::File { path } => path,
            other => panic!("expected file source, got {other:?}"),
        };
        assert_eq!(resolved, &real.canonicalize().unwrap().join("token"));
        assert_eq!(std::fs::read_to_string(resolved).unwrap(), "tok-AAA\n");

        let final_link = real.join("token-link");
        std::os::unix::fs::symlink(&token, &final_link).unwrap();
        let config = NetworkBuilder::new()
            .secret(|s| {
                s.env("API_KEY")
                    .source(SecretSource::File {
                        path: final_link.clone(),
                    })
                    .allow("api.example.com")
            })
            .build()
            .unwrap();
        let resolved = match config.secrets.secrets[0].source.as_ref().unwrap() {
            SecretSource::File { path } => path,
            other => panic!("expected file source, got {other:?}"),
        };
        assert_eq!(resolved, &real.canonicalize().unwrap().join("token-link"));
        assert!(
            std::fs::symlink_metadata(resolved)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolution_pins_symlinked_parent() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let config = NetworkConfig {
            secrets: SecretsConfig {
                secrets: vec![SecretEntry {
                    env_var: "API_KEY".into(),
                    value: zeroize::Zeroizing::new(String::new()),
                    source: Some(SecretSource::File {
                        path: link.join("token"),
                    }),
                    placeholder: "$MSB_API_KEY".into(),
                    allowed_hosts: vec![microsandbox_types::HostPattern::Exact(
                        "api.example.com".into(),
                    )],
                    substitution: Default::default(),
                    passthrough_hosts: Vec::new(),
                    violation_action: None,
                    require_tls_identity: true,
                }],
                ..SecretsConfig::default()
            },
            ..Default::default()
        };

        let resolved = config.resolve(&EnvNetworkSecretResolver).unwrap();
        let path = match resolved.config().secrets.secrets[0]
            .source
            .as_ref()
            .unwrap()
        {
            SecretSource::File { path } => path,
            other => panic!("expected file source, got {other:?}"),
        };
        assert_eq!(path, &real.canonicalize().unwrap().join("token"));
    }
}
