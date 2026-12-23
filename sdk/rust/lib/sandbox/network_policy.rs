//! Live tenant network policy replacement over the existing host control endpoint.

use std::sync::Arc;

use microsandbox_control_client::ControlClientError;

use crate::context::sandbox::SandboxIdentity;
use crate::error::{Operation, UnsupportedReason};
use crate::{HostPattern, MicrosandboxError, MicrosandboxResult};

use super::{NetworkPolicy, Sandbox};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A complete tenant network policy replacement with optional placeholder passthrough hosts.
#[derive(Debug, Clone)]
pub struct NetworkPolicyUpdate {
    /// Complete replacement policy; the runtime validates it exactly as at boot.
    pub policy: NetworkPolicy,
    /// Complete replacement for live placeholder passthrough hosts. `None` leaves them unchanged.
    pub placeholder_passthrough_hosts: Option<Vec<HostPattern>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkPolicyUpdate {
    /// Build an update from a policy, optionally replacing placeholder passthrough hosts.
    pub fn new(policy: NetworkPolicy) -> Self {
        Self {
            policy,
            placeholder_passthrough_hosts: None,
        }
    }

    /// Set the complete replacement for placeholder passthrough hosts.
    pub fn placeholder_passthrough_hosts(mut self, hosts: Vec<HostPattern>) -> Self {
        self.placeholder_passthrough_hosts = Some(hosts);
        self
    }
}

impl Sandbox {
    /// Replace this running sandbox's tenant network policy without a restart.
    ///
    /// Returns the new policy revision; the launch policy is revision 1. Decisions made after
    /// this returns — DNS queries, new flows, and new connections — use the new policy, while
    /// connections already admitted keep running under the policy they were admitted with. The
    /// platform floor is unaffected, and the persisted configuration is not changed, so a restart
    /// starts from the launch policy again.
    ///
    /// Local backend only. A runtime that cannot serve the operation reports
    /// [`MicrosandboxError::Unsupported`]: either it never advertised the capability, or the
    /// sandbox has no control endpoint at all. A runtime that accepts and refuses the policy
    /// reports [`MicrosandboxError::ControlClient`].
    pub async fn update_network_policy(&self, policy: NetworkPolicy) -> MicrosandboxResult<u64> {
        self.update_network_policy_with_passthrough(NetworkPolicyUpdate::new(policy))
            .await
    }

    /// Replace the running sandbox's tenant network policy and optionally its placeholder
    /// passthrough hosts in one serialized control operation.
    ///
    /// Passing passthrough hosts to a runtime that does not advertise generation-three live
    /// passthrough support reports [`MicrosandboxError::Unsupported`] and sends nothing.
    pub async fn update_network_policy_with_passthrough(
        &self,
        update: NetworkPolicyUpdate,
    ) -> MicrosandboxResult<u64> {
        let operation = Operation::SandboxUpdateNetworkPolicy;
        let local = self
            .backend
            .as_local()
            .ok_or_else(|| MicrosandboxError::local_only(operation))?;
        let SandboxIdentity::Local(expected_id) = self.identity() else {
            return Err(MicrosandboxError::local_only(operation));
        };

        let run = local.control_run_identity(&self.name, expected_id).await?;
        // An absent endpoint is the unsupported-feature signal, not an operational failure:
        // callers must be able to offer a next-launch grant instead of reporting a fault. Only
        // while the run selected above is still the current one, though: a runtime that exited or
        // was replaced between that selection and this lookup is the changed-runtime error, and
        // reporting it as unsupported would send the caller down the next-launch path for a
        // sandbox that is right now running something else.
        let Some(session) = local.control_session(&self.name).await? else {
            if local.control_run_identity(&self.name, expected_id).await? == run {
                return Err(MicrosandboxError::unsupported(
                    operation,
                    UnsupportedReason::NotAvailable(
                        "this running sandbox has no control endpoint: its runtime predates live \
                         configuration or has no mutable capacity"
                            .into(),
                    ),
                ));
            }
            return Err(MicrosandboxError::ControlClient(Arc::new(
                ControlClientError::RuntimeChanged,
            )));
        };
        if !session.matches_run(run) {
            return Err(MicrosandboxError::ControlClient(Arc::new(
                ControlClientError::RuntimeChanged,
            )));
        }

        // The engine and wire policy types share one serde contract, asserted in the network
        // crate; the runtime decodes the wire document exactly as it would at boot.
        let wire: microsandbox_types::NetworkPolicy =
            serde_json::from_value(serde_json::to_value(&update.policy)?)?;
        let passthrough = update
            .placeholder_passthrough_hosts
            .map(|hosts| {
                serde_json::to_value(hosts)
                    .and_then(serde_json::from_value)
                    .map_err(MicrosandboxError::from)
            })
            .transpose()?;
        session.replace_network_policy(wire, passthrough).await
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix, feature = "net"))]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use microsandbox_control_client::ControlClientError;
    use microsandbox_network::policy::{
        Action, Destination, Direction, NetworkPolicy, PortRange, Protocol, Rule,
    };
    use sea_orm::{EntityTrait, Set};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    use crate::MicrosandboxError;
    use crate::context::{Context, LocalContext, SandboxLocalState};
    use crate::error::{Operation, UnsupportedReason};
    use crate::sandbox::{Sandbox, SandboxConfig, SandboxStatus};

    const WITHOUT_FLAG: &str = "{\"ok\":true,\"capabilities\":{\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":true}}";
    const WITH_FLAG: &str = "{\"ok\":true,\"capabilities\":{\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":true,\"network_policy_update\":true}}";

    fn replacement() -> NetworkPolicy {
        NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Deny,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Domain("probe.example".parse().unwrap()),
                protocols: vec![Protocol::Tcp],
                ports: vec![PortRange {
                    start: 443,
                    end: 443,
                }],
                action: Action::Allow,
            }],
        }
    }

    async fn seed_run(local: &LocalContext, name: &str) -> i32 {
        use crate::db::entity::{run, sandbox};
        let db = local.db().await.unwrap();
        let id = sandbox::Entity::insert(sandbox::ActiveModel {
            name: Set(name.into()),
            config: Set("{}".into()),
            status: Set(SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        })
        .exec(db.write())
        .await
        .unwrap()
        .last_insert_id;
        run::Entity::insert(run::ActiveModel {
            sandbox_id: Set(id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Running),
            ..Default::default()
        })
        .exec(db.write())
        .await
        .unwrap();
        id
    }

    async fn local_backend() -> (tempfile::TempDir, Arc<LocalContext>, i32) {
        // macOS's per-user TMPDIR may already consume most of the Unix socket path limit.
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let backend = Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let id = seed_run(&backend, "source").await;
        (home, backend, id)
    }

    async fn sandbox(backend: Arc<dyn Context>, name: &str, id: i32) -> Sandbox {
        let (client, _peer) = crate::test_support::agent_client_pair().await;
        let mut config = SandboxConfig::default();
        config.spec.name = name.into();
        Sandbox::from_local(
            backend,
            SandboxLocalState {
                db_id: id,
                run_id: None,
                handle: None,
                cleanup: None,
                owned_run_id: None,
                client: Arc::new(client),
            },
            config,
        )
    }

    fn bind_control(local: &LocalContext, name: &str) -> UnixListener {
        let agent = local.agent_socket_paths(name).remove(0);
        let path = microsandbox_runtime::control::control_socket_path_for(&agent);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        UnixListener::bind(path).unwrap()
    }

    async fn exchange(listener: &UnixListener, reply: &'static str) -> String {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        if !reply.is_empty() {
            stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            stream.get_mut().write_all(b"\n").await.unwrap();
        }
        line
    }

    fn assert_unsupported(error: MicrosandboxError) {
        assert!(
            matches!(
                error,
                MicrosandboxError::Unsupported {
                    op: Operation::SandboxUpdateNetworkPolicy,
                    reason: UnsupportedReason::NotAvailable(_),
                }
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn absent_capability_is_unsupported_and_sends_no_operation() {
        let (_home, backend, id) = local_backend().await;
        let listener = bind_control(&backend, "source");
        let server = tokio::spawn(async move {
            assert_eq!(
                exchange(&listener, WITHOUT_FLAG).await,
                "{\"op\":\"capabilities\"}\n"
            );
            tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await
                .is_err()
        });
        let error = sandbox(backend.clone(), "source", id)
            .await
            .update_network_policy(replacement())
            .await
            .unwrap_err();
        assert_unsupported(error);
        assert!(server.await.unwrap(), "an operation was sent");
    }

    #[tokio::test]
    async fn a_run_that_changes_during_the_lookup_is_not_reported_as_unsupported() {
        use crate::db::entity::run;
        use sea_orm::{ActiveModelTrait, ColumnTrait, QueryFilter};

        const ATTEMPTS: usize = 200;

        let (_home, backend, id) = local_backend().await;
        let mut other = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let other_pid = other.id() as i32;
        let own_pid = std::process::id() as i32;
        let row = run::Entity::find()
            .filter(run::Column::SandboxId.eq(id))
            .one(backend.db().await.unwrap().read())
            .await
            .unwrap()
            .unwrap();

        let flipper = {
            let backend = Arc::clone(&backend);
            let row_id = row.id;
            tokio::spawn(async move {
                let mut pid = other_pid;
                loop {
                    let db = backend.db().await.unwrap();
                    let _ = run::ActiveModel {
                        id: Set(row_id),
                        pid: Set(Some(pid)),
                        ..Default::default()
                    }
                    .update(db.write())
                    .await;
                    pid = if pid == other_pid { own_pid } else { other_pid };
                    tokio::task::yield_now().await;
                }
            })
        };

        let sandbox = sandbox(backend.clone(), "source", id).await;
        let mut raced = None;
        for _ in 0..ATTEMPTS {
            match sandbox.update_network_policy(replacement()).await {
                Err(MicrosandboxError::ControlClient(error))
                    if matches!(&*error, ControlClientError::RuntimeChanged) =>
                {
                    raced = Some(());
                    break;
                }
                Err(error) => assert_unsupported(error),
                Ok(revision) => panic!("a sandbox with no control endpoint replaced: {revision}"),
            }
        }

        flipper.abort();
        let _ = other.kill();
        let _ = other.wait();
        assert!(
            raced.is_some(),
            "a run replaced between the selection and the lookup must be reported as changed"
        );
    }

    #[tokio::test]
    async fn a_sandbox_without_a_control_endpoint_is_unsupported_not_operational() {
        let (_home, backend, id) = local_backend().await;
        let error = sandbox(backend.clone(), "source", id)
            .await
            .update_network_policy(replacement())
            .await
            .unwrap_err();
        assert_unsupported(error);
    }

    #[tokio::test]
    async fn an_advertised_capability_sends_one_replacement_and_returns_its_revision() {
        let (_home, backend, id) = local_backend().await;
        let listener = bind_control(&backend, "source");
        let server = tokio::spawn(async move {
            assert_eq!(
                exchange(&listener, WITH_FLAG).await,
                "{\"op\":\"capabilities\"}\n"
            );
            let line = exchange(
                &listener,
                "{\"ok\":true,\"network_policy\":{\"revision\":7}}",
            )
            .await;
            assert!(
                tokio::time::timeout(Duration::from_millis(300), listener.accept())
                    .await
                    .is_err()
            );
            line
        });
        let revision = sandbox(backend.clone(), "source", id)
            .await
            .update_network_policy(replacement())
            .await
            .unwrap();
        assert_eq!(revision, 7);
        let request: serde_json::Value = serde_json::from_str(&server.await.unwrap()).unwrap();
        assert_eq!(request["op"], "network_policy_replace");
        assert_eq!(
            request["policy"],
            serde_json::to_value(replacement()).unwrap()
        );
    }

    #[tokio::test]
    async fn a_runtime_refusal_is_a_control_client_error_and_never_success() {
        let (_home, backend, id) = local_backend().await;
        let listener = bind_control(&backend, "source");
        let server = tokio::spawn(async move {
            assert_eq!(
                exchange(&listener, WITH_FLAG).await,
                "{\"op\":\"capabilities\"}\n"
            );
            exchange(
                &listener,
                "{\"ok\":false,\"error_code\":\"invalid_network_policy\",\"error\":\"refused\"}",
            )
            .await
        });
        let error = sandbox(backend.clone(), "source", id)
            .await
            .update_network_policy(replacement())
            .await
            .unwrap_err();
        let MicrosandboxError::ControlClient(error) = error else {
            panic!("wrong failure: {error:?}");
        };
        assert!(matches!(&*error, ControlClientError::LegacyRemote { .. }));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&server.await.unwrap()).unwrap()["op"],
            "network_policy_replace"
        );
    }

    #[tokio::test]
    async fn a_success_reply_without_a_revision_is_never_reported_as_success() {
        let (_home, backend, id) = local_backend().await;
        let listener = bind_control(&backend, "source");
        let server = tokio::spawn(async move {
            assert_eq!(
                exchange(&listener, WITH_FLAG).await,
                "{\"op\":\"capabilities\"}\n"
            );
            exchange(&listener, "{\"ok\":true}").await
        });
        let error = sandbox(backend.clone(), "source", id)
            .await
            .update_network_policy(replacement())
            .await
            .unwrap_err();
        let MicrosandboxError::ControlClient(error) = error else {
            panic!("wrong failure: {error:?}");
        };
        assert!(matches!(
            &*error,
            ControlClientError::InvalidJsonResponse { .. }
        ));
        server.await.unwrap();
    }

    #[cfg(feature = "cloud")]
    #[tokio::test]
    async fn a_non_local_backend_reports_the_operation_as_local_only() {
        let backend =
            Arc::new(crate::test_support::cloud_backend("http://127.0.0.1:1", "test-key").unwrap());
        let state = crate::context::SandboxRemoteState {
            id: "remote-id".into(),
            org_id: "org-id".into(),
            created_at: chrono::Utc::now(),
        };
        let mut config = SandboxConfig::default();
        config.spec.name = "source".into();
        let error = Sandbox::from_cloud_state(backend.clone(), state, "source".into(), config)
            .update_network_policy(replacement())
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                MicrosandboxError::Unsupported {
                    op: Operation::SandboxUpdateNetworkPolicy,
                    reason: UnsupportedReason::LocalOnly,
                }
            ),
            "{error:?}"
        );
    }
}
