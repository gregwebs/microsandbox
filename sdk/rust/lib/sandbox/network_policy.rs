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
