//! Fixture decoding, isolated backend construction, a scripted HTTP server, and synchronization
//! for crate unit tests.

use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use microsandbox_protocol::{
    codec,
    core::Ready,
    message::{Message, MessageType},
};
use tokio::io::{AsyncWriteExt, DuplexStream};

use crate::agent::{AgentClient, AgentConnection};

#[cfg(feature = "cloud")]
pub(crate) mod fake_server;
pub(crate) mod fixtures;
mod json;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Virtio-fs backend state budget of a default configuration, in bytes.
pub(crate) const DEFAULT_FS_STATE_LIMIT: usize = 4 * 1024 * 1024;

/// Serializes process-global environment mutation across SDK unit tests.
static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Serializes process-global `tracing` subscriber installation across tests.
static TRACING_LOCK: Mutex<()> = Mutex::new(());

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Stands in for a context's connection pool and records what is handed back to it.
#[derive(Default)]
pub(crate) struct ReclaimedAgents(Mutex<Vec<AgentClient>>);

/// Captures formatted `tracing` events emitted while installed.
///
/// Used by redaction tests: a credential value must never reach a log line, so
/// the test installs this subscriber, runs the code under test with a canary
/// value, and asserts the canary never appears in a captured event.
pub(crate) struct CapturedEvents {
    events: Mutex<Vec<String>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ReclaimedAgents {
    /// How many connections have come back so far.
    pub(crate) fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    fn push(&self, client: AgentClient) {
        // Holding the client keeps the connection open, as a real pool would.
        self.0.lock().unwrap().push(client);
    }
}

impl CapturedEvents {
    /// Every captured event's formatted field values, in order.
    pub(crate) fn formatted(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl tracing::Subscriber for CapturedEvents {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct ValueVisitor(String);

        impl tracing::field::Visit for ValueVisitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{}={value:?};", field.name()));
            }
        }

        let mut visitor = ValueVisitor(String::new());
        event.record(&mut visitor);
        self.events
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(visitor.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Lock process-global environment mutation for the duration of a unit test.
pub(crate) fn lock_env() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

/// Run `body` with a capturing `tracing` subscriber installed.
///
/// Returns the body's result and every event the body logged. The test-global
/// subscriber is process-wide, so callers must hold the shared lock for the
/// duration of the measurement; tests that call this take `lock_tracing()`.
pub(crate) fn capture_events<T>(body: impl FnOnce() -> T) -> (T, Vec<String>) {
    let capture = std::sync::Arc::new(CapturedEvents {
        events: Mutex::new(Vec::new()),
    });
    let guard = tracing::subscriber::set_default(capture.clone());
    let result = body();
    drop(guard);
    let events = capture.formatted();
    (result, events)
}

/// Lock process-global `tracing` subscriber installation for a unit test.
pub(crate) fn lock_tracing() -> MutexGuard<'static, ()> {
    TRACING_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

/// Construct a cloud backend with explicitly empty config sources, independent of the host.
#[cfg(feature = "cloud")]
pub(crate) fn cloud_backend(
    url: impl Into<String>,
    api_key: impl Into<String>,
) -> crate::MicrosandboxResult<crate::RemoteContext> {
    crate::RemoteContext::builder()
        .url(url)
        .api_key(api_key)
        .config_sources(crate::config::layers::BackendConfig::new(
            Default::default(),
            Default::default(),
        ))
        .build()
}

/// Connect an agent client to an in-memory peer that has already sent the relay handshake.
///
/// The peer reads and writes the frames a relay would, so a test can play the guest.
pub(crate) async fn agent_client_pair() -> (AgentClient, DuplexStream) {
    let (host, mut peer) = tokio::io::duplex(64 * 1024);
    let connect = AgentClient::connect_stream_with_timeout(host, Duration::from_secs(3));
    let handshake = async {
        peer.write_all(&1u32.to_be_bytes()).await.unwrap();
        peer.write_all(&1024u32.to_be_bytes()).await.unwrap();
        let ready = Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
        codec::write_message(&mut peer, &ready).await.unwrap();

        peer
    };
    let (client, peer) = tokio::join!(connect, handshake);

    (client.unwrap(), peer)
}

/// Connect an in-memory agent connection that goes back to a recording pool if it finishes.
pub(crate) async fn pooled_agent_connection()
-> (AgentConnection, DuplexStream, Arc<ReclaimedAgents>) {
    let (client, peer) = agent_client_pair().await;
    let pool = Arc::new(ReclaimedAgents::default());
    let weak = Arc::downgrade(&pool);
    let connection = AgentConnection::pooled(client, move |client| {
        if let Some(pool) = weak.upgrade() {
            pool.push(client);
        }
    });

    (connection, peer, pool)
}

/// Wait for the far end of an agent connection to see it close, skipping frames still in flight.
pub(crate) async fn expect_closed(peer: &mut DuplexStream) {
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        while codec::read_message(&mut *peer).await.is_ok() {}
    })
    .await;

    assert!(closed.is_ok(), "the connection was expected to close");
}

/// Assert that the far end of an agent connection receives nothing and stays open.
pub(crate) async fn expect_silence(peer: &mut DuplexStream) {
    let frame = tokio::time::timeout(Duration::from_millis(100), codec::read_message(peer)).await;

    assert!(frame.is_err(), "no frame and no close were expected");
}

/// Construct a local backend from explicit settings without reading machine configuration.
#[cfg(feature = "local")]
pub(crate) fn local_backend(config: crate::config::GlobalConfig) -> crate::LocalContext {
    crate::LocalContext::from_backend_config(
        crate::config::layers::BackendConfig::new(
            crate::config::GlobalConfigPatch::from_present_fields(config),
            Default::default(),
        ),
        crate::ContextSelectionSource::Programmatic,
        None,
    )
}

/// Build against user and managed config files inside a test's temporary home.
/// Runtime environment paths are still honored for live runtime fixtures.
#[cfg(feature = "local")]
pub(crate) fn local_backend_builder(
    home: impl AsRef<std::path::Path>,
) -> crate::context::local::LocalContextBuilder {
    let home = home.as_ref();
    crate::LocalContext::builder()
        .config_path(home.join("config.json"))
        .managed_config_path(home.join("managed.json"))
        .home(home)
}
