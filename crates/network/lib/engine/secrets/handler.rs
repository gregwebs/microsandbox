//! Secret substitution handler for the TLS proxy.
//!
//! Scans decrypted plaintext for placeholder strings and replaces them
//! with real secret values, but only when the destination host is allowed.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use httlib_hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder};
use microsandbox_types::{PlaceholderLocation, RefusalLayer, RefusalSite, SecretString};
use percent_encoding::percent_decode;

use self::websocket::UpgradeTracker;
use super::config::SecretsConfigExt;
use super::file_source;
use super::hpack::check_header_block;
use crate::engine::addr::normalize_ip_addr;
use crate::engine::http_deny::{
    SecretDenial, SecretDenialCause, classify_http_request, malformed_http_head_response,
    secret_http_forbidden_response,
};
use crate::netstack::shared::SharedState;
use crate::policy::handle::PolicySnapshot;
use crate::policy::{EgressEvaluation, HostnameSource, Protocol};
use crate::refusal::{self, Denial, NameEvidence, SecretRefusal};
use crate::secrets::config::{
    HostPattern, MAX_SECRET_PLACEHOLDER_BYTES, SecretEntry, SecretSource, SecretViolationAction,
    SecretsConfig,
};
use crate::secrets::credential::ResolvedHeaderCredential;

mod websocket;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum bytes to buffer while waiting for HTTP request headers.
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Maximum fixed-length HTTP body to buffer for body substitution.
const MAX_HTTP_BODY_BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// HTTP/2 client connection preface.
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Header name retained across opaque writes for Basic-auth violation scans.
const AUTHORIZATION_HEADER_NAME: &[u8] = b"authorization:";

/// Maximum HTTP/2 frame payload the handler buffers at once.
/// This is the largest value representable in the protocol's 24-bit
/// frame-length field.
const MAX_HTTP2_FRAME_PAYLOAD_BYTES: usize = 0x00ff_ffff;

/// Maximum accumulated HTTP/2 HPACK header block.
const MAX_HTTP2_HEADER_BLOCK_BYTES: usize = 64 * 1024;

/// Maximum decoded HTTP/2 header bytes accepted after HPACK expansion.
const MAX_HTTP2_DECODED_HEADER_BYTES: usize = 64 * 1024;

/// Maximum decoded HTTP/2 header fields accepted in one HEADERS block.
const MAX_HTTP2_HEADER_FIELDS: usize = 1024;

/// Maximum concurrently open HTTP/2 request streams tracked by the secret handler.
const MAX_HTTP2_TRACKED_STREAMS: usize = 1024;

/// Conservative outbound HTTP/2 frame payload size. This is the protocol
/// default and is valid even before seeing the upstream peer's SETTINGS.
const HTTP2_OUTBOUND_FRAME_PAYLOAD_BYTES: usize = 16 * 1024;

const HTTP2_FRAME_DATA: u8 = 0x0;
const HTTP2_FRAME_HEADERS: u8 = 0x1;
const HTTP2_FRAME_PUSH_PROMISE: u8 = 0x5;
const HTTP2_FRAME_CONTINUATION: u8 = 0x9;

const HTTP2_FLAG_END_STREAM: u8 = 0x1;
const HTTP2_FLAG_END_HEADERS: u8 = 0x4;
const HTTP2_FLAG_PADDED: u8 = 0x8;
const HTTP2_FLAG_PRIORITY: u8 = 0x20;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Handles secret placeholder substitution in TLS-intercepted plaintext.
///
/// Created from [`SecretsConfig`] and the destination SNI. Determines which
/// secrets are eligible for this connection based on host matching.
pub struct SecretsHandler {
    /// Secrets eligible for substitution on this connection.
    eligible_for_substitution: Vec<EligibleSecret>,
    /// Secret placeholders that should trigger an effective blocking action.
    ineligible_for_substitution: Vec<IneligibleSecret>,
    /// Whether this connection is TLS-intercepted (not bypass).
    tls_intercepted: bool,
    /// TLS SNI this handler was created for.
    sni: String,
    /// Original guest destination for this connection.
    guest_dst: Option<SocketAddr>,
    /// Longest raw or encoded placeholder representation. Sizes the
    /// sliding-window tail used for cross-write violation detection.
    max_detection_window_len: usize,
    /// Longest active body-substitution placeholder. Sizes the chunked body
    /// substitution carry window.
    max_body_placeholder_len: usize,
    /// True when any configured placeholder exceeds the supported bound.
    placeholder_limit_exceeded: bool,
    /// Trailing bytes carried over from the previous `substitute` call so a
    /// placeholder split across TCP writes still trips the violation check.
    /// Capped at `max_detection_window_len - 1` bytes.
    prev_tail: Vec<u8>,
    /// HTTP framing state for the request stream. Tracks whether the next
    /// chunk should be parsed as a request start (headers) or treated as a
    /// continuation of the current request's body.
    http_state: HttpState,
    /// Authority validator for HTTP/1 `Host` and HTTP/2 `:authority` headers.
    http_authority: Option<HttpAuthorityValidator>,
    /// Whether a proven non-HTTP stream should bypass HTTP framing permanently.
    opaque: bool,
    /// Present when hostname policy requires a verified request or WebSocket handshake.
    strict_upgrade: Option<UpgradeTracker>,
    /// Current HTTP/1 request metadata while processing body continuations.
    http1_request_summary: Option<RequestSummary>,
    /// Buffered HTTP bytes while waiting for complete headers or a complete
    /// body-rewriteable request.
    http_pending: Vec<u8>,
    /// Body-only tail for detecting eligible placeholders inside HTTP/1 bodies
    /// whose framing or encoding cannot be rewritten safely.
    unsupported_body_tail: Vec<u8>,
    /// HTTP/2 parser/rewriter state once an HTTP/2 preface is observed.
    http2_state: Option<Http2State>,
    /// Saturating count used to avoid answering the wrong pipelined request.
    http1_requests: u8,
    /// Whether the first request can receive a normal HTTP/1 response body.
    http1_response_allowed: bool,
    /// Whether the first request head was malformed and must receive a 400.
    http1_bad_request: bool,
    /// The HTTP/1 placeholder violation a 403 may answer; set only by an actual violation, not parse
    /// failures.
    http1_violation: Option<SecretViolationReport>,
    /// Origin-scoped header credentials authorized for this launch.
    ///
    /// Held immutably for the connection's lifetime; a value is rendered per
    /// request/stream and never cached across requests.
    header_credentials: Vec<ResolvedHeaderCredential>,
    /// The verified destination identity for credential injection.
    credential_identity: CredentialIdentity,
    /// Where and how this connection's refusals are reported, when they are.
    reporting: Option<ViolationReporting>,
}

/// HTTP request framing state for the guest→server byte stream.
#[derive(Debug, Clone)]
enum HttpState {
    /// Scanning for the start of a request. The next `\r\n\r\n` ends headers.
    AwaitingHeaders,
    /// Inside a fixed-length request body. `remaining` is the number of body
    /// bytes left per Content-Length.
    InBody { remaining: usize },
    /// Inside a chunked request body.
    InChunkedBody { state: ChunkedBodyState },
    /// Inside a chunked request body that is being decoded and re-encoded so
    /// body placeholders can be substituted safely.
    InChunkedRewriteBody { state: ChunkedRewriteState },
    /// Buffering a fixed-length body so body substitution can update
    /// `Content-Length` against the complete rewritten request.
    BufferingBody { remaining: usize },
}

/// Stateful chunked transfer parser for request bodies.
#[derive(Debug, Clone, Default)]
struct ChunkedBodyState {
    phase: ChunkedPhase,
    line: Vec<u8>,
    decoded_tail: Vec<u8>,
}

/// Stateful chunked transfer rewriter for request bodies.
#[derive(Debug, Clone, Default)]
struct ChunkedRewriteState {
    parser: ChunkedBodyState,
    substitution_tail: Vec<u8>,
}

/// Stateful HTTP/2 client-to-server frame parser.
struct Http2State {
    preface_seen: bool,
    buffer: Vec<u8>,
    header_block: Option<Http2HeaderBlock>,
    /// Highest client-initiated stream id seen so far. New client streams must
    /// use strictly increasing ids; a reused id is a protocol violation.
    highest_client_stream_id: u32,
    open_request_streams: HashSet<u32>,
    data_tails: HashMap<u32, Vec<u8>>,
    request_summaries: HashMap<u32, RequestSummary>,
    decoder: HpackDecoder<'static>,
    encoder: HpackEncoder<'static>,
}

/// Accumulated HEADERS/CONTINUATION block for one stream.
struct Http2HeaderBlock {
    stream_id: u32,
    end_stream: bool,
    block: Vec<u8>,
}

/// Parsed HTTP/2 frame view.
struct Http2Frame<'a> {
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: &'a [u8],
    raw: &'a [u8],
}

type Http2Headers = Vec<(Vec<u8>, Vec<u8>)>;

/// Header fields to set on a request, as `(name, rendered value)`. The
/// rendered value is zeroized on drop.
type CredentialFields = Vec<(String, SecretString)>;

/// Current chunked-body parser phase.
#[derive(Debug, Clone, Default)]
enum ChunkedPhase {
    /// Reading a chunk-size line.
    #[default]
    SizeLine,
    /// Reading exactly `remaining` chunk-data bytes.
    Data { remaining: usize },
    /// Reading the CRLF after chunk data.
    DataCrlf { seen_cr: bool },
    /// Reading trailer lines until the empty line.
    TrailerLine,
}

/// Evidence used to verify the destination of a proxied connection.
struct SecretHostIdentity<'a> {
    guest_ip: IpAddr,
    shared: &'a SharedState,
}

/// Authority rule applied to inspected HTTP metadata.
#[derive(Clone)]
enum HttpAuthorityValidator {
    /// Require every HTTP authority-bearing field to match this TLS SNI.
    Sni(String),
    /// Require every HTTP authority-bearing field to be allowed by egress policy.
    Policy {
        guest_dst: SocketAddr,
        /// The snapshot this connection was admitted under: the decision and the revision a
        /// refusal reports come from the same read.
        network_policy: PolicySnapshot,
        shared: Arc<SharedState>,
        /// Secret eligibility and passthrough are connection-scoped. Keep their
        /// proven host identity even when network policy also permits another host.
        secret_host: Option<String>,
    },
}

/// Where a secrets handler reports the refusals it decides.
///
/// The revision is the one the connection was admitted under: the handler never reads the policy
/// handle again, so a refusal reports the snapshot its own decision consulted.
struct ViolationReporting {
    shared: Arc<SharedState>,
    guest_dst: SocketAddr,
    revision: u64,
}

/// A secrets-handler refusal that is recorded with its own site (R4).
struct RecordedBlock<'a> {
    /// The decision rule that refused.
    site: RefusalSite,
    /// The authority the guest sent, exactly as the check saw it; `None` uses the connection
    /// name.
    ///
    /// It is deliberately not normalized here: the reporter owns what a record may say about a
    /// name, and normalizing on this path would allocate for every block even when no sink is
    /// installed.
    authority: Option<Cow<'a, str>>,
}

/// Why a guest HTTP/2 header block could not be accepted.
///
/// Only a configured limit is a policy decision worth recording; malformed input is refused
/// without a record (a scope boundary, not an oversight).
enum HeaderDecodeError {
    /// The block is not a decodable HPACK header block.
    Malformed,
    /// The block exceeds the decoded header field or byte limit.
    Limit,
}

/// How this connection's destination identity was established for the purpose
/// of origin-scoped header credentials.
///
/// Header credentials additionally require the *destination identity* the
/// existing secret layer already relies on: on direct TLS the credential host
/// must be bound to the original guest destination IP by the DNS cache, so a
/// guest cannot point an intercepted connection at another IP while supplying
/// the authorized SNI. A CONNECT-derived authority is recorded for the
/// connection, but is never sufficient by itself for header-credential
/// injection because the proxy resolved the destination after the guest supplied
/// the authority; the DNS pin must still bind the credential host to the guest
/// destination now that connections retain that destination authority.
#[derive(Debug, Clone)]
enum CredentialIdentity {
    /// No verified destination identity: no header credential is injected.
    Unverified,
    /// The proxy verified the SNI against the HTTP CONNECT authority, but no
    /// DNS pin established the credential host for the guest destination.
    ConnectAuthority,
    /// Direct TLS: the credential host must appear among the hostnames that
    /// the original guest destination IP resolved from at connection setup.
    DnsPinned {
        /// Hostnames bound to the guest IP by a live DNS-cache entry.
        hostnames: Vec<String>,
        /// Whether the guest IP is this sandbox's host gateway (which the
        /// synthesized host alias resolves to without a DNS lookup).
        gateway_bound: bool,
    },
}

/// The request-origin components a header credential is scoped against.
struct CredentialRequestOrigin {
    /// Lowercased request authority host (no trailing dot).
    host: String,
    /// Request authority port, defaulted to 443 when absent.
    port: u16,
    /// False only when an explicit non-`https` scheme was observed.
    scheme_https: bool,
    /// False only when an absolute-form target disagreed with the Host header
    /// in host or port (HTTP/1); always true for HTTP/2 or relative targets.
    absolute_form_agrees: bool,
}

/// Parsed HTTP/1 request metadata needed for validation and framing.
struct HttpRequestMetadata {
    host_headers: Vec<String>,
    target_authority: Option<String>,
    /// Scheme of an absolute-form request target, if one was present.
    target_scheme: Option<String>,
}

/// Supported request transfer-encoding after strict validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransferEncoding {
    Chunked,
}

/// HTTP request framing decision for a complete header block.
struct RequestFraming {
    state: HttpState,
    body_in_request: usize,
    body_substitution_allowed: bool,
}

/// Output from processing one chunked-body plaintext fragment.
struct ChunkedRewriteResult {
    output: Vec<u8>,
    body_end: Option<usize>,
}

/// Event emitted by the chunked transfer parser.
enum ChunkedBodyEvent<'a> {
    SizeLine(&'a [u8]),
    Payload(&'a [u8]),
    ZeroChunk,
    TrailerLine(&'a [u8]),
}

/// A secret that passed host matching for this connection.
struct EligibleSecret {
    placeholder: String,
    /// Resolved plaintext, wiped on drop so per-connection copies do not
    /// linger in freed memory.
    value: zeroize::Zeroizing<String>,
    substitute_headers: bool,
    /// When non-empty, restrict header substitution to these field names.
    header_fields: Vec<String>,
    substitute_query: bool,
    substitute_body: bool,
    require_tls_identity: bool,
}

/// A secret whose placeholder is not permitted on this connection.
struct IneligibleSecret {
    env_var: String,
    placeholder: String,
    action: BlockingAction,
    /// Why this secret cannot serve the connection; stated in the refusal it causes.
    cause: SecretDenialCause,
    /// Whether an `allowed_hosts` pattern matches the connection name; lets a duplicate
    /// declaration defer to the one that would serve this host.
    covers_name: bool,
    /// Whether a refusal may name this secret by its environment variable. False when that name
    /// itself carries a configured placeholder (R4): the guest would otherwise read the
    /// placeholder out of the denial.
    names_credential: bool,
}

/// Details about a blocked secret placeholder.
struct SecretViolationReport {
    action: BlockingAction,
    env_var: String,
    placeholder: String,
    protocol: RequestProtocol,
    location: RequestLocation,
    match_form: PlaceholderMatchForm,
    method: Option<String>,
    path: Option<String>,
    host: Option<String>,
    http2_stream_id: Option<u32>,
    /// Why the refused secret could not serve this connection.
    cause: SecretDenialCause,
    /// Whether the refusal may name the secret by its environment variable.
    names_credential: bool,
}

/// Minimal request metadata safe to include in violation logs.
#[derive(Clone, Default)]
struct RequestSummary {
    method: Option<String>,
    path: Option<String>,
    host: Option<String>,
}

/// Blocking action to take when an ineligible placeholder is detected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum BlockingAction {
    Block,
    #[default]
    BlockAndLog,
    BlockAndTerminate,
}

/// Request protocol where a violation was detected.
#[derive(Debug, Clone, Copy)]
enum RequestProtocol {
    Http1,
    Http2,
    Opaque,
}

/// Request location where a placeholder matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestLocation {
    Header,
    Query,
    BasicAuth,
    Body,
    ChunkMetadata,
    Trailer,
    Unknown,
}

/// Representation that matched the configured placeholder.
#[derive(Debug, Clone, Copy)]
enum PlaceholderMatchForm {
    Raw,
    PercentDecoded,
    JsonUnescaped,
    BasicAuthDecoded,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl EligibleSecret {
    /// Returns true if any of the header-side substitution scopes is enabled
    /// (`headers` or `query`).
    fn wants_header_injection(&self) -> bool {
        self.substitute_headers || self.substitute_query
    }

    /// Returns true when this secret may be substituted in a header with the
    /// given field name.
    fn header_field_allowed(&self, name: &[u8]) -> bool {
        header_field_allowed(self.substitute_headers, &self.header_fields, name)
    }

    /// Returns true when the current header bytes contain this secret's
    /// placeholder in a header-substitution scope.
    fn may_substitute_in_headers(&self, headers: &[u8]) -> bool {
        if !self.wants_header_injection() {
            return false;
        }

        let needle = self.placeholder.as_bytes();
        if (self.substitute_headers || self.substitute_query) && contains_bytes(headers, needle) {
            return true;
        }

        // Search decoded Basic auth credentials, not the raw header value.
        if self.substitute_headers {
            return basic_auth_decoded_contains(
                String::from_utf8_lossy(headers).as_ref(),
                &self.placeholder,
            );
        }

        false
    }

    /// Substitute this secret's placeholder in the headers portion, scoped by
    /// the secret's `headers` / `basic_auth` / `query` flags.
    fn substitute_in_headers(&self, headers: &str) -> String {
        let mut result = String::with_capacity(headers.len());
        for (i, line) in headers.split("\r\n").enumerate() {
            if i > 0 {
                result.push_str("\r\n");
            }
            match self.substitute_in_header_line(line, i == 0) {
                Some(s) => result.push_str(&s),
                None => result.push_str(line),
            }
        }
        result
    }

    /// Substitute this secret's placeholder in a single header line. Returns
    /// `None` if the line is not in scope for any of the requested substitution
    /// modes.
    fn substitute_in_header_line(&self, line: &str, is_request_line: bool) -> Option<String> {
        if is_request_line {
            return self
                .substitute_query
                .then(|| substitute_query_in_request_line(line, &self.placeholder, &self.value))
                .flatten();
        }

        if !self.header_field_allowed(header_field_name(line.as_bytes())) {
            return None;
        }

        if is_authorization_header(line)
            && let Some(replaced) = self.substitute_basic_auth_header(line)
        {
            return Some(replaced);
        }
        Some(line.replace(&self.placeholder, &self.value))
    }

    /// Decode `Basic <base64>` credentials, substitute the placeholder in the
    /// decoded `user:password`, and return the re-encoded line. Returns `None`
    /// if the line isn't `Basic` scheme or the decoded credentials don't
    /// contain the placeholder. Non-Basic schemes (e.g. `Bearer`) are handled
    /// by `substitute_headers` instead.
    fn substitute_basic_auth_header(&self, line: &str) -> Option<String> {
        let decoded = decode_basic_credentials(line)?;
        if !decoded.contains(&self.placeholder) {
            return None;
        }
        let (name, _) = line.split_once(':')?;
        let replaced = decoded.replace(&self.placeholder, &self.value);
        Some(format!(
            "{name}: Basic {}",
            BASE64.encode(replaced.as_bytes())
        ))
    }
}

impl BlockingAction {
    fn from_violation_action(action: &SecretViolationAction) -> Option<Self> {
        match action {
            SecretViolationAction::Block => Some(Self::Block),
            SecretViolationAction::BlockAndLog => Some(Self::BlockAndLog),
            SecretViolationAction::BlockAndTerminate => Some(Self::BlockAndTerminate),
        }
    }

    fn into_violation_action(self) -> SecretViolationAction {
        match self {
            Self::Block => SecretViolationAction::Block,
            Self::BlockAndLog => SecretViolationAction::BlockAndLog,
            Self::BlockAndTerminate => SecretViolationAction::BlockAndTerminate,
        }
    }
}

impl fmt::Display for BlockingAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Block => "block",
            Self::BlockAndLog => "block-and-log",
            Self::BlockAndTerminate => "block-and-terminate",
        };
        f.write_str(value)
    }
}

impl fmt::Display for RequestProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Http1 => "http/1.1",
            Self::Http2 => "http/2",
            Self::Opaque => "opaque",
        };
        f.write_str(value)
    }
}

impl fmt::Display for RequestLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Header => "header",
            Self::Query => "query",
            Self::BasicAuth => "authorization_basic",
            Self::Body => "body",
            Self::ChunkMetadata => "chunk_metadata",
            Self::Trailer => "trailer",
            Self::Unknown => "unknown",
        };
        f.write_str(value)
    }
}

impl RequestLocation {
    /// The wire location a refusal reports for a placeholder found here.
    fn placeholder_location(self) -> PlaceholderLocation {
        match self {
            Self::Header => PlaceholderLocation::Header,
            Self::Query => PlaceholderLocation::Query,
            Self::BasicAuth => PlaceholderLocation::BasicAuth,
            Self::Body => PlaceholderLocation::Body,
            Self::ChunkMetadata => PlaceholderLocation::ChunkMetadata,
            Self::Trailer => PlaceholderLocation::Trailer,
            Self::Unknown => PlaceholderLocation::Unknown,
        }
    }
}

impl fmt::Display for PlaceholderMatchForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Raw => "raw",
            Self::PercentDecoded => "percent_decoded",
            Self::JsonUnescaped => "json_unescaped",
            Self::BasicAuthDecoded => "basic_auth_decoded",
        };
        f.write_str(value)
    }
}

impl Default for Http2State {
    fn default() -> Self {
        Self {
            preface_seen: false,
            buffer: Vec::new(),
            header_block: None,
            highest_client_stream_id: 0,
            open_request_streams: HashSet::new(),
            data_tails: HashMap::new(),
            request_summaries: HashMap::new(),
            decoder: HpackDecoder::with_dynamic_size(4096),
            encoder: HpackEncoder::with_dynamic_size(4096),
        }
    }
}

impl SecretsHandler {
    /// Create a handler for a specific connection.
    ///
    /// Filters secrets by host matching against the SNI. Only secrets
    /// whose `allowed_hosts` match `sni` will be substituted.
    /// `tls_intercepted` indicates whether this is a MITM connection
    /// (true) or a bypass/plain connection (false).
    pub fn new(config: &SecretsConfig, sni: &str, tls_intercepted: bool) -> Self {
        Self::new_inner(
            config,
            sni,
            tls_intercepted,
            None,
            None,
            false,
            CredentialIdentity::Unverified,
        )
    }

    /// Create a handler for a TLS-intercepted connection.
    ///
    /// An exact IP literal must match the guest destination IP. For named hosts,
    /// SNI must match the allow list and have a DNS-cache binding or a verified host alias.
    pub fn new_tls_intercepted(
        config: &SecretsConfig,
        sni: &str,
        guest_ip: IpAddr,
        shared: &SharedState,
    ) -> Self {
        Self::new_inner(
            config,
            sni,
            true,
            Some(SecretHostIdentity { guest_ip, shared }),
            Some(HttpAuthorityValidator::Sni(sni.to_string())),
            false,
            snapshot_dns_pin(guest_ip, shared),
        )
    }

    /// TLS-intercepted handler for connections tunnelled via HTTP CONNECT.
    ///
    /// Legacy secret substitution can use the CONNECT-verified SNI, but
    /// origin-scoped header credentials still require a DNS pin for the guest
    /// destination and are not injected on this path.
    pub(crate) fn new_tls_intercepted_via_connect(config: &SecretsConfig, sni: &str) -> Self {
        Self::new_inner(
            config,
            sni,
            true,
            None,
            Some(HttpAuthorityValidator::Sni(sni.to_string())),
            false,
            CredentialIdentity::ConnectAuthority,
        )
    }

    /// Create a handler for a plain-HTTP (non-TLS) connection.
    ///
    /// Only substitutes secrets that have opted in with `require_tls_identity(false)`.
    /// An exact IP literal must match the guest destination IP. Named hosts
    /// still require a DNS-cache binding or a verified host alias.
    pub fn new_plain_http(
        config: &SecretsConfig,
        host: &str,
        guest_ip: IpAddr,
        shared: &SharedState,
    ) -> Self {
        Self::new_inner(
            config,
            host,
            false,
            Some(SecretHostIdentity { guest_ip, shared }),
            Some(HttpAuthorityValidator::Sni(host.to_string())),
            false,
            snapshot_dns_pin(guest_ip, shared),
        )
    }

    /// Create a plain-HTTP handler that enforces egress policy for each HTTP authority.
    pub(crate) fn new_plain_http_policy(
        config: &SecretsConfig,
        host: &str,
        guest_dst: SocketAddr,
        network_policy: PolicySnapshot,
        shared: Arc<SharedState>,
    ) -> Self {
        let identity = (!host.is_empty()).then_some(SecretHostIdentity {
            guest_ip: guest_dst.ip(),
            shared: shared.as_ref(),
        });
        Self::new_inner(
            config,
            host,
            false,
            identity,
            Some(HttpAuthorityValidator::Policy {
                guest_dst,
                network_policy,
                shared: shared.clone(),
                secret_host: config.has_host_scoped_secrets().then(|| host.to_string()),
            }),
            false,
            // Plain HTTP and no single pinned SNI: no header credential is
            // authorized on a Policy-validated connection.
            CredentialIdentity::Unverified,
        )
    }

    /// Handler for a plain-HTTP connection with no usable Host header.
    ///
    /// The host can't be proven, so secrets are blocked unless every one is
    /// host-agnostic (`HostPattern::Any`) — only then is substitution safe.
    pub fn new_plain_http_invalid_host(config: &SecretsConfig) -> Self {
        let host_scoped = config
            .secrets
            .iter()
            .any(|secret| secret.allowed_hosts.iter().any(|h| *h != HostPattern::Any));

        Self::new_inner(
            config,
            "",
            false,
            None,
            None,
            host_scoped,
            CredentialIdentity::Unverified,
        )
    }

    /// Handler for HTTP metadata that must never receive substituted secrets.
    ///
    /// This is used for proxy-owned CONNECT headers. Placeholders there are
    /// treated as violations according to their configured action unless a
    /// passthrough policy explicitly allows forwarding the placeholder.
    pub(crate) fn new_plain_http_untrusted_metadata(config: &SecretsConfig) -> Self {
        Self::new_inner(
            config,
            "",
            false,
            None,
            None,
            true,
            CredentialIdentity::Unverified,
        )
    }

    fn new_inner(
        config: &SecretsConfig,
        sni: &str,
        tls_intercepted: bool,
        identity: Option<SecretHostIdentity<'_>>,
        http_authority: Option<HttpAuthorityValidator>,
        force_ineligible: bool,
        credential_identity: CredentialIdentity,
    ) -> Self {
        let mut eligible_for_substitution = Vec::new();
        let mut ineligible_for_substitution = Vec::new();
        let mut hosts_by_placeholder: Vec<(&str, Arc<[HostPattern]>)> = Vec::new();
        let placeholders: Vec<&str> = config
            .secrets
            .iter()
            .map(|secret| secret.placeholder.as_str())
            .collect();
        let mut max_detection_window_len = 0;
        let mut max_body_placeholder_len = 0;
        let mut placeholder_limit_exceeded = false;

        for secret in &config.secrets {
            if secret.placeholder.len() > MAX_SECRET_PLACEHOLDER_BYTES {
                placeholder_limit_exceeded = true;
            }
            max_detection_window_len = max_detection_window_len.max(max_placeholder_detection_len(
                secret.placeholder.len().min(MAX_SECRET_PLACEHOLDER_BYTES),
            ));

            let mut resolution_failed = false;
            let resolved_value = match &secret.source {
                Some(SecretSource::File { path }) => match file_source::read_file_secret(path) {
                    Ok(value) => Some(value),
                    Err(error) => {
                        tracing::warn!(
                            env_var = %secret.env_var,
                            error = error.kind_str(),
                            "file-backed secret unresolved; blocking placeholder on this connection"
                        );
                        resolution_failed = true;
                        None
                    }
                },
                _ => Some(secret.value.clone()),
            };

            // The identity check runs even when the file read failed, so a refusal can say
            // whether the destination or the credential was the problem.
            let host_verified =
                !force_ineligible && secret_host_allowed(secret, sni, identity.as_ref());
            let host_allowed = host_verified && !resolution_failed;
            // Substitution and placeholder passthrough are independent policies. A verified
            // destination trusted with the credential receives its placeholder unchanged wherever
            // substitution is off; any other destination is refused wherever its placeholder
            // appears.
            if host_allowed && let Some(value) = resolved_value {
                if secret.substitution.body {
                    max_body_placeholder_len = max_body_placeholder_len
                        .max(secret.placeholder.len().min(MAX_SECRET_PLACEHOLDER_BYTES));
                }
                eligible_for_substitution.push(EligibleSecret {
                    placeholder: secret.placeholder.clone(),
                    value,
                    substitute_headers: secret.substitution.headers,
                    header_fields: secret.substitution.header_fields.clone(),
                    substitute_query: secret.substitution.query,
                    substitute_body: secret.substitution.body,
                    require_tls_identity: secret.require_tls_identity,
                });
                if !secret.require_tls_identity || tls_intercepted {
                    continue;
                }
            }

            // A failed file resolution is never rescued by passthrough: an
            // operator who configured a live credential source wants the
            // request refused, not a dead placeholder forwarded upstream.
            //
            // A per-secret blocking action overrides the global passthrough default.
            // Per-secret passthrough falls back to the global policy off its hosts.
            let passthrough_allowed = secret
                .passthrough_hosts
                .iter()
                .any(|pattern| host_pattern_allowed(pattern, sni, identity.as_ref()))
                || (secret.violation_action.is_none()
                    && config.passthrough_hosts.as_ref().is_some_and(|hosts| {
                        hosts
                            .iter()
                            .any(|pattern| host_pattern_allowed(pattern, sni, identity.as_ref()))
                    }));

            if !resolution_failed && passthrough_allowed {
                continue;
            }

            // Report the reason that, fixed, lets the request through (R1). With the file and the
            // destination both wrong no single fix does; the destination is reported, because
            // restoring the file alone changes nothing.
            let tls_identity_met = !secret.require_tls_identity || tls_intercepted;
            let covers_name = secret
                .allowed_hosts
                .iter()
                .any(|pattern| pattern.matches(sni));
            let cause = if resolution_failed
                && ((host_verified && tls_identity_met) || passthrough_allowed)
            {
                SecretDenialCause::CredentialUnavailable
            } else if force_ineligible || sni.is_empty() {
                // No usable destination name, whichever handler was built: a plain-HTTP request
                // or stream with no `Host`, or proxy-owned CONNECT metadata.
                SecretDenialCause::DestinationUnverified
            } else if !covers_name {
                SecretDenialCause::HostNotCovered {
                    substituted_for: substituted_for(
                        &mut hosts_by_placeholder,
                        config,
                        &secret.placeholder,
                    ),
                }
            } else {
                // Covered by name: the DNS pin failed, or the TLS identity the secret requires
                // is missing on this plain-HTTP connection.
                SecretDenialCause::DestinationUnverified
            };

            // A name that carries a configured placeholder would put that placeholder into the
            // 403 and the record, which R4 forbids. Such a refusal does not name the credential.
            let names_credential = !placeholders.iter().any(|placeholder| {
                !placeholder.is_empty() && secret.env_var.contains(*placeholder)
            });

            let action = secret
                .violation_action
                .as_ref()
                .unwrap_or(&config.violation_action);
            ineligible_for_substitution.push(IneligibleSecret {
                env_var: secret.env_var.clone(),
                placeholder: secret.placeholder.clone(),
                action: BlockingAction::from_violation_action(action).unwrap_or_default(),
                cause,
                covers_name,
                names_credential,
            });
        }

        // Duplicate declarations must not revoke the placeholder permission
        // granted by a declaration eligible on this verified connection.
        ineligible_for_substitution.retain(|ineligible| {
            !eligible_for_substitution.iter().any(|eligible| {
                ineligible.placeholder == eligible.placeholder
                    && (!eligible.require_tls_identity || tls_intercepted)
            })
        });

        // Duplicate declarations are one credential to the reader: a declaration that does not
        // cover this name takes the reason and the name of one of the same placeholder that does,
        // which is the declaration that would serve this host. Its own reason can be anything,
        // including `credential-unavailable` through a passthrough rule, because the covering
        // declaration still refuses once that file is restored.
        //
        // Known corner, accepted rather than fixed: when the covering declaration is
        // `credential-unavailable` only through that passthrough rule, restoring its file makes it
        // forward the placeholder rather than serve it, so the reported fix is incomplete. Getting
        // it right needs a second, cross-declaration pass for a configuration that declares one
        // placeholder twice, covers the name with one, and adds passthrough on top.
        for index in 0..ineligible_for_substitution.len() {
            if ineligible_for_substitution[index].covers_name {
                continue;
            }
            let placeholder = &ineligible_for_substitution[index].placeholder;
            let covering = ineligible_for_substitution
                .iter()
                .find(|other| other.covers_name && other.placeholder == *placeholder)
                .map(|other| {
                    (
                        other.cause.clone(),
                        other.env_var.clone(),
                        other.names_credential,
                    )
                });
            if let Some((cause, env_var, names_credential)) = covering {
                let ineligible = &mut ineligible_for_substitution[index];
                ineligible.cause = cause;
                ineligible.env_var = env_var;
                ineligible.names_credential = names_credential;
            }
        }

        Self {
            eligible_for_substitution,
            ineligible_for_substitution,
            tls_intercepted,
            sni: sni.to_string(),
            guest_dst: None,
            max_detection_window_len,
            max_body_placeholder_len,
            placeholder_limit_exceeded,
            prev_tail: Vec::new(),
            http_state: HttpState::AwaitingHeaders,
            http_authority,
            opaque: false,
            strict_upgrade: None,
            http1_request_summary: None,
            http_pending: Vec::new(),
            unsupported_body_tail: Vec::new(),
            http2_state: None,
            http1_requests: 0,
            http1_response_allowed: false,
            http1_bad_request: false,
            http1_violation: None,
            header_credentials: Vec::new(),
            credential_identity,
            reporting: None,
        }
    }

    /// Attach the origin-scoped header credentials authorized for this launch.
    ///
    /// Values are held in memory for the connection's lifetime; an empty list
    /// is the default for connections with no credentials.
    pub fn with_header_credentials(mut self, credentials: Vec<ResolvedHeaderCredential>) -> Self {
        self.header_credentials = credentials;
        self
    }

    /// Attach the original guest destination for structured violation logs.
    pub fn with_guest_dst(mut self, guest_dst: SocketAddr) -> Self {
        self.guest_dst = Some(guest_dst);
        self
    }

    /// A hostname-only admission requires HTTP authority until a verified upgrade.
    pub(crate) fn with_require_http(mut self, require_http: bool) -> Self {
        self.strict_upgrade = require_http.then(UpgradeTracker::default);
        self
    }

    /// Only the upstream peer can confirm a WebSocket protocol switch.
    pub(crate) fn observe_upstream(&mut self, data: &[u8]) {
        if !self.opaque
            && self.http2_state.is_none()
            && let Some(tracker) = &mut self.strict_upgrade
        {
            self.opaque = tracker.observe_response(data);
        }
    }

    /// Report this connection's refusals as egress refusals, attributed to `guest_dst` and to the
    /// policy revision the snapshot the connection was admitted under reports.
    ///
    /// The snapshot is taken rather than a bare revision, so a decision made against one policy
    /// and a record reporting another's revision cannot be paired by a caller.
    ///
    /// Nothing is reported until this is called, so a handler built for a non-guest purpose (a
    /// bare unit test, a probe) records nothing.
    pub(crate) fn with_refusal_reporting(
        mut self,
        shared: Arc<SharedState>,
        guest_dst: SocketAddr,
        policy: &PolicySnapshot,
    ) -> Self {
        self.reporting = Some(ViolationReporting {
            shared,
            guest_dst,
            revision: policy.revision(),
        });
        self
    }

    /// Substitute secrets in plaintext data (guest → server direction).
    ///
    /// Splits the HTTP message on `\r\n\r\n` to scope substitution:
    /// - `headers`: substitutes in the header portion (before boundary)
    /// - `basic_auth`: substitutes in Authorization headers specifically
    /// - `query`: substitutes in the request line (first line, query portion)
    /// - `body`: substitutes in the body portion (after boundary)
    ///
    /// Returns the violation action if a placeholder is detected going to a
    /// disallowed host.
    pub fn substitute<'a>(
        &mut self,
        data: &'a [u8],
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        if self.placeholder_limit_exceeded {
            tracing::error!(
                "secret configuration rejected: placeholder exceeds {} bytes",
                MAX_SECRET_PLACEHOLDER_BYTES
            );
            return Err(SecretViolationAction::Block);
        }

        if self.opaque {
            return self.scan_opaque(data);
        }

        if self
            .strict_upgrade
            .as_ref()
            .is_some_and(UpgradeTracker::awaiting_upgrade)
        {
            return Err(SecretViolationAction::Block);
        }

        if self.http2_state.is_some() {
            return self.substitute_http2(data);
        }

        // Body bytes cannot start a new protocol, even when they resemble an
        // HTTP/2 preface. Consume them according to the established framing.
        match std::mem::replace(&mut self.http_state, HttpState::AwaitingHeaders) {
            HttpState::BufferingBody { remaining } => {
                return self.substitute_buffered_body(data, remaining);
            }
            HttpState::InBody { remaining } => {
                return self.substitute_body_chunk(data, remaining);
            }
            HttpState::InChunkedBody { state } => {
                return self.substitute_chunked_body_chunk(data, state);
            }
            HttpState::InChunkedRewriteBody { state } => {
                return self.substitute_chunked_rewrite_body_chunk(data, state);
            }
            HttpState::AwaitingHeaders => {}
        }

        if self.http_pending.is_empty() {
            if has_complete_http2_preface(data) {
                if self.strict_upgrade.is_some() && self.http1_requests != 0 {
                    return Err(SecretViolationAction::Block);
                }
                self.http2_state = Some(Http2State::default());
                return self.substitute_http2(data);
            }
            if is_http2_preface_prefix(data) {
                self.http_pending.extend_from_slice(data);
                return Ok(Cow::Owned(Vec::new()));
            }
        } else {
            let mut pending_prefix = Vec::with_capacity(self.http_pending.len() + data.len());
            pending_prefix.extend_from_slice(&self.http_pending);
            pending_prefix.extend_from_slice(data);
            if has_complete_http2_preface(&pending_prefix) {
                if self.strict_upgrade.is_some() && self.http1_requests != 0 {
                    return Err(SecretViolationAction::Block);
                }
                self.http_pending.clear();
                self.http2_state = Some(Http2State::default());
                return self.substitute_http2(&pending_prefix);
            }
            if is_http2_preface_prefix(&pending_prefix) {
                self.http_pending = pending_prefix;
                return Ok(Cow::Owned(Vec::new()));
            }
        }

        if !self.http_pending.is_empty() {
            self.http_pending.extend_from_slice(data);
            let header_boundary = find_header_boundary(&self.http_pending);
            let head_end = header_boundary.unwrap_or(self.http_pending.len());
            if self.should_validate_http_head(&self.http_pending[..head_end])
                && has_malformed_http_line_endings(
                    &self.http_pending[..head_end],
                    header_boundary.is_none(),
                )
            {
                return Err(self.reject_malformed_http_head());
            }
            if http_request_line_has_binary_control(&self.http_pending) {
                let pending = std::mem::take(&mut self.http_pending);
                let output = self.scan_opaque(&pending)?.into_owned();
                return Ok(Cow::Owned(output));
            }
            if header_boundary.unwrap_or(self.http_pending.len()) > MAX_HTTP_HEADER_BYTES {
                return Err(SecretViolationAction::Block);
            }
            if header_boundary.is_none() {
                if first_line_is_not_http_request(&self.http_pending)
                    || !looks_like_http_request_prefix(&self.http_pending)
                {
                    let pending = std::mem::take(&mut self.http_pending);
                    let output = self.scan_opaque(&pending)?.into_owned();
                    return Ok(Cow::Owned(output));
                }
                return Ok(Cow::Owned(Vec::new()));
            }

            let pending = std::mem::take(&mut self.http_pending);
            let output = self.substitute_headers(&pending)?.into_owned();
            return Ok(Cow::Owned(output));
        }

        let header_boundary = find_header_boundary(data);
        let head_end = header_boundary.unwrap_or(data.len());
        if self.should_validate_http_head(&data[..head_end])
            && has_malformed_http_line_endings(&data[..head_end], header_boundary.is_none())
        {
            return Err(self.reject_malformed_http_head());
        }

        if http_request_line_has_binary_control(data) {
            return self.scan_opaque(data);
        }

        if header_boundary.is_none() {
            if !looks_like_http_request_prefix(data) || first_line_is_not_http_request(data) {
                return self.scan_opaque(data);
            }
            if data.len() > MAX_HTTP_HEADER_BYTES {
                return Err(SecretViolationAction::Block);
            }
            self.http_pending.extend_from_slice(data);
            return Ok(Cow::Owned(Vec::new()));
        }

        self.substitute_headers(data)
    }

    /// Build a 400 response when the first HTTP/1 request head used a bare CR or LF.
    pub(crate) fn http1_bad_request_response(&self) -> Option<Vec<u8>> {
        self.http1_bad_request.then(malformed_http_head_response)
    }

    /// Build a secret-policy denial only for the first recognized HTTP/1 request: the refused
    /// placeholder's facts, then `remedy` when one is configured.
    /// The relay must also ensure no upstream response has reached the guest.
    pub(crate) fn http1_violation_response(&self, remedy: Option<&str>) -> Option<Vec<u8>> {
        if !self.http1_response_allowed {
            return None;
        }
        let report = self.http1_violation.as_ref()?;

        let denial = SecretDenial {
            credential: report.names_credential.then_some(report.env_var.as_str()),
            location: report.location.placeholder_location(),
            cause: &report.cause,
        };

        Some(secret_http_forbidden_response(&denial, &self.sni, remedy))
    }

    fn should_validate_http_head(&self, data: &[u8]) -> bool {
        self.strict_upgrade.is_some() || looks_like_policed_http_head(data)
    }

    fn reject_malformed_http_head(&mut self) -> SecretViolationAction {
        let first_request = self.http1_requests == 0;
        if first_request {
            self.http1_requests = 1;
        }
        self.http1_bad_request = first_request;
        self.http_pending.clear();
        SecretViolationAction::Block
    }

    fn scan_opaque<'a>(&mut self, data: &'a [u8]) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        // Hostname-only strict flows enter opaque mode only after the upstream
        // WebSocket handshake. Other flows retain their connection-level policy.
        if !self.opaque
            && (self.strict_upgrade.is_some()
                || (self.http_authority.is_some() && opaque_prefix_might_be_http(data)))
        {
            return Err(SecretViolationAction::Block);
        }
        self.opaque = true;
        let report = detect_blocking_action_with_tail(
            &self.ineligible_for_substitution,
            &self.prev_tail,
            data,
            "",
            RequestProtocol::Opaque,
            RequestLocation::Unknown,
            None,
        );
        self.apply_blocking_action(report)?;
        self.update_opaque_tail(data);
        Ok(Cow::Borrowed(data))
    }

    fn update_opaque_tail(&mut self, data: &[u8]) {
        let mut scan = Vec::with_capacity(self.prev_tail.len() + data.len());
        scan.extend_from_slice(&self.prev_tail);
        scan.extend_from_slice(data);

        let base_len = self
            .max_detection_window_len
            .max(AUTHORIZATION_HEADER_NAME.len() + 2)
            .saturating_sub(1);
        let authorization_line = scan
            .windows(AUTHORIZATION_HEADER_NAME.len())
            .rposition(|window| window.eq_ignore_ascii_case(AUTHORIZATION_HEADER_NAME))
            .and_then(|start| {
                let line = &scan[start..];
                (!line.windows(2).any(|window| window == b"\r\n")).then_some(line)
            });

        if let Some(line) = authorization_line
            && line.len() > MAX_HTTP_HEADER_BYTES
            && let Some(encoded) = opaque_basic_auth_payload(line)
        {
            let mut suffix_start = encoded.len().saturating_sub(base_len);
            suffix_start -= suffix_start % 4;
            self.prev_tail.clear();
            self.prev_tail.extend_from_slice(AUTHORIZATION_HEADER_NAME);
            self.prev_tail.extend_from_slice(b" Basic ");
            self.prev_tail.extend_from_slice(&encoded[suffix_start..]);
            return;
        }

        let tail_len = authorization_line
            .filter(|line| line.len() <= MAX_HTTP_HEADER_BYTES)
            .map_or(base_len, <[u8]>::len);
        update_tail_buffer(&mut self.prev_tail, data, tail_len.max(base_len));
    }

    fn substitute_http2<'a>(
        &mut self,
        data: &[u8],
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        let mut state = self.http2_state.take().unwrap_or_default();
        let output = state.process(self, data)?;
        self.http2_state = Some(state);
        Ok(Cow::Owned(output))
    }

    fn substitute_headers<'a>(
        &mut self,
        data: &'a [u8],
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        if let Some(boundary) = find_header_boundary(data) {
            let header_bytes = &data[..boundary];
            if !skip_leading_empty_http_lines(header_bytes).is_empty()
                && looks_like_http_request_prefix(header_bytes)
                && !first_line_is_not_http_request(header_bytes)
                && !http_header_names_are_valid(header_bytes)
            {
                return Err(self.reject_malformed_http_head());
            }
        }
        self.http1_requests = self.http1_requests.saturating_add(1);
        self.http1_response_allowed =
            self.http1_requests == 1 && classify_http_request(data) == Some(true);
        self.substitute_ready(data)
    }

    fn substitute_ready<'a>(
        &mut self,
        data: &'a [u8],
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        // Split raw bytes at the header boundary BEFORE converting to owned strings.
        // This avoids position shifts from from_utf8_lossy replacement chars.
        let boundary = find_header_boundary(data);
        if self.strict_upgrade.is_some() {
            if self.http_authority.is_none() {
                return Err(SecretViolationAction::Block);
            }
            let end = boundary
                .filter(|&end| end <= MAX_HTTP_HEADER_BYTES)
                .ok_or(SecretViolationAction::Block)?;
            let headers = &data[..end];
            let mut slots = http_header_slots(headers);
            // Enforce HTTP syntax as well as authority. Both parsers must agree
            // where headers end before any data can go upstream.
            if !has_crlf_lines(headers)
                || httparse::Request::new(&mut slots).parse(headers)
                    != Ok(httparse::Status::Complete(end))
            {
                return Err(SecretViolationAction::Block);
            }
        }
        let (header_bytes, after_headers) = match boundary {
            Some(pos) => (&data[..pos], &data[pos..]),
            None => (data, &[] as &[u8]),
        };

        if boundary.is_some() {
            if skip_leading_empty_http_lines(header_bytes).is_empty() {
                if self.strict_upgrade.is_some() {
                    return Err(SecretViolationAction::Block);
                }
            } else if !looks_like_http_request_prefix(header_bytes)
                || first_line_is_not_http_request(header_bytes)
            {
                if self.http_authority.is_some() {
                    return Err(SecretViolationAction::Block);
                }
                return self.scan_opaque(data);
            }
        }

        // A single chunk may carry headers + body + the start of the next
        // pipelined request. Compute how many post-boundary bytes belong to
        // THIS request; the rest is spillover that gets its own recursive
        // pass through `substitute()` so its headers are substituted and
        // its violations are detected.
        let mut body_substitution_allowed = false;
        // Header-credential fields for this request, computed once from the
        // ORIGINAL head. `authorized_http1_credential_fields` runs the strict
        // grammar checks on that original head before returning any field.
        let mut credential_fields: Option<CredentialFields> = None;
        let (body_bytes, spillover) = if boundary.is_some() {
            let header_text = String::from_utf8_lossy(header_bytes);
            let request_summary = http1_request_summary(header_text.as_ref());
            if let Some(validator) = self.http_authority.as_ref() {
                match parse_http_request_metadata(header_bytes)? {
                    Some(metadata) => validate_http1_authority(&metadata, validator)
                        .map_err(|block| self.refuse(block))?,
                    None if self.strict_upgrade.is_some() => {
                        return Err(SecretViolationAction::Block);
                    }
                    None => {}
                }
            }

            // Credential-bearing requests are the only ones allowed to set a
            // named header, so their strict grammar checks run before any
            // rewrite path is chosen. Placed *after* the authority-validator
            // chain (not inside it) so the credential decision does not depend
            // on that chain twice: `credential_connection_ok()` already
            // requires a single pinned SNI.
            credential_fields = self.authorized_http1_credential_fields(header_bytes)?;

            let transfer_encoding = parse_transfer_encoding(header_text.as_ref())?;
            if transfer_encoding.is_some() && parse_content_length(header_text.as_ref())?.is_some()
            {
                return Err(SecretViolationAction::Block);
            }

            if transfer_encoding == Some(TransferEncoding::Chunked) {
                if let Some(tracker) = &mut self.strict_upgrade {
                    tracker.record_request(&header_text);
                }
                return self.substitute_chunked_ready(
                    data,
                    header_bytes,
                    after_headers,
                    header_text.as_ref(),
                );
            }

            let framing = next_state_after_headers(header_text.as_ref(), after_headers)?;
            if self.needs_body_substitution()
                && framing.body_substitution_allowed
                && content_length_exceeds_buffer_limit(header_text.as_ref())?
            {
                return Err(SecretViolationAction::Block);
            }
            if self.needs_body_substitution()
                && framing.body_substitution_allowed
                && let HttpState::InBody { remaining } = &framing.state
            {
                self.http_pending.extend_from_slice(data);
                self.http1_request_summary = Some(request_summary);
                self.http_state = HttpState::BufferingBody {
                    remaining: *remaining,
                };
                return Ok(Cow::Owned(Vec::new()));
            }

            if let Some(tracker) = &mut self.strict_upgrade {
                tracker.record_request(&header_text);
            }
            body_substitution_allowed = framing.body_substitution_allowed;
            self.http_state = framing.state;
            self.http1_request_summary = if matches!(self.http_state, HttpState::InBody { .. }) {
                Some(request_summary)
            } else {
                None
            };
            after_headers.split_at(framing.body_in_request)
        } else {
            (after_headers, &[] as &[u8])
        };

        // Everything from `data` belonging to this request, headers and body.
        let this_request = &data[..header_bytes.len() + body_bytes.len()];

        // Check for disallowed placeholders before forwarding or substituting data.
        self.apply_blocking_action(self.detect_blocking_action(
            this_request,
            String::from_utf8_lossy(header_bytes).as_ref(),
            RequestLocation::Unknown,
        ))?;
        if !body_substitution_allowed {
            self.block_unsupported_body_placeholder(&self.unsupported_body_tail, body_bytes)?;
            if matches!(self.http_state, HttpState::InBody { .. }) {
                update_tail_buffer(
                    &mut self.unsupported_body_tail,
                    body_bytes,
                    self.max_body_placeholder_len.saturating_sub(1),
                );
            } else {
                self.unsupported_body_tail.clear();
            }
        } else {
            self.unsupported_body_tail.clear();
        }
        if matches!(self.http_state, HttpState::InBody { .. }) {
            self.update_tail(body_bytes);
        } else {
            // Do not carry a completed request's bytes into the next request's
            // location classification.
            self.prev_tail.clear();
        }

        if self.eligible_for_substitution.is_empty() && credential_fields.is_none() {
            // No substitution needed; pass this request through and let the
            // recursive call handle the spillover (if any).
            return self.append_pipelined_spillover(data, this_request, spillover);
        }

        // Start with borrowed bytes; allocate only when a substitution is needed.
        let mut header_str = None;
        let mut body = None;

        for secret in &self.eligible_for_substitution {
            // Skip secrets that require TLS identity on non-intercepted connections.
            if secret.require_tls_identity && !self.tls_intercepted {
                continue;
            }

            // Header substitution still uses string helpers after a scoped match.
            if secret.may_substitute_in_headers(header_bytes) {
                let current = header_str
                    .get_or_insert_with(|| String::from_utf8_lossy(header_bytes).into_owned());
                *current = secret.substitute_in_headers(current);
            }

            // Body substitution works on bytes so encoded payloads stay valid.
            if body_substitution_allowed && secret.substitute_body {
                let source = body.as_deref().unwrap_or(body_bytes);
                if let Some(replaced) = replace_bytes(
                    source,
                    secret.placeholder.as_bytes(),
                    secret.value.as_bytes(),
                ) {
                    body = Some(replaced);
                }
            }
        }

        // Apply authorized header credentials after any legacy placeholder
        // substitution: delete every existing field with the configured name,
        // then append exactly one formatted field before the final CRLF.
        // Credentials *set* a field, so they must not be visible to the
        // substitution loop or to the location-scoped violation detection
        // above.
        if let Some(fields) = &credential_fields {
            let source = header_str
                .as_deref()
                .map_or(header_bytes, |headers| headers.as_bytes());
            let rewritten = set_credential_fields_in_head(source, fields)?;
            header_str =
                Some(String::from_utf8(rewritten).map_err(|_| SecretViolationAction::Block)?);
        }

        let header_changed = header_str
            .as_ref()
            .is_some_and(|headers| headers.as_bytes() != header_bytes);
        let body_changed = body.is_some();

        // No header or body replacement was produced. Forward this request
        // unchanged and recurse on the spillover.
        if !header_changed && !body_changed {
            return self.append_pipelined_spillover(data, this_request, spillover);
        }

        let header_len = header_str
            .as_ref()
            .map_or(header_bytes.len(), |headers| headers.len());
        let body_len = body.as_ref().map_or(body_bytes.len(), Vec::len);
        let mut output = Vec::with_capacity(header_len + body_len + spillover.len());

        let body_bytes_out = body.as_deref().unwrap_or(body_bytes);
        // Update Content-Length only when body substitution changed the size.
        if body_changed && body_bytes_out.len() != body_bytes.len() {
            let headers = match header_str {
                Some(headers) => update_content_length(&headers, body_bytes_out.len()),
                None => update_content_length(
                    String::from_utf8_lossy(header_bytes).as_ref(),
                    body_bytes_out.len(),
                ),
            };
            output.extend_from_slice(headers.as_bytes());
        } else if let Some(headers) = header_str {
            output.extend_from_slice(headers.as_bytes());
        } else {
            output.extend_from_slice(header_bytes);
        }

        output.extend_from_slice(body_bytes_out);

        if !spillover.is_empty() {
            let next_out = self.substitute(spillover)?;
            output.extend_from_slice(next_out.as_ref());
        }
        Ok(Cow::Owned(output))
    }

    fn substitute_buffered_body<'a>(
        &mut self,
        data: &'a [u8],
        remaining: usize,
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        let take = remaining.min(data.len());
        self.http_pending.extend_from_slice(&data[..take]);

        if take < remaining {
            self.http_state = HttpState::BufferingBody {
                remaining: remaining - take,
            };
            return Ok(Cow::Owned(Vec::new()));
        }

        self.http_state = HttpState::AwaitingHeaders;
        let request = std::mem::take(&mut self.http_pending);
        let mut output = self.substitute_ready(&request)?.into_owned();

        if data.len() > take {
            let spillover = self.substitute(&data[take..])?;
            output.extend_from_slice(spillover.as_ref());
        }

        Ok(Cow::Owned(output))
    }

    /// Forward `this_request` (an unchanged subslice of `parent`) and
    /// recursively `substitute()` the `spillover` (the start of a
    /// pipelined next request). When both halves pass through unchanged,
    /// returns `Cow::Borrowed(parent)` for zero-copy.
    fn append_pipelined_spillover<'a>(
        &mut self,
        parent: &'a [u8],
        this_request: &'a [u8],
        spillover: &'a [u8],
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        if spillover.is_empty() {
            return Ok(Cow::Borrowed(parent));
        }
        let next_out = self.substitute(spillover)?;
        if let Cow::Borrowed(b) = &next_out
            && std::ptr::eq(b.as_ptr(), spillover.as_ptr())
            && b.len() == spillover.len()
        {
            // Spillover passed through unchanged; both halves are contiguous
            // subslices of `parent`, so the whole parent can be returned
            // borrowed.
            return Ok(Cow::Borrowed(parent));
        }
        let next_bytes = next_out.as_ref();
        let mut out = Vec::with_capacity(this_request.len() + next_bytes.len());
        out.extend_from_slice(this_request);
        out.extend_from_slice(next_bytes);
        Ok(Cow::Owned(out))
    }

    /// Handle a chunked request whose headers are complete in `parent`.
    fn substitute_chunked_ready<'a>(
        &mut self,
        parent: &'a [u8],
        header_bytes: &'a [u8],
        after_headers: &'a [u8],
        headers: &str,
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        if self.needs_body_substitution() && !has_non_identity_content_encoding(headers) {
            return self.substitute_chunked_rewrite_ready(header_bytes, after_headers, headers);
        }

        // Chunked parsing below owns every post-header byte. Scan the complete
        // header block independently so its bytes cannot contaminate payload or
        // framing-metadata detection across a later network read.
        self.http1_request_summary = Some(http1_request_summary(headers));
        self.apply_blocking_action(self.detect_http1_fragment_blocking_action(
            &[],
            header_bytes,
            headers,
            RequestLocation::Unknown,
        ))?;
        self.prev_tail.clear();

        let mut state = ChunkedBodyState::default();
        let body_end =
            self.consume_chunked_body_with_violation_detection(&mut state, after_headers)?;
        let (body_part, spillover) = match body_end {
            Some(end) => after_headers.split_at(end),
            None => (after_headers, &[] as &[u8]),
        };
        let this_request = &parent[..header_bytes.len() + body_part.len()];

        self.http_state = if body_end.is_some() {
            self.http1_request_summary = None;
            HttpState::AwaitingHeaders
        } else {
            HttpState::InChunkedBody { state }
        };

        if let Some(headers) = self.substitute_header_bytes(header_bytes)? {
            let mut output = Vec::with_capacity(headers.len() + body_part.len() + spillover.len());
            output.extend_from_slice(headers.as_bytes());
            output.extend_from_slice(body_part);
            if !spillover.is_empty() {
                let next_out = self.substitute(spillover)?;
                output.extend_from_slice(next_out.as_ref());
            }
            return Ok(Cow::Owned(output));
        }

        self.append_pipelined_spillover(parent, this_request, spillover)
    }

    /// Handle a chunked request that needs body substitution.
    fn substitute_chunked_rewrite_ready<'a>(
        &mut self,
        header_bytes: &'a [u8],
        after_headers: &'a [u8],
        headers: &str,
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        // Keep request headers and chunked framing in separate detector
        // domains. The parser events below scan payload and metadata exactly
        // once using their own state.
        self.http1_request_summary = Some(http1_request_summary(headers));
        self.apply_blocking_action(self.detect_http1_fragment_blocking_action(
            &[],
            header_bytes,
            headers,
            RequestLocation::Unknown,
        ))?;
        self.prev_tail.clear();

        let mut state = ChunkedRewriteState::default();
        let rewrite = self.rewrite_chunked_body_part(&mut state, after_headers)?;
        let spillover = match rewrite.body_end {
            Some(end) => &after_headers[end..],
            None => &[] as &[u8],
        };

        self.http_state = if rewrite.body_end.is_some() {
            self.http1_request_summary = None;
            HttpState::AwaitingHeaders
        } else {
            HttpState::InChunkedRewriteBody { state }
        };

        let header_len = header_bytes.len();
        let header_out = self.substitute_header_bytes(header_bytes)?;
        let mut output = Vec::with_capacity(
            header_out
                .as_ref()
                .map_or(header_len, |headers| headers.len())
                + rewrite.output.len()
                + spillover.len(),
        );
        if let Some(headers) = header_out {
            output.extend_from_slice(headers.as_bytes());
        } else {
            output.extend_from_slice(header_bytes);
        }
        output.extend_from_slice(&rewrite.output);

        if !spillover.is_empty() {
            let next_out = self.substitute(spillover)?;
            output.extend_from_slice(next_out.as_ref());
        }

        Ok(Cow::Owned(output))
    }

    /// Handle a chunk that is the continuation of the current request's
    /// body (no headers present at the start). The body bytes are
    /// forwarded as-is after a violation scan. If the body ends inside
    /// this chunk and the remaining bytes are a pipelined next request,
    /// they are recursively dispatched through `substitute()` so their
    /// headers are substituted and their violations are detected.
    ///
    /// Body substitution across chunks is unsupported (would require
    /// rewriting Content-Length in already-forwarded headers).
    fn substitute_body_chunk<'a>(
        &mut self,
        data: &'a [u8],
        remaining: usize,
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        // Determine where this request's body ends inside the chunk.
        //
        // Content-Length framing splits at `remaining`. Trailing bytes are a
        // pipelined next request.
        let body_end = (data.len() >= remaining).then_some(remaining);
        let (body_part, spillover) = match body_end {
            Some(end) => data.split_at(end),
            None => (data, &[] as &[u8]),
        };

        self.block_unsupported_body_placeholder(&self.unsupported_body_tail, body_part)?;
        self.apply_blocking_action(self.detect_blocking_action(
            body_part,
            "",
            RequestLocation::Body,
        ))?;
        if body_end.is_some() {
            self.prev_tail.clear();
        } else {
            self.update_tail(body_part);
        }

        // Advance framing state. If the body completes within this chunk,
        // the spillover below is the start of a fresh request.
        self.http_state = match body_end {
            Some(_) => {
                self.http1_request_summary = None;
                self.unsupported_body_tail.clear();
                HttpState::AwaitingHeaders
            }
            None => {
                update_tail_buffer(
                    &mut self.unsupported_body_tail,
                    body_part,
                    self.max_body_placeholder_len.saturating_sub(1),
                );
                HttpState::InBody {
                    remaining: remaining - body_part.len(),
                }
            }
        };

        self.append_pipelined_spillover(data, body_part, spillover)
    }

    /// Handle continuation bytes for a chunked request body.
    fn substitute_chunked_body_chunk<'a>(
        &mut self,
        data: &'a [u8],
        mut state: ChunkedBodyState,
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        let body_end = self.consume_chunked_body_with_violation_detection(&mut state, data)?;
        let (body_part, spillover) = match body_end {
            Some(end) => data.split_at(end),
            None => (data, &[] as &[u8]),
        };

        self.http_state = if body_end.is_some() {
            self.http1_request_summary = None;
            HttpState::AwaitingHeaders
        } else {
            HttpState::InChunkedBody { state }
        };

        self.append_pipelined_spillover(data, body_part, spillover)
    }

    /// Handle continuation bytes for a chunked request body that is being
    /// decoded and re-encoded for body substitution.
    fn substitute_chunked_rewrite_body_chunk<'a>(
        &mut self,
        data: &'a [u8],
        mut state: ChunkedRewriteState,
    ) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
        let rewrite = self.rewrite_chunked_body_part(&mut state, data)?;
        let spillover = match rewrite.body_end {
            Some(end) => &data[end..],
            None => &[] as &[u8],
        };

        self.http_state = if rewrite.body_end.is_some() {
            self.http1_request_summary = None;
            HttpState::AwaitingHeaders
        } else {
            HttpState::InChunkedRewriteBody { state }
        };

        let mut output = rewrite.output;
        if !spillover.is_empty() {
            let next_out = self.substitute(spillover)?;
            output.extend_from_slice(next_out.as_ref());
        }

        Ok(Cow::Owned(output))
    }

    /// Returns true if this connection needs no secret substitution or violation detection.
    pub fn is_empty(&self) -> bool {
        self.http_authority.is_none()
            && self.strict_upgrade.is_none()
            && self.http_pending.is_empty()
            && self.unsupported_body_tail.is_empty()
            && self.http1_request_summary.is_none()
            && self.http2_state.is_none()
            && matches!(self.http_state, HttpState::AwaitingHeaders)
            && self.eligible_for_substitution.is_empty()
            && self.ineligible_for_substitution.is_empty()
            && self.header_credentials.is_empty()
    }

    fn needs_body_substitution(&self) -> bool {
        self.eligible_for_substitution.iter().any(|secret| {
            secret.substitute_body && (!secret.require_tls_identity || self.tls_intercepted)
        })
    }

    fn block_unsupported_body_placeholder(
        &self,
        prev_tail: &[u8],
        data: &[u8],
    ) -> Result<(), SecretViolationAction> {
        if self.contains_eligible_body_placeholder(prev_tail, data) {
            tracing::warn!(
                "secret substitution in this request body is unsupported; blocking placeholder"
            );
            return Err(SecretViolationAction::Block);
        }
        Ok(())
    }

    fn contains_eligible_body_placeholder(&self, prev_tail: &[u8], data: &[u8]) -> bool {
        if !self.needs_body_substitution() {
            return false;
        }

        let scan_buf: Cow<[u8]> = if prev_tail.is_empty() {
            Cow::Borrowed(data)
        } else {
            let mut stitched = Vec::with_capacity(prev_tail.len() + data.len());
            stitched.extend_from_slice(prev_tail);
            stitched.extend_from_slice(data);
            Cow::Owned(stitched)
        };
        let scan = scan_buf.as_ref();
        self.eligible_for_substitution.iter().any(|secret| {
            secret.substitute_body
                && !secret.placeholder.is_empty()
                && (!secret.require_tls_identity || self.tls_intercepted)
                && contains_bytes(scan, secret.placeholder.as_bytes())
        })
    }

    fn substitute_http2_headers(&self, headers: &mut [(Vec<u8>, Vec<u8>)]) {
        for secret in &self.eligible_for_substitution {
            if secret.require_tls_identity && !self.tls_intercepted {
                continue;
            }

            for (name, value) in headers.iter_mut() {
                let is_pseudo = name.starts_with(b":");
                let header_allowed = !is_pseudo && secret.header_field_allowed(name);

                if name.eq_ignore_ascii_case(b":path")
                    && secret.substitute_query
                    && let Ok(path) = std::str::from_utf8(value)
                    && let Some(replaced) =
                        substitute_query_in_target(path, &secret.placeholder, &secret.value)
                {
                    *value = replaced.into_bytes();
                }

                if header_allowed
                    && name.eq_ignore_ascii_case(b"authorization")
                    && let Ok(header_value) = std::str::from_utf8(value)
                    && let Some(replaced) = substitute_basic_auth_value(
                        header_value,
                        &secret.placeholder,
                        &secret.value,
                    )
                {
                    *value = replaced.into_bytes();
                }

                if header_allowed && contains_bytes(value, secret.placeholder.as_bytes()) {
                    let replaced =
                        String::from_utf8_lossy(value).replace(&secret.placeholder, &secret.value);
                    *value = replaced.into_bytes();
                }
            }
        }
    }

    fn substitute_header_bytes(
        &self,
        header_bytes: &[u8],
    ) -> Result<Option<String>, SecretViolationAction> {
        let mut header_str: Option<String> = None;
        for secret in &self.eligible_for_substitution {
            if secret.require_tls_identity && !self.tls_intercepted {
                continue;
            }
            if secret.may_substitute_in_headers(header_bytes) {
                let current = header_str
                    .get_or_insert_with(|| String::from_utf8_lossy(header_bytes).into_owned());
                *current = secret.substitute_in_headers(current);
            }
        }

        if let Some(fields) = self.authorized_http1_credential_fields(header_bytes)? {
            let source = header_str
                .as_deref()
                .map_or(header_bytes, |headers| headers.as_bytes());
            let rewritten = set_credential_fields_in_head(source, &fields)?;
            header_str =
                Some(String::from_utf8(rewritten).map_err(|_| SecretViolationAction::Block)?);
        }

        Ok(header_str.filter(|headers| headers.as_bytes() != header_bytes))
    }

    /// The header fields to set on this HTTP/1 request, or `None` when no
    /// credential is authorized for it.
    ///
    /// Runs the strict credential grammar checks on the original head, so a
    /// malformed credential-bearing request is blocked before any rewrite. A
    /// missing or ambiguous request origin is fail-closed.
    fn authorized_http1_credential_fields(
        &self,
        header_bytes: &[u8],
    ) -> Result<Option<CredentialFields>, SecretViolationAction> {
        if self.header_credentials.is_empty() {
            return Ok(None);
        }
        let metadata =
            parse_http_request_metadata(header_bytes)?.ok_or(SecretViolationAction::Block)?;
        check_credential_http1_grammar(header_bytes, &self.header_credentials)?;
        if !self.credential_connection_ok() {
            return Ok(None);
        }
        let request = http1_credential_request_origin(&metadata)?;
        self.rendered_credential_fields(&request)
    }

    /// The header fields to set on this HTTP/2 initial request stream, or
    /// `None` when no credential is authorized for it.
    ///
    /// Runs the strict credential grammar checks on the *original* decoded
    /// block, so an ambiguous request whose pseudoheaders different recipients
    /// could interpret differently is blocked before any rewrite. A missing or
    /// ambiguous request origin is fail-closed.
    fn authorized_h2_credential_fields(
        &self,
        headers: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<CredentialFields>, SecretViolationAction> {
        if self.header_credentials.is_empty() {
            return Ok(None);
        }
        if !check_credential_http2_grammar(headers)? {
            // Structurally valid but not a credential-eligible request shape
            // (e.g. CONNECT), so nothing is injected and nothing is blocked.
            return Ok(None);
        }
        check_credential_http2_hop_by_hop(headers, &self.header_credentials)?;
        let request = http2_credential_request_origin(headers)?;
        if !self.credential_connection_ok() {
            return Ok(None);
        }
        self.rendered_credential_fields(&request)
    }

    fn rendered_credential_fields(
        &self,
        request: &CredentialRequestOrigin,
    ) -> Result<Option<CredentialFields>, SecretViolationAction> {
        let mut fields = Vec::new();
        for credential in &self.header_credentials {
            if self.credential_authorized(credential, request) {
                // An empty, unsafe, or over-long rendered value blocks the
                // connection rather than forwarding an uninjected request. The
                // failure reason is surfaced (value-free) with the non-secret
                // credential id so an operator can distinguish the cases; the
                // value itself is never logged.
                let rendered = credential.render().map_err(|error| {
                    tracing::warn!(
                        credential_id = %credential.id,
                        error = %error,
                        "header credential could not be rendered; blocking request"
                    );
                    SecretViolationAction::Block
                })?;
                fields.push((credential.header.clone(), rendered));
            }
        }
        if fields.is_empty() {
            Ok(None)
        } else {
            Ok(Some(fields))
        }
    }

    /// Whether this connection can receive any header credential at all.
    ///
    /// Requires TLS interception *and* a single pinned SNI: under
    /// [`HttpAuthorityValidator::Policy`] there is no one authoritative host to
    /// compare a credential origin against. Written as an explicit match so a
    /// future policy-validated TLS path cannot start injecting by accident.
    fn credential_connection_ok(&self) -> bool {
        self.tls_intercepted
            && matches!(self.http_authority, Some(HttpAuthorityValidator::Sni(_)))
            && self.guest_dst.is_some()
    }

    /// The single canonical origin decision shared by HTTP/1 and HTTP/2.
    fn credential_authorized(
        &self,
        credential: &ResolvedHeaderCredential,
        request: &CredentialRequestOrigin,
    ) -> bool {
        let Some(guest_dst) = self.guest_dst else {
            return false;
        };
        self.tls_intercepted
            && self.sni.eq_ignore_ascii_case(&credential.origin_host)
            && self.credential_identity_allows(&credential.origin_host)
            && guest_dst.port() == credential.origin_port
            && request.host.eq_ignore_ascii_case(&credential.origin_host)
            && request.port == credential.origin_port
            && request.scheme_https
            && request.absolute_form_agrees
    }

    /// Whether this connection's verified destination identity binds the
    /// credential host to the original guest destination.
    fn credential_identity_allows(&self, host: &str) -> bool {
        match &self.credential_identity {
            CredentialIdentity::Unverified | CredentialIdentity::ConnectAuthority => false,
            CredentialIdentity::DnsPinned {
                hostnames,
                gateway_bound,
            } => {
                hostnames
                    .iter()
                    .any(|hostname| hostname.eq_ignore_ascii_case(host))
                    || (*gateway_bound && host.eq_ignore_ascii_case(crate::HOST_ALIAS))
            }
        }
    }

    fn consume_chunked_body_with_violation_detection(
        &mut self,
        state: &mut ChunkedBodyState,
        data: &[u8],
    ) -> Result<Option<usize>, SecretViolationAction> {
        let mut decoded_tail = std::mem::take(&mut state.decoded_tail);
        let body_end = process_chunked_body(state, data, |event| {
            match event {
                ChunkedBodyEvent::SizeLine(line) => {
                    self.apply_chunked_metadata_policy(line, RequestLocation::ChunkMetadata)?;
                }
                ChunkedBodyEvent::Payload(payload) => {
                    self.block_unsupported_body_placeholder(&decoded_tail, payload)?;
                    self.apply_blocking_action(self.detect_http1_fragment_blocking_action(
                        &decoded_tail,
                        payload,
                        "",
                        RequestLocation::Body,
                    ))?;
                    update_tail_buffer(
                        &mut decoded_tail,
                        payload,
                        self.max_detection_window_len.saturating_sub(1),
                    );
                }
                ChunkedBodyEvent::ZeroChunk => {}
                ChunkedBodyEvent::TrailerLine(line) => {
                    self.apply_chunked_metadata_policy(line, RequestLocation::Trailer)?;
                }
            }
            Ok(())
        });
        state.decoded_tail = decoded_tail;
        body_end
    }

    fn rewrite_chunked_body_part(
        &mut self,
        state: &mut ChunkedRewriteState,
        data: &[u8],
    ) -> Result<ChunkedRewriteResult, SecretViolationAction> {
        let mut output = Vec::new();
        let mut decoded_tail = std::mem::take(&mut state.parser.decoded_tail);
        let mut substitution_tail = std::mem::take(&mut state.substitution_tail);

        let body_end = process_chunked_body(&mut state.parser, data, |event| {
            match event {
                ChunkedBodyEvent::SizeLine(line) => {
                    self.apply_chunked_metadata_policy(line, RequestLocation::ChunkMetadata)?;
                }
                ChunkedBodyEvent::Payload(payload) => {
                    self.apply_blocking_action(self.detect_http1_fragment_blocking_action(
                        &decoded_tail,
                        payload,
                        "",
                        RequestLocation::Body,
                    ))?;
                    update_tail_buffer(
                        &mut decoded_tail,
                        payload,
                        self.max_detection_window_len.saturating_sub(1),
                    );
                    self.append_rewritten_chunked_payload(
                        &mut substitution_tail,
                        payload,
                        &mut output,
                    );
                }
                ChunkedBodyEvent::ZeroChunk => {
                    self.flush_rewritten_chunked_payload(&mut substitution_tail, &mut output);
                    output.extend_from_slice(b"0\r\n");
                }
                ChunkedBodyEvent::TrailerLine(trailer_line) => {
                    self.apply_chunked_metadata_policy(trailer_line, RequestLocation::Trailer)?;
                    output.extend_from_slice(trailer_line);
                }
            }
            Ok(())
        })?;

        state.parser.decoded_tail = decoded_tail;
        state.substitution_tail = substitution_tail;

        Ok(ChunkedRewriteResult { output, body_end })
    }

    fn append_rewritten_chunked_payload(
        &self,
        substitution_tail: &mut Vec<u8>,
        payload: &[u8],
        output: &mut Vec<u8>,
    ) {
        substitution_tail.extend_from_slice(payload);
        let carry_len = self.max_body_placeholder_len.saturating_sub(1);
        self.append_rewritten_chunked_prefix(substitution_tail, carry_len, output);
    }

    fn flush_rewritten_chunked_payload(
        &self,
        substitution_tail: &mut Vec<u8>,
        output: &mut Vec<u8>,
    ) {
        self.append_rewritten_chunked_prefix(substitution_tail, 0, output);
    }

    fn append_rewritten_chunked_prefix(
        &self,
        substitution_tail: &mut Vec<u8>,
        keep_len: usize,
        output: &mut Vec<u8>,
    ) {
        let safe_len = substitution_tail.len().saturating_sub(keep_len);
        if safe_len == 0 {
            return;
        }

        let mut cursor = 0;
        let mut chunk_payload = Vec::with_capacity(safe_len);
        while cursor < safe_len {
            if let Some(secret) = self.matching_body_secret_at(&substitution_tail[cursor..]) {
                chunk_payload.extend_from_slice(secret.value.as_bytes());
                cursor += secret.placeholder.len();
            } else {
                chunk_payload.push(substitution_tail[cursor]);
                cursor += 1;
            }
        }

        let kept = substitution_tail.split_off(cursor);
        *substitution_tail = kept;
        append_chunk(output, &chunk_payload);
    }

    fn matching_body_secret_at(&self, data: &[u8]) -> Option<&EligibleSecret> {
        self.eligible_for_substitution.iter().find(|secret| {
            secret.substitute_body
                && !secret.placeholder.is_empty()
                && (!secret.require_tls_identity || self.tls_intercepted)
                && data.starts_with(secret.placeholder.as_bytes())
        })
    }

    /// Report `block` when this connection reports refusals, then fail closed.
    ///
    /// Every caller returns [`SecretViolationAction::Block`], so the action is not a parameter: a
    /// recorded authority or header-limit refusal always fails closed.
    fn refuse(&self, block: RecordedBlock<'_>) -> SecretViolationAction {
        if let Some(reporting) = &self.reporting {
            let name = match block.authority.as_deref() {
                Some(authority) => NameEvidence::HttpHost(authority),
                None => self.connection_name(),
            };
            refusal::record(
                &reporting.shared,
                Denial {
                    site: block.site,
                    layer: RefusalLayer::Tenant,
                    protocol: Protocol::Tcp,
                    dst_ip: Some(reporting.guest_dst.ip()),
                    dst_port: Some(reporting.guest_dst.port()),
                    name,
                    revision: reporting.revision,
                },
            );
        }
        SecretViolationAction::Block
    }

    /// The connection's fallback name evidence: a TLS-intercepted connection's SNI when it is a
    /// hostname, a plain-HTTP connection's `Host`, and otherwise nothing.
    ///
    /// The SNI field holds the destination IP text when the ClientHello carried no SNI, so an IP
    /// literal is never reported as a name.
    fn connection_name(&self) -> NameEvidence<'_> {
        if self.tls_intercepted {
            if !self.sni.is_empty() && self.sni.parse::<IpAddr>().is_err() {
                return NameEvidence::Sni(&self.sni);
            }
            NameEvidence::None
        } else if self.sni.is_empty() {
            NameEvidence::None
        } else {
            NameEvidence::HttpHost(&self.sni)
        }
    }

    fn apply_blocking_action(
        &mut self,
        report: Option<SecretViolationReport>,
    ) -> Result<(), SecretViolationAction> {
        let Some(report) = report else {
            return Ok(());
        };

        let action = report.action;
        let answerable = matches!(report.protocol, RequestProtocol::Http1)
            && matches!(report.method.as_deref(), Some(method) if method != "HEAD" && method != "CONNECT");

        // Every blocking action is a refusal, including the silent `Block`. The record names the
        // secret by its environment variable only; its placeholder stays in tracing.
        if let Some(reporting) = &self.reporting {
            let name = match report.host.as_deref() {
                Some(host) => NameEvidence::HttpHost(host),
                None => self.connection_name(),
            };
            refusal::record_secret_violation(
                &reporting.shared,
                Denial {
                    site: RefusalSite::SecretViolation,
                    layer: RefusalLayer::Tenant,
                    protocol: Protocol::Tcp,
                    dst_ip: Some(reporting.guest_dst.ip()),
                    dst_port: Some(reporting.guest_dst.port()),
                    name,
                    revision: reporting.revision,
                },
                SecretRefusal {
                    credential: report.names_credential.then_some(report.env_var.as_str()),
                    location: report.location.placeholder_location(),
                    reason: report.cause.reason(),
                },
            );
        }
        self.log_violation(&report);
        self.http1_violation = answerable.then_some(report);
        Err(action.into_violation_action())
    }

    fn log_violation(&self, report: &SecretViolationReport) {
        if matches!(report.action, BlockingAction::Block) {
            return;
        }

        let host = report.host.as_deref().unwrap_or("");
        let method = report.method.as_deref().unwrap_or("");
        let path = report.path.as_deref().unwrap_or("");
        let guest_dst = self
            .guest_dst
            .map(|dst| dst.to_string())
            .unwrap_or_default();
        let http2_stream_id = report
            .http2_stream_id
            .map(|id| id.to_string())
            .unwrap_or_default();

        match report.action {
            BlockingAction::Block => {}
            BlockingAction::BlockAndLog => tracing::warn!(
                action = %report.action,
                secret_env_var = %report.env_var,
                placeholder = %report.placeholder,
                protocol = %report.protocol,
                sni = %self.sni,
                host = %host,
                method = %method,
                path = %path,
                location = %report.location,
                reason = %report.cause.reason().as_str(),
                match_form = %report.match_form,
                guest_dst = %guest_dst,
                http2_stream_id = %http2_stream_id,
                "secret violation: placeholder detected where substitution or passthrough is not permitted"
            ),
            BlockingAction::BlockAndTerminate => tracing::error!(
                action = %report.action,
                secret_env_var = %report.env_var,
                placeholder = %report.placeholder,
                protocol = %report.protocol,
                sni = %self.sni,
                host = %host,
                method = %method,
                path = %path,
                location = %report.location,
                reason = %report.cause.reason().as_str(),
                match_form = %report.match_form,
                guest_dst = %guest_dst,
                http2_stream_id = %http2_stream_id,
                "secret violation: placeholder detected where substitution or passthrough is not permitted - terminating"
            ),
        }
    }

    /// Returns the strongest blocking action for any placeholder appearing in data
    /// for a host that isn't allowed to receive either the real secret or the placeholder.
    ///
    /// Scans the raw bytes (stitched with the previous call's tail for
    /// cross-write detection), plus URL- and JSON-decoded variants for
    /// encoded-placeholder bypass attempts, plus base64-decoded Basic auth
    /// credentials.
    fn detect_blocking_action(
        &self,
        data: &[u8],
        headers: &str,
        location_hint: RequestLocation,
    ) -> Option<SecretViolationReport> {
        self.detect_http1_fragment_blocking_action(&self.prev_tail, data, headers, location_hint)
    }

    /// Detect a violation inside one semantically scoped HTTP/1 fragment.
    /// The caller supplies only a tail from the same logical byte stream.
    fn detect_http1_fragment_blocking_action(
        &self,
        prev_tail: &[u8],
        data: &[u8],
        headers: &str,
        location_hint: RequestLocation,
    ) -> Option<SecretViolationReport> {
        let mut report = detect_blocking_action_with_tail(
            &self.ineligible_for_substitution,
            prev_tail,
            data,
            headers,
            RequestProtocol::Http1,
            location_hint,
            None,
        );
        if let Some(report) = &mut report
            && let Some(summary) = &self.http1_request_summary
        {
            report.apply_request_summary(summary);
        }
        report
    }

    /// Enforce placeholder policy for chunk extensions and trailers.
    ///
    /// These locations are parsed as complete bounded lines, so they need no
    /// sliding tail. Trailer text is supplied as header context solely to
    /// retain encoded Basic-auth detection; the explicit location keeps it
    /// outside the ordinary substitutable header section.
    fn apply_chunked_metadata_policy(
        &mut self,
        line: &[u8],
        location: RequestLocation,
    ) -> Result<(), SecretViolationAction> {
        debug_assert!(matches!(
            location,
            RequestLocation::ChunkMetadata | RequestLocation::Trailer
        ));
        let headers = if location == RequestLocation::Trailer {
            std::str::from_utf8(line).unwrap_or_default()
        } else {
            ""
        };
        self.apply_blocking_action(self.detect_http1_fragment_blocking_action(
            &[],
            line,
            headers,
            location,
        ))
    }

    /// Update the sliding-window tail with the trailing bytes of `data`, so
    /// the next `substitute` call can detect placeholders split across the
    /// boundary.
    fn update_tail(&mut self, data: &[u8]) {
        update_tail_buffer(
            &mut self.prev_tail,
            data,
            self.max_detection_window_len.saturating_sub(1),
        );
    }
}

impl Http2State {
    fn process(
        &mut self,
        handler: &mut SecretsHandler,
        data: &[u8],
    ) -> Result<Vec<u8>, SecretViolationAction> {
        self.buffer.extend_from_slice(data);
        let mut output = Vec::new();

        if !self.preface_seen {
            if self.buffer.len() < HTTP2_PREFACE.len() {
                return Ok(output);
            }
            if !self.buffer.starts_with(HTTP2_PREFACE) {
                return Err(SecretViolationAction::Block);
            }
            output.extend_from_slice(HTTP2_PREFACE);
            self.buffer.drain(..HTTP2_PREFACE.len());
            self.preface_seen = true;
        }

        loop {
            if self.buffer.len() < 9 {
                break;
            }

            let frame_len = http2_frame_payload_len(&self.buffer[..9]);
            if frame_len > MAX_HTTP2_FRAME_PAYLOAD_BYTES {
                return Err(SecretViolationAction::Block);
            }
            let full_len = 9 + frame_len;
            if self.buffer.len() < full_len {
                break;
            }

            let frame = self.buffer[..full_len].to_vec();
            self.buffer.drain(..full_len);
            self.process_frame(handler, &frame, &mut output)?;
        }

        Ok(output)
    }

    fn process_frame(
        &mut self,
        handler: &mut SecretsHandler,
        raw: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), SecretViolationAction> {
        let frame = parse_http2_frame(raw)?;

        if self.header_block.is_some() && frame.kind != HTTP2_FRAME_CONTINUATION {
            return Err(SecretViolationAction::Block);
        }

        match frame.kind {
            HTTP2_FRAME_HEADERS => self.process_headers_frame(handler, frame, output),
            HTTP2_FRAME_CONTINUATION => self.process_continuation_frame(handler, frame, output),
            HTTP2_FRAME_DATA => self.process_data_frame(handler, frame, output),
            HTTP2_FRAME_PUSH_PROMISE => Err(SecretViolationAction::Block),
            _ => {
                output.extend_from_slice(frame.raw);
                Ok(())
            }
        }
    }

    fn process_headers_frame(
        &mut self,
        handler: &mut SecretsHandler,
        frame: Http2Frame<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), SecretViolationAction> {
        if frame.stream_id == 0 || frame.stream_id.is_multiple_of(2) || self.header_block.is_some()
        {
            return Err(SecretViolationAction::Block);
        }

        let fragment = http2_headers_fragment(frame.flags, frame.payload)?;
        if fragment.len() > MAX_HTTP2_HEADER_BLOCK_BYTES {
            return Err(SecretViolationAction::Block);
        }

        let block = Http2HeaderBlock {
            stream_id: frame.stream_id,
            end_stream: frame.flags & HTTP2_FLAG_END_STREAM != 0,
            block: fragment.to_vec(),
        };

        if frame.flags & HTTP2_FLAG_END_HEADERS != 0 {
            self.finish_header_block(handler, block, output)
        } else {
            self.header_block = Some(block);
            Ok(())
        }
    }

    fn process_continuation_frame(
        &mut self,
        handler: &mut SecretsHandler,
        frame: Http2Frame<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), SecretViolationAction> {
        let Some(mut block) = self.header_block.take() else {
            return Err(SecretViolationAction::Block);
        };
        if frame.stream_id == 0 || frame.stream_id != block.stream_id {
            return Err(SecretViolationAction::Block);
        }

        block.block.extend_from_slice(frame.payload);
        if block.block.len() > MAX_HTTP2_HEADER_BLOCK_BYTES {
            return Err(SecretViolationAction::Block);
        }

        if frame.flags & HTTP2_FLAG_END_HEADERS != 0 {
            self.finish_header_block(handler, block, output)
        } else {
            self.header_block = Some(block);
            Ok(())
        }
    }

    fn process_data_frame(
        &mut self,
        handler: &mut SecretsHandler,
        frame: Http2Frame<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), SecretViolationAction> {
        if frame.stream_id == 0 || !self.open_request_streams.contains(&frame.stream_id) {
            return Err(SecretViolationAction::Block);
        }

        let data = http2_data_payload(frame.flags, frame.payload)?;
        let tail = self.data_tails.entry(frame.stream_id).or_default();
        if handler.contains_eligible_body_placeholder(tail, data) {
            tracing::warn!(
                "secret substitution in HTTP/2 DATA frames is unsupported; blocking placeholder"
            );
            return Err(SecretViolationAction::Block);
        }
        let mut report = detect_blocking_action_with_tail(
            &handler.ineligible_for_substitution,
            tail,
            data,
            "",
            RequestProtocol::Http2,
            RequestLocation::Body,
            Some(frame.stream_id),
        );
        if let Some(report) = &mut report
            && let Some(summary) = self.request_summaries.get(&frame.stream_id)
        {
            report.apply_request_summary(summary);
        }
        handler.apply_blocking_action(report)?;
        update_tail_buffer(
            tail,
            data,
            handler.max_detection_window_len.saturating_sub(1),
        );
        if frame.flags & HTTP2_FLAG_END_STREAM != 0 {
            self.data_tails.remove(&frame.stream_id);
            self.open_request_streams.remove(&frame.stream_id);
            self.request_summaries.remove(&frame.stream_id);
        }
        output.extend_from_slice(frame.raw);
        Ok(())
    }

    fn finish_header_block(
        &mut self,
        handler: &mut SecretsHandler,
        block: Http2HeaderBlock,
        output: &mut Vec<u8>,
    ) -> Result<(), SecretViolationAction> {
        let mut headers = self
            .decode_headers(&block.block)
            .map_err(|error| match error {
                HeaderDecodeError::Limit => handler.refuse(RecordedBlock {
                    site: RefusalSite::HttpHeaderLimit,
                    authority: None,
                }),
                HeaderDecodeError::Malformed => SecretViolationAction::Block,
            })?;
        let is_initial_request = !self.open_request_streams.contains(&block.stream_id);
        if is_initial_request {
            // Client-initiated HTTP/2 stream ids must strictly increase. A
            // reused id would let a previously completed stream be presented
            // as a fresh request, so fail closed before substitution runs.
            if block.stream_id <= self.highest_client_stream_id {
                return Err(SecretViolationAction::Block);
            }
            if self.open_request_streams.len() >= MAX_HTTP2_TRACKED_STREAMS {
                return Err(SecretViolationAction::Block);
            }
            self.highest_client_stream_id = block.stream_id;
            self.open_request_streams.insert(block.stream_id);
        } else if !block.end_stream {
            return Err(SecretViolationAction::Block);
        }

        if let Some(validator) = handler.http_authority.as_ref() {
            validate_http2_authority(&headers, validator, is_initial_request)
                .map_err(|block| handler.refuse(block))?;
        }

        // Credential eligibility is decided on the ORIGINAL decoded block,
        // before legacy placeholder substitution and before injection.
        let credential_fields = if is_initial_request {
            handler.authorized_h2_credential_fields(&headers)?
        } else {
            None
        };

        let detection_bytes = http2_header_detection_bytes(&headers);
        let detection_text = String::from_utf8_lossy(&detection_bytes);
        let request_summary = http2_request_summary(detection_text.as_ref());
        if is_initial_request {
            handler.apply_blocking_action(detect_http2_header_blocking_action(
                &handler.ineligible_for_substitution,
                &headers,
                &request_summary,
                block.stream_id,
            ))?;
            handler.substitute_http2_headers(&mut headers);
            // Header credentials are set only on an initial request stream,
            // never on a trailer block, and eligibility is decided on the
            // original decoded block computed above (before placeholder
            // substitution). `encode_headers` encodes every field with
            // `NEVER_INDEXED`, so the credential field is never HPACK-indexed.
            if let Some(fields) = credential_fields {
                for (name, value) in fields {
                    headers.retain(|(field_name, _)| {
                        !field_name.eq_ignore_ascii_case(name.as_bytes())
                    });
                    headers.push((name.into_bytes(), value.expose_secret().as_bytes().to_vec()));
                }
                enforce_http2_header_limits(&headers).map_err(|block| handler.refuse(block))?;
            }
        } else {
            // Trailers are never substitution targets, in either HTTP version.
            let summary = self
                .request_summaries
                .get(&block.stream_id)
                .unwrap_or(&request_summary);

            handler.apply_blocking_action(detect_blocking_action_in_fragments(
                &handler.ineligible_for_substitution,
                &[(&detection_bytes, RequestLocation::Trailer)],
                RequestProtocol::Http2,
                summary,
                Some(block.stream_id),
            ))?;
        }

        let encoded = self.encode_headers(&headers)?;
        append_http2_header_frames(output, block.stream_id, block.end_stream, &encoded)?;
        if block.end_stream {
            self.data_tails.remove(&block.stream_id);
            self.open_request_streams.remove(&block.stream_id);
            self.request_summaries.remove(&block.stream_id);
        } else {
            self.request_summaries
                .insert(block.stream_id, request_summary);
        }
        Ok(())
    }

    fn decode_headers(&mut self, block: &[u8]) -> Result<Http2Headers, HeaderDecodeError> {
        // `httlib-hpack` panics on a truncated representation instead of
        // returning an error, so it only gets structurally complete blocks.
        check_header_block(block).map_err(|err| {
            tracing::debug!(error = %err, "rejecting guest HTTP/2 header block");
            HeaderDecodeError::Malformed
        })?;
        let mut block = block.to_vec();
        let mut headers = Vec::new();
        let mut decoded_bytes = 0usize;

        while !block.is_empty() {
            let before_len = block.len();
            let mut decoded = Vec::with_capacity(1);
            self.decoder
                .decode_exact(&mut block, &mut decoded)
                .map_err(|_| HeaderDecodeError::Malformed)?;
            if decoded.is_empty() {
                if block.len() == before_len {
                    return Err(HeaderDecodeError::Malformed);
                }
                continue;
            }

            if headers.len() >= MAX_HTTP2_HEADER_FIELDS {
                return Err(HeaderDecodeError::Limit);
            }
            let (name, value, _flags) = decoded.pop().expect("decoded one header");
            decoded_bytes = decoded_bytes
                .checked_add(name.len())
                .and_then(|len| len.checked_add(value.len()))
                .and_then(|len| len.checked_add(4))
                .ok_or(HeaderDecodeError::Limit)?;
            if decoded_bytes > MAX_HTTP2_DECODED_HEADER_BYTES {
                return Err(HeaderDecodeError::Limit);
            }

            headers.push((name, value));
        }

        Ok(headers)
    }

    fn encode_headers(
        &mut self,
        headers: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Vec<u8>, SecretViolationAction> {
        let mut encoded = Vec::new();
        for (name, value) in headers {
            self.encoder
                .encode(
                    (name.clone(), value.clone(), HpackEncoder::NEVER_INDEXED),
                    &mut encoded,
                )
                .map_err(|_| SecretViolationAction::Block)?;
        }
        Ok(encoded)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Returns true when `name` is an allowed header field name.
///
/// `headers_enabled` gates all header substitution; an empty `header_fields`
/// allowlist means every field name is allowed.
fn header_field_allowed(headers_enabled: bool, header_fields: &[String], name: &[u8]) -> bool {
    headers_enabled
        && (header_fields.is_empty()
            || header_fields
                .iter()
                .any(|field| name.eq_ignore_ascii_case(field.as_bytes())))
}

/// Returns the field-name portion of a header line.
fn header_field_name(line: &[u8]) -> &[u8] {
    match line.iter().position(|byte| *byte == b':') {
        Some(end) => &line[..end],
        None => line,
    }
}

/// Returns true if `line` starts with the `Authorization:` header name
/// (case-insensitive).
fn is_authorization_header(line: &str) -> bool {
    line.as_bytes()
        .get(..AUTHORIZATION_HEADER_NAME.len())
        .is_some_and(|bytes| bytes.eq_ignore_ascii_case(AUTHORIZATION_HEADER_NAME))
}

pub(crate) fn is_http2_preface_prefix(data: &[u8]) -> bool {
    !data.is_empty()
        && if data.len() <= HTTP2_PREFACE.len() {
            HTTP2_PREFACE.starts_with(data)
        } else {
            data.starts_with(HTTP2_PREFACE)
        }
}

fn has_complete_http2_preface(data: &[u8]) -> bool {
    data.len() >= HTTP2_PREFACE.len() && data.starts_with(HTTP2_PREFACE)
}

fn http2_frame_payload_len(header: &[u8]) -> usize {
    ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize
}

fn parse_http2_frame(raw: &[u8]) -> Result<Http2Frame<'_>, SecretViolationAction> {
    if raw.len() < 9 {
        return Err(SecretViolationAction::Block);
    }
    let len = http2_frame_payload_len(raw);
    if raw.len() != 9 + len {
        return Err(SecretViolationAction::Block);
    }

    let stream_id = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]) & 0x7fff_ffff;
    Ok(Http2Frame {
        kind: raw[3],
        flags: raw[4],
        stream_id,
        payload: &raw[9..],
        raw,
    })
}

fn http2_headers_fragment(flags: u8, payload: &[u8]) -> Result<&[u8], SecretViolationAction> {
    let mut start = 0;
    let pad_len = if flags & HTTP2_FLAG_PADDED != 0 {
        let Some(pad_len) = payload.first() else {
            return Err(SecretViolationAction::Block);
        };
        start = 1;
        *pad_len as usize
    } else {
        0
    };

    if flags & HTTP2_FLAG_PRIORITY != 0 {
        start += 5;
    }
    if payload.len() < start + pad_len {
        return Err(SecretViolationAction::Block);
    }

    Ok(&payload[start..payload.len() - pad_len])
}

fn http2_data_payload(flags: u8, payload: &[u8]) -> Result<&[u8], SecretViolationAction> {
    if flags & HTTP2_FLAG_PADDED == 0 {
        return Ok(payload);
    }

    let Some(pad_len) = payload.first() else {
        return Err(SecretViolationAction::Block);
    };
    let pad_len = *pad_len as usize;
    if payload.len() < 1 + pad_len {
        return Err(SecretViolationAction::Block);
    }

    Ok(&payload[1..payload.len() - pad_len])
}

fn append_http2_header_frames(
    output: &mut Vec<u8>,
    stream_id: u32,
    end_stream: bool,
    block: &[u8],
) -> Result<(), SecretViolationAction> {
    let mut first = true;
    let mut offset = 0;

    while first || offset < block.len() {
        let remaining = block.len().saturating_sub(offset);
        let take = remaining.min(HTTP2_OUTBOUND_FRAME_PAYLOAD_BYTES);
        let payload = &block[offset..offset + take];
        offset += take;

        let kind = if first {
            HTTP2_FRAME_HEADERS
        } else {
            HTTP2_FRAME_CONTINUATION
        };
        let mut flags = 0;
        if offset == block.len() {
            flags |= HTTP2_FLAG_END_HEADERS;
        }
        if first && end_stream {
            flags |= HTTP2_FLAG_END_STREAM;
        }

        append_http2_frame(output, kind, flags, stream_id, payload)?;
        first = false;
    }

    Ok(())
}

fn append_http2_frame(
    output: &mut Vec<u8>,
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), SecretViolationAction> {
    if payload.len() > 0x00ff_ffff || stream_id & 0x8000_0000 != 0 {
        return Err(SecretViolationAction::Block);
    }

    output.push(((payload.len() >> 16) & 0xff) as u8);
    output.push(((payload.len() >> 8) & 0xff) as u8);
    output.push((payload.len() & 0xff) as u8);
    output.push(kind);
    output.push(flags);
    output.extend_from_slice(&stream_id.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(())
}

fn validate_http1_authority<'a>(
    metadata: &'a HttpRequestMetadata,
    validator: &HttpAuthorityValidator,
) -> Result<(), RecordedBlock<'a>> {
    if metadata.host_headers.len() != 1 {
        return Err(RecordedBlock {
            site: RefusalSite::HttpAuthorityCount,
            authority: None,
        });
    }

    for authority in metadata
        .host_headers
        .iter()
        .chain(metadata.target_authority.iter())
    {
        validate_authority(Cow::Borrowed(authority.as_str()), validator)?;
    }

    Ok(())
}

fn validate_http2_authority<'a>(
    headers: &'a [(Vec<u8>, Vec<u8>)],
    validator: &HttpAuthorityValidator,
    require_authority: bool,
) -> Result<(), RecordedBlock<'a>> {
    let mut authority_count = 0usize;

    for (name, value) in headers {
        if name.eq_ignore_ascii_case(b":authority") {
            authority_count += 1;
            let authority = String::from_utf8_lossy(value);
            validate_authority(authority, validator)?;
        } else if name.eq_ignore_ascii_case(b"host") {
            let host = String::from_utf8_lossy(value);
            validate_authority(host, validator)?;
        }
    }

    if require_authority && authority_count != 1 {
        return Err(RecordedBlock {
            site: RefusalSite::HttpAuthorityCount,
            authority: None,
        });
    }

    Ok(())
}

fn validate_authority<'a>(
    authority: Cow<'a, str>,
    validator: &HttpAuthorityValidator,
) -> Result<(), RecordedBlock<'a>> {
    match validator {
        HttpAuthorityValidator::Sni(sni) => authority_matches_sni(&authority, sni)
            .then_some(())
            .ok_or(RecordedBlock {
                site: RefusalSite::HttpAuthorityMismatch,
                authority: Some(authority),
            }),
        HttpAuthorityValidator::Policy {
            guest_dst,
            network_policy,
            shared,
            secret_host,
        } => {
            // A network allow does not authorize using a secret selected for a
            // different host (including placeholder passthrough exemptions).
            if secret_host
                .as_ref()
                .is_some_and(|host| !authority_matches_sni(&authority, host))
            {
                return Err(RecordedBlock {
                    site: RefusalSite::HttpAuthorityMismatch,
                    authority: Some(authority),
                });
            }
            let Some(hostname) = authority_hostname(&authority) else {
                return Err(RecordedBlock {
                    site: RefusalSite::HttpAuthorityInvalid,
                    authority: None,
                });
            };
            let hostname = hostname.to_ascii_lowercase();
            let authority_dst = SocketAddr::new(guest_dst.ip(), guest_dst.port());
            match network_policy.evaluate_egress_with_source(
                authority_dst,
                Protocol::Tcp,
                shared,
                HostnameSource::Sni(&hostname),
            ) {
                EgressEvaluation::Allow => Ok(()),
                EgressEvaluation::Deny | EgressEvaluation::DeferUntilHostname => {
                    Err(RecordedBlock {
                        site: RefusalSite::HttpAuthority,
                        authority: Some(authority),
                    })
                }
            }
        }
    }
}

/// Re-check HTTP/2 header limits after an inserted credential field.
fn enforce_http2_header_limits(
    headers: &[(Vec<u8>, Vec<u8>)],
) -> Result<(), RecordedBlock<'static>> {
    if headers.len() > MAX_HTTP2_HEADER_FIELDS {
        return Err(RecordedBlock {
            site: RefusalSite::HttpHeaderLimit,
            authority: None,
        });
    }
    let decoded_bytes = headers.iter().try_fold(0usize, |acc, (name, value)| {
        acc.checked_add(name.len())
            .and_then(|len| len.checked_add(value.len()))
            .and_then(|len| len.checked_add(4))
    });
    if decoded_bytes.is_none_or(|bytes| bytes > MAX_HTTP2_DECODED_HEADER_BYTES) {
        return Err(RecordedBlock {
            site: RefusalSite::HttpHeaderLimit,
            authority: None,
        });
    }
    Ok(())
}

fn http2_header_detection_bytes(headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let len = headers
        .iter()
        .map(|(name, value)| name.len() + value.len() + 4)
        .sum();
    let mut out = Vec::with_capacity(len);
    for (name, value) in headers {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn parse_http_request_metadata(
    header_bytes: &[u8],
) -> Result<Option<HttpRequestMetadata>, SecretViolationAction> {
    let headers = std::str::from_utf8(header_bytes).map_err(|_| SecretViolationAction::Block)?;
    let mut lines = headers.split("\r\n").skip_while(|line| line.is_empty());
    let Some(request_line) = lines.next() else {
        return Ok(None);
    };

    let Some((method, target, version)) = split_http_request_line(request_line) else {
        return Err(SecretViolationAction::Block);
    };
    if version == "HTTP/2.0" {
        return Err(SecretViolationAction::Block);
    }
    if !is_http1_version(version) {
        return Err(SecretViolationAction::Block);
    }

    let target_authority = request_target_authority(method, target)?;
    let target_scheme = target
        .split_once("://")
        .map(|(scheme, _)| scheme.to_string());
    let mut host_headers = Vec::new();
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return Err(SecretViolationAction::Block);
        };
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(SecretViolationAction::Block);
        }
        let value = value.trim();

        if name.eq_ignore_ascii_case("host") {
            host_headers.push(value.to_string());
        }
    }

    if host_headers.is_empty() {
        return Err(SecretViolationAction::Block);
    }

    Ok(Some(HttpRequestMetadata {
        host_headers,
        target_authority,
        target_scheme,
    }))
}

fn http_request_version(request_line: &str) -> Option<&str> {
    let (_, _, version) = split_http_request_line(request_line)?;
    is_http1_version(version).then_some(version)
}

fn is_http1_version(version: &str) -> bool {
    version
        .strip_prefix("HTTP/1.")
        .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit()))
}

fn split_http_request_line(request_line: &str) -> Option<(&str, &str, &str)> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !method.bytes().all(is_http_token_byte) {
        return None;
    }
    Some((method, target, version))
}

fn request_target_authority(
    method: &str,
    target: &str,
) -> Result<Option<String>, SecretViolationAction> {
    if target.starts_with('/') || target == "*" {
        return Ok(None);
    }

    if let Some(authority) = absolute_form_authority(target)? {
        return Ok(Some(authority.to_string()));
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        if target.is_empty() || target.contains('/') || target.contains('@') {
            return Err(SecretViolationAction::Block);
        }
        return Ok(Some(target.to_string()));
    }

    Err(SecretViolationAction::Block)
}

fn absolute_form_authority(target: &str) -> Result<Option<&str>, SecretViolationAction> {
    let Some((scheme, rest)) = target.split_once("://") else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(SecretViolationAction::Block);
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(SecretViolationAction::Block);
    }
    Ok(Some(authority))
}

fn redacted_request_path(target: &str) -> String {
    let without_query = target.split_once('?').map_or(target, |(path, _)| path);
    if let Some(scheme_end) = without_query.find("://") {
        let after_scheme = &without_query[scheme_end + 3..];
        if let Some(path_start) = after_scheme.find('/') {
            return after_scheme[path_start..].to_string();
        }
        return "/".to_string();
    }
    without_query.to_string()
}

fn request_summary(headers: &str, protocol: RequestProtocol) -> RequestSummary {
    match protocol {
        RequestProtocol::Http1 => http1_request_summary(headers),
        RequestProtocol::Http2 => http2_request_summary(headers),
        RequestProtocol::Opaque => RequestSummary::default(),
    }
}

fn http1_request_summary(headers: &str) -> RequestSummary {
    let mut lines = headers.split("\r\n").skip_while(|line| line.is_empty());
    let Some(request_line) = lines.next() else {
        return RequestSummary::default();
    };
    let Some((method, target, _version)) = split_http_request_line(request_line) else {
        return RequestSummary::default();
    };

    let host = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| name.eq_ignore_ascii_case("host").then(|| value.trim()));

    RequestSummary {
        method: Some(method.to_string()),
        path: Some(redacted_request_path(target)),
        host: host.map(ToOwned::to_owned),
    }
}

fn http2_request_summary(headers: &str) -> RequestSummary {
    let mut summary = RequestSummary::default();
    for line in headers.split("\r\n").filter(|line| !line.is_empty()) {
        if let Some(value) = line.strip_prefix(":method: ") {
            summary.method = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix(":path: ") {
            summary.path = Some(redacted_request_path(value));
        } else if let Some(value) = line.strip_prefix(":authority: ") {
            summary.host = Some(value.trim().to_string());
        }
    }
    summary
}

pub(crate) fn looks_like_http_request_prefix(data: &[u8]) -> bool {
    if data.is_empty() || b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".starts_with(data) {
        return true;
    }

    let data = skip_leading_empty_http_lines(data);
    if data.is_empty() || data == b"\r" {
        return true;
    }

    if http_request_line_has_binary_control(data) {
        return false;
    }

    let method_end = data.iter().position(|byte| matches!(byte, b' ' | b'\t'));
    let method = match method_end {
        Some(end) => &data[..end],
        None => data,
    };

    if method.is_empty() || !method.iter().copied().all(is_http_token_byte) {
        return false;
    }

    let Some(tab) = method_end.filter(|end| data[*end] == b'\t') else {
        return true;
    };
    let target = &data[tab + 1..];
    let target = &target[..target
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(target.len())];
    target.is_empty()
        || target.starts_with(b"/")
        || target.starts_with(b"*")
        || method.eq_ignore_ascii_case(b"CONNECT")
        || [b"http://".as_slice(), b"https://".as_slice()]
            .iter()
            .any(|scheme| {
                let overlap = target.len().min(scheme.len());
                target[..overlap].eq_ignore_ascii_case(&scheme[..overlap])
            })
}

fn http_request_line_has_binary_control(data: &[u8]) -> bool {
    let data = skip_leading_empty_http_lines(data);
    let request_line_end = data
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))
        .unwrap_or(data.len());
    data[..request_line_end]
        .iter()
        .any(|byte| byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

fn opaque_prefix_might_be_http(data: &[u8]) -> bool {
    let data = skip_leading_empty_http_lines(data);
    let line_end = data
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))
        .unwrap_or(data.len());
    let line = &data[..line_end];
    let delimiter = line
        .iter()
        .position(|byte| *byte == b' ' || (!byte.is_ascii_whitespace() && byte.is_ascii_control()))
        .unwrap_or(line.len());
    let method = &line[..delimiter];
    let has_binary_control = line
        .iter()
        .any(|byte| byte.is_ascii_control() && !byte.is_ascii_whitespace());

    (has_binary_control
        && !method.is_empty()
        && [
            b"CONNECT".as_slice(),
            b"DELETE".as_slice(),
            b"GET".as_slice(),
            b"HEAD".as_slice(),
            b"OPTIONS".as_slice(),
            b"PATCH".as_slice(),
            b"POST".as_slice(),
            b"PUT".as_slice(),
            b"TRACE".as_slice(),
        ]
        .contains(&method))
        || line
            .windows(5)
            .any(|window| window.eq_ignore_ascii_case(b"HTTP/"))
}

pub(crate) fn first_line_is_not_http_request(data: &[u8]) -> bool {
    let data = skip_leading_empty_http_lines(data);
    let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") else {
        return false;
    };
    let line = String::from_utf8_lossy(&data[..line_end]);
    http_request_version(line.as_ref()).is_none()
}

pub(crate) fn skip_leading_empty_http_lines(mut data: &[u8]) -> &[u8] {
    while data.starts_with(b"\r\n") {
        data = &data[2..];
    }
    data
}

fn http_header_names_are_valid(headers: &[u8]) -> bool {
    let headers = skip_leading_empty_http_lines(headers);
    let Some(request_line_end) = headers.windows(2).position(|w| w == b"\r\n") else {
        return false;
    };
    let mut rest = &headers[request_line_end + 2..];
    let mut saw_header = false;
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let line = &rest[..line_end];
        rest = &rest[line_end + 2..];
        if line.is_empty() {
            return true;
        }
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return false;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if !saw_header {
                return false;
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return false;
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().copied().all(is_http_token_byte) {
            return false;
        }
        saw_header = true;
    }
    false
}

fn is_http_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn authority_matches_sni(authority: &str, sni: &str) -> bool {
    authority_hostname(authority).is_some_and(|hostname| {
        if let Ok(address) = sni.parse::<IpAddr>() {
            return hostname.parse::<IpAddr>().is_ok_and(|host| host == address);
        }
        hostname.eq_ignore_ascii_case(sni.trim_end_matches('.'))
    })
}

/// The hostname part of an HTTP authority: no port, no IPv6 brackets, no trailing dot.
pub(crate) fn authority_hostname(authority: &str) -> Option<&str> {
    let authority = authority.trim().trim_end_matches('.');
    if authority.is_empty() {
        return None;
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let (host, _port) = rest.split_once(']')?;
        return Some(host.trim_end_matches('.'));
    }

    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => {
            Some(host.trim_end_matches('.'))
        }
        _ => Some(authority),
    }
}

/// Parse an authority into `(host, Option<port>)`, preserving the port.
///
/// Unlike [`authority_hostname`], this keeps the port so credential eligibility
/// can compare it exactly. It rejects ambiguous delimiters, empty hosts,
/// non-numeric ports, and bare (unbracketed) colons that would make the host
/// ambiguous.
fn authority_origin(authority: &str) -> Option<(&str, Option<u16>)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let (host, remainder) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = match remainder {
            "" => None,
            rest => Some(rest.strip_prefix(':')?.parse::<u16>().ok()?),
        };
        return Some((host.trim_end_matches('.'), port));
    }

    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        return Some((host.trim_end_matches('.'), Some(port.parse::<u16>().ok()?)));
    }

    if authority.contains(':') {
        return None;
    }
    Some((authority.trim_end_matches('.'), None))
}

/// The single exact HTTP/1 request origin used for the credential decision.
fn http1_credential_request_origin(
    metadata: &HttpRequestMetadata,
) -> Result<CredentialRequestOrigin, SecretViolationAction> {
    if metadata.host_headers.len() != 1 {
        return Err(SecretViolationAction::Block);
    }
    let (host, port) =
        authority_origin(&metadata.host_headers[0]).ok_or(SecretViolationAction::Block)?;
    let port = port.unwrap_or(443);

    let mut scheme_https = true;
    let mut absolute_form_agrees = true;
    if let Some(scheme) = &metadata.target_scheme {
        scheme_https = scheme.eq_ignore_ascii_case("https");
        let target = metadata
            .target_authority
            .as_deref()
            .ok_or(SecretViolationAction::Block)?;
        let (target_host, target_port) =
            authority_origin(target).ok_or(SecretViolationAction::Block)?;
        absolute_form_agrees =
            target_host.eq_ignore_ascii_case(host) && target_port.unwrap_or(443) == port;
    }

    Ok(CredentialRequestOrigin {
        host: host.to_ascii_lowercase(),
        port,
        scheme_https,
        absolute_form_agrees,
    })
}

/// Strict HTTP/2 request grammar scoped to credential-bearing streams.
///
/// Returns `Ok(true)` when the original decoded block is a syntactically valid
/// non-CONNECT request that may be considered for credential injection,
/// `Ok(false)` when it is structurally valid but not a credential-eligible
/// request shape (CONNECT), and `Err(Block)` when the block is malformed or
/// ambiguous — a recipient could otherwise interpret a credential-bearing
/// stream differently from the next hop.
///
/// It runs on the *original* decoded block, before legacy placeholder
/// substitution or injection.
fn check_credential_http2_grammar(
    headers: &[(Vec<u8>, Vec<u8>)],
) -> Result<bool, SecretViolationAction> {
    let mut seen_regular = false;
    let mut method: Option<&[u8]> = None;
    let mut scheme_seen = false;
    let mut path: Option<&[u8]> = None;
    let mut authority_seen = false;
    let mut protocol_seen = false;

    for (name, value) in headers {
        if name.is_empty() {
            return Err(SecretViolationAction::Block);
        }
        if name[0] == b':' {
            // Pseudoheaders must precede every regular field, appear at most
            // once, be one of the defined request pseudoheaders, and carry a
            // valid lower-case token name after the colon.
            if seen_regular || !name[1..].iter().all(|&byte| is_http_token_byte(byte)) {
                return Err(SecretViolationAction::Block);
            }
            match name.as_slice() {
                b":method" => {
                    if method.replace(value.as_slice()).is_some()
                        || value.is_empty()
                        || !value.iter().all(|&byte| is_http_token_byte(byte))
                    {
                        return Err(SecretViolationAction::Block);
                    }
                }
                b":scheme" => {
                    if scheme_seen || value.is_empty() {
                        return Err(SecretViolationAction::Block);
                    }
                    scheme_seen = true;
                }
                b":path" => {
                    if path.replace(value.as_slice()).is_some() {
                        return Err(SecretViolationAction::Block);
                    }
                }
                b":authority" => {
                    if authority_seen {
                        return Err(SecretViolationAction::Block);
                    }
                    authority_seen = true;
                }
                b":protocol" => {
                    if protocol_seen {
                        return Err(SecretViolationAction::Block);
                    }
                    protocol_seen = true;
                }
                _ => return Err(SecretViolationAction::Block),
            }
            continue;
        }

        // A regular field name must be a lowercase token (RFC 9113 §8.2.1).
        if name.iter().any(|byte| byte.is_ascii_uppercase())
            || !name.iter().all(|&byte| is_http_token_byte(byte))
        {
            return Err(SecretViolationAction::Block);
        }
        seen_regular = true;
    }

    let method = method.ok_or(SecretViolationAction::Block)?;
    if method.eq_ignore_ascii_case(b"CONNECT") {
        // Ordinary CONNECT carries only `:authority`; extended CONNECT may add
        // exactly one `:scheme` and one non-empty `:path`. Credentials are not
        // scoped to a CONNECT tunnel target, so the request stays eligible to
        // forward but never receives a credential.
        if !authority_seen {
            return Err(SecretViolationAction::Block);
        }
        if protocol_seen {
            if !scheme_seen || path.is_none_or(|path| path.is_empty()) {
                return Err(SecretViolationAction::Block);
            }
        } else if scheme_seen || path.is_some() {
            return Err(SecretViolationAction::Block);
        }
        return Ok(false);
    }

    if !scheme_seen || !authority_seen || protocol_seen {
        return Err(SecretViolationAction::Block);
    }
    if path.is_none_or(|path| path.is_empty()) {
        return Err(SecretViolationAction::Block);
    }
    Ok(true)
}

/// Reject an HTTP/2 request that names a configured credential field in a
/// hop-by-hop `Connection:` token.
///
/// HTTP/2 forbids connection-specific fields outright (RFC 9113 §8.2.2), but a
/// strict peer is not guaranteed on the path: an H2→H1 intermediary may strip
/// the field a `Connection:` token names, silently dropping the injected
/// credential, or an RFC-conformant H2 peer may reject the request. The H1 path
/// already blocks this (`check_credential_http1_grammar`); the H2 initial-request
/// path must do the same on the *original* decoded block, before injection, and
/// without mutating any unrelated header. A malformed or empty token list is
/// blocked too, mirroring the H1 grammar.
fn check_credential_http2_hop_by_hop(
    headers: &[(Vec<u8>, Vec<u8>)],
    credentials: &[ResolvedHeaderCredential],
) -> Result<(), SecretViolationAction> {
    let configured: Vec<String> = credentials
        .iter()
        .map(|credential| credential.header.to_ascii_lowercase())
        .collect();

    for (name, value) in headers {
        if !name.eq_ignore_ascii_case(b"connection") {
            continue;
        }
        let value = std::str::from_utf8(value).map_err(|_| SecretViolationAction::Block)?;
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() || !token.bytes().all(is_http_token_byte) {
                return Err(SecretViolationAction::Block);
            }
            if configured.contains(&token.to_ascii_lowercase()) {
                return Err(SecretViolationAction::Block);
            }
        }
    }
    Ok(())
}

/// The single exact HTTP/2 request origin used for the credential decision.
///
/// A `host` field that disagrees with `:authority` in host or port is blocked;
/// a non-`https` `:scheme` makes the request ineligible (uninjected forward).
fn http2_credential_request_origin(
    headers: &[(Vec<u8>, Vec<u8>)],
) -> Result<CredentialRequestOrigin, SecretViolationAction> {
    let mut authority: Option<&[u8]> = None;
    let mut host_header: Option<&[u8]> = None;
    let mut scheme: Option<&[u8]> = None;

    for (name, value) in headers {
        if name.eq_ignore_ascii_case(b":authority") {
            if authority.is_some() {
                return Err(SecretViolationAction::Block);
            }
            authority = Some(value);
        } else if name.eq_ignore_ascii_case(b"host") {
            if host_header.is_some() {
                return Err(SecretViolationAction::Block);
            }
            host_header = Some(value);
        } else if name.eq_ignore_ascii_case(b":scheme") {
            if scheme.is_some() {
                return Err(SecretViolationAction::Block);
            }
            scheme = Some(value);
        }
    }

    let authority = authority.ok_or(SecretViolationAction::Block)?;
    let authority = std::str::from_utf8(authority).map_err(|_| SecretViolationAction::Block)?;
    let (host, port) = authority_origin(authority).ok_or(SecretViolationAction::Block)?;
    let port = port.unwrap_or(443);

    if let Some(host_header) = host_header {
        let host_header =
            std::str::from_utf8(host_header).map_err(|_| SecretViolationAction::Block)?;
        let (host_header_host, host_header_port) =
            authority_origin(host_header).ok_or(SecretViolationAction::Block)?;
        if !host_header_host.eq_ignore_ascii_case(host) || host_header_port.unwrap_or(443) != port {
            return Err(SecretViolationAction::Block);
        }
    }

    let scheme_https = match scheme {
        None => true,
        Some(value) => std::str::from_utf8(value)
            .map_err(|_| SecretViolationAction::Block)?
            .eq_ignore_ascii_case("https"),
    };

    Ok(CredentialRequestOrigin {
        host: host.to_ascii_lowercase(),
        port,
        scheme_https,
        absolute_form_agrees: true,
    })
}

/// Strict grammar checks scoped to credential-bearing HTTP/1 requests.
///
/// Rejects hop-by-hop `Connection:` tokens that name a configured field (or are
/// empty/malformed), and ambiguous duplicate `Content-Length`. The existing
/// framing rejects for TE+CL and invalid TE run separately on the same head.
fn check_credential_http1_grammar(
    header_bytes: &[u8],
    credentials: &[ResolvedHeaderCredential],
) -> Result<(), SecretViolationAction> {
    let headers = std::str::from_utf8(header_bytes).map_err(|_| SecretViolationAction::Block)?;
    let configured: Vec<String> = credentials
        .iter()
        .map(|credential| credential.header.to_ascii_lowercase())
        .collect();

    let mut content_length_count = 0usize;
    for line in headers.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(SecretViolationAction::Block);
        };
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(SecretViolationAction::Block);
        }
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let token = token.trim();
                if token.is_empty() || !token.bytes().all(is_http_token_byte) {
                    return Err(SecretViolationAction::Block);
                }
                if configured.contains(&token.to_ascii_lowercase()) {
                    return Err(SecretViolationAction::Block);
                }
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length_count += 1;
        }
    }

    if content_length_count > 1 {
        return Err(SecretViolationAction::Block);
    }
    Ok(())
}

/// Delete every existing field named in `fields` (case-insensitively) and
/// append exactly one `name: value` field before the final CRLF, preserving
/// every other byte of the request head exactly.
fn set_credential_fields_in_head(
    head: &[u8],
    fields: &[(String, SecretString)],
) -> Result<Vec<u8>, SecretViolationAction> {
    let Some(stripped) = head.strip_suffix(b"\r\n\r\n") else {
        return Err(SecretViolationAction::Block);
    };

    let mut output = Vec::with_capacity(head.len() + 64 * fields.len());
    let mut first_line = true;
    for line in stripped.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if first_line {
            output.extend_from_slice(line);
            output.extend_from_slice(b"\r\n");
            first_line = false;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let drop = line
            .iter()
            .position(|&byte| byte == b':')
            .is_some_and(|pos| {
                let name = &line[..pos];
                fields
                    .iter()
                    .any(|(field_name, _)| name.eq_ignore_ascii_case(field_name.as_bytes()))
            });
        if !drop {
            output.extend_from_slice(line);
            output.extend_from_slice(b"\r\n");
        }
    }

    for (name, value) in fields {
        output.extend_from_slice(name.as_bytes());
        output.extend_from_slice(b": ");
        output.extend_from_slice(value.expose_secret().as_bytes());
        output.extend_from_slice(b"\r\n");
    }
    output.extend_from_slice(b"\r\n");

    // The rewritten head is re-parsed (and forwarded) by the next hop, so it
    // must still fit the same bound the original head was admitted under. Up
    // to `MAX_HEADER_CREDENTIALS` fields can otherwise push a 64 KiB head past
    // the parser budget and let hops disagree on framing.
    if output.len() > MAX_HTTP_HEADER_BYTES {
        return Err(SecretViolationAction::Block);
    }
    Ok(output)
}

/// Snapshot the DNS-cache bindings of `guest_ip` for credential injection.
///
/// The snapshot is taken once at connection setup, mirroring how the existing
/// secret layer evaluates its host identity, and is filtered by the cache's
/// live TTL: a stale or mismatched pin yields no bound hostnames and therefore
/// no credential injection.
fn snapshot_dns_pin(guest_ip: IpAddr, shared: &SharedState) -> CredentialIdentity {
    let mut hostnames = Vec::new();
    // `any_resolved_hostname` stops at the first matching entry, so always
    // answer `false` and collect every live hostname instead.
    let _ = shared.any_resolved_hostname(guest_ip, |hostname| {
        hostnames.push(hostname.to_string());
        false
    });
    let gateway_bound = shared
        .gateway_ipv4()
        .is_some_and(|ip| guest_ip == IpAddr::V4(ip))
        || shared
            .gateway_ipv6()
            .is_some_and(|ip| guest_ip == IpAddr::V6(ip));
    CredentialIdentity::DnsPinned {
        hostnames,
        gateway_bound,
    }
}

fn secret_host_allowed(
    secret: &SecretEntry,
    sni: &str,
    identity: Option<&SecretHostIdentity<'_>>,
) -> bool {
    secret
        .allowed_hosts
        .iter()
        .any(|pattern| host_pattern_allowed(pattern, sni, identity))
}

/// Every host `placeholder` is substituted for, over all its declarations in `config`, in
/// configured order without repeats. Built once per placeholder per handler.
///
/// Repeats are removed ASCII case-insensitively — host matching is — and the first spelling is
/// kept, so one host is named once however its declarations spell it.
fn substituted_for<'c>(
    built: &mut Vec<(&'c str, Arc<[HostPattern]>)>,
    config: &'c SecretsConfig,
    placeholder: &'c str,
) -> Arc<[HostPattern]> {
    if let Some((_, hosts)) = built
        .iter()
        .find(|(built_for, _)| *built_for == placeholder)
    {
        return Arc::clone(hosts);
    }

    let mut hosts: Vec<HostPattern> = Vec::new();
    for declaration in config
        .secrets
        .iter()
        .filter(|entry| entry.placeholder == placeholder)
    {
        for pattern in &declaration.allowed_hosts {
            if !hosts.iter().any(|existing| same_host(existing, pattern)) {
                hosts.push(pattern.clone());
            }
        }
    }

    let hosts: Arc<[HostPattern]> = hosts.into();
    built.push((placeholder, Arc::clone(&hosts)));
    hosts
}

/// Whether two host patterns name the same host. Matching is ASCII case-insensitive, so a repeat
/// that differs only in case is one host.
fn same_host(left: &HostPattern, right: &HostPattern) -> bool {
    match (left, right) {
        (HostPattern::Exact(left), HostPattern::Exact(right))
        | (HostPattern::Wildcard(left), HostPattern::Wildcard(right)) => {
            left.eq_ignore_ascii_case(right)
        }
        (HostPattern::Any, HostPattern::Any) => true,
        _ => false,
    }
}

fn host_pattern_allowed(
    pattern: &HostPattern,
    sni: &str,
    identity: Option<&SecretHostIdentity<'_>>,
) -> bool {
    if !pattern.matches(sni) {
        return false;
    }
    if matches!(pattern, HostPattern::Any) {
        return true;
    }
    let Some(identity) = identity else {
        return true;
    };

    // An exact address is its own identity. DNS evidence cannot override it.
    if matches!(pattern, HostPattern::Exact(_)) {
        let host = sni
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(sni);

        if let Ok(ip) = host.parse::<IpAddr>() {
            return normalize_ip_addr(ip) == normalize_ip_addr(identity.guest_ip);
        }
    }

    host_alias_matches(pattern, sni, identity)
        || identity
            .shared
            .any_resolved_hostname(identity.guest_ip, |hostname| pattern.matches(hostname))
}

fn host_alias_matches(pattern: &HostPattern, sni: &str, identity: &SecretHostIdentity<'_>) -> bool {
    if !sni.eq_ignore_ascii_case(crate::HOST_ALIAS) || !pattern.matches(crate::HOST_ALIAS) {
        return false;
    }

    identity
        .shared
        .gateway_ipv4()
        .is_some_and(|ip| identity.guest_ip == IpAddr::V4(ip))
        || identity
            .shared
            .gateway_ipv6()
            .is_some_and(|ip| identity.guest_ip == IpAddr::V6(ip))
}

/// Decode the credentials of a `Basic` `Authorization` header line. Returns
/// `None` if the line is not `Basic`-scheme or the payload is not valid
/// base64 / UTF-8.
fn decode_basic_credentials(line: &str) -> Option<String> {
    let (_, raw_value) = line.split_once(':')?;
    let (scheme, encoded) = split_auth_scheme(raw_value.trim_start())?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let bytes = BASE64.decode(encoded.trim()).ok()?;
    String::from_utf8(bytes).ok()
}

fn opaque_basic_auth_payload(line: &[u8]) -> Option<&[u8]> {
    let value = line
        .get(AUTHORIZATION_HEADER_NAME.len()..)?
        .trim_ascii_start();
    let scheme_end = value.iter().position(|byte| byte.is_ascii_whitespace())?;
    let (scheme, encoded) = value.split_at(scheme_end);
    if !scheme.eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let encoded = encoded.trim_ascii_start();
    (!encoded.is_empty()
        && encoded
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')))
    .then_some(encoded)
}

/// Split an `Authorization` header value into `(scheme, rest)` at the first
/// whitespace. Returns `None` if no whitespace separator is found.
fn split_auth_scheme(header_value: &str) -> Option<(&str, &str)> {
    let split_at = header_value.find(char::is_whitespace)?;
    let (scheme, rest) = header_value.split_at(split_at);
    Some((scheme, rest.trim_start()))
}

fn substitute_query_in_request_line(line: &str, placeholder: &str, value: &str) -> Option<String> {
    if placeholder.is_empty() {
        return None;
    }

    let method_end = line.find(' ')?;
    let target_start = method_end + 1;
    let version_start = line[target_start..].rfind(' ')? + target_start;
    if version_start <= target_start {
        return None;
    }

    let target = &line[target_start..version_start];
    let query_start = target.find('?')? + 1;
    let query = &target[query_start..];
    if !query.contains(placeholder) {
        return None;
    }

    let mut result = String::with_capacity(line.len());
    result.push_str(&line[..target_start + query_start]);
    result.push_str(&query.replace(placeholder, value));
    result.push_str(&line[version_start..]);
    Some(result)
}

fn substitute_query_in_target(target: &str, placeholder: &str, value: &str) -> Option<String> {
    if placeholder.is_empty() {
        return None;
    }

    let query_start = target.find('?')? + 1;
    let query = &target[query_start..];
    if !query.contains(placeholder) {
        return None;
    }

    let mut result = String::with_capacity(target.len());
    result.push_str(&target[..query_start]);
    result.push_str(&query.replace(placeholder, value));
    Some(result)
}

fn substitute_basic_auth_value(
    header_value: &str,
    placeholder: &str,
    value: &str,
) -> Option<String> {
    let (scheme, encoded) = split_auth_scheme(header_value.trim_start())?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let bytes = BASE64.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    if !decoded.contains(placeholder) {
        return None;
    }
    let replaced = decoded.replace(placeholder, value);
    Some(format!("Basic {}", BASE64.encode(replaced.as_bytes())))
}

/// Returns true if any `Authorization: Basic` line in `headers` decodes to
/// credentials containing `placeholder`.
fn basic_auth_decoded_contains(headers: &str, placeholder: &str) -> bool {
    decoded_basic_auth_credentials(headers)
        .iter()
        .any(|decoded| decoded.contains(placeholder))
}

/// Decode all Basic authorization credentials in an HTTP header block.
fn decoded_basic_auth_credentials(headers: &str) -> Vec<String> {
    headers
        .split("\r\n")
        .filter(|line| is_authorization_header(line))
        .filter_map(decode_basic_credentials)
        .collect()
}

/// Byte-slice substring check.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Longest representation the violation detector may need to carry across
/// write boundaries for a placeholder. Percent encoding can expand one byte
/// to `%XX`; JSON unicode escaping can expand one byte to `\u00XX`.
fn max_placeholder_detection_len(placeholder_len: usize) -> usize {
    placeholder_len.saturating_mul(6)
}

/// Compute the framing state for the next chunk and how many of the
/// post-boundary bytes belong to THIS request's body. `body_in_chunk` is
/// the number of bytes that followed `\r\n\r\n` in this chunk; the
/// returned `body_in_request` is at most `body_in_chunk`, and any
/// remaining bytes are spillover from a pipelined next request.
fn next_state_after_headers(
    headers: &str,
    body_bytes: &[u8],
) -> Result<RequestFraming, SecretViolationAction> {
    let body_in_chunk = body_bytes.len();
    let body_substitution_allowed = !has_non_identity_content_encoding(headers);
    let transfer_encoding = parse_transfer_encoding(headers)?;
    let content_length = parse_content_length(headers)?;
    if transfer_encoding.is_some() && content_length.is_some() {
        return Err(SecretViolationAction::Block);
    }

    if transfer_encoding == Some(TransferEncoding::Chunked) {
        let mut chunked_state = ChunkedBodyState::default();
        let (state, body_in_request) = match consume_chunked_body(&mut chunked_state, body_bytes)? {
            Some(end) => (HttpState::AwaitingHeaders, end),
            _ => (
                HttpState::InChunkedBody {
                    state: chunked_state,
                },
                body_in_chunk,
            ),
        };
        return Ok(RequestFraming {
            state,
            body_in_request,
            body_substitution_allowed: false,
        });
    }
    match content_length {
        Some(cl) if body_in_chunk >= cl => Ok(RequestFraming {
            state: HttpState::AwaitingHeaders,
            body_in_request: cl,
            body_substitution_allowed,
        }),
        Some(cl) => Ok(RequestFraming {
            state: HttpState::InBody {
                remaining: cl - body_in_chunk,
            },
            body_in_request: body_in_chunk,
            body_substitution_allowed,
        }),
        // Per RFC 9112 §6.3 case 6, a request with neither `Content-Length`
        // nor `Transfer-Encoding` has a zero-length body. Any trailing
        // bytes are the start of a pipelined next request.
        None => Ok(RequestFraming {
            state: HttpState::AwaitingHeaders,
            body_in_request: 0,
            body_substitution_allowed: false,
        }),
    }
}

/// Parse a `Content-Length:` value from the headers block. Case-insensitive
/// header name match; rejects malformed or conflicting values.
fn parse_content_length(headers: &str) -> Result<Option<usize>, SecretViolationAction> {
    let mut content_length = None;
    for line in headers.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .trim()
                .parse::<usize>()
                .map_err(|_| SecretViolationAction::Block)?;
            if content_length.is_some_and(|existing| existing != parsed) {
                return Err(SecretViolationAction::Block);
            }
            content_length = Some(parsed);
        }
    }
    Ok(content_length)
}

fn content_length_exceeds_buffer_limit(headers: &str) -> Result<bool, SecretViolationAction> {
    Ok(parse_content_length(headers)?.is_some_and(|len| len > MAX_HTTP_BODY_BUFFER_BYTES))
}

/// Parse `Transfer-Encoding` for encodings the body rewriter can safely handle.
fn parse_transfer_encoding(
    headers: &str,
) -> Result<Option<TransferEncoding>, SecretViolationAction> {
    let mut saw_chunked = false;
    for line in headers.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }

        for coding in value.split(',') {
            let coding = coding.trim();
            let coding_name = coding
                .split_once(';')
                .map_or(coding, |(name, _)| name)
                .trim();
            if coding_name.is_empty() || !coding_name.eq_ignore_ascii_case("chunked") {
                return Err(SecretViolationAction::Block);
            }
            if saw_chunked {
                return Err(SecretViolationAction::Block);
            }
            saw_chunked = true;
        }
    }
    Ok(saw_chunked.then_some(TransferEncoding::Chunked))
}

/// True when the request body is encoded and cannot be rewritten byte-for-byte.
fn has_non_identity_content_encoding(headers: &str) -> bool {
    for line in headers.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        if value
            .split(',')
            .any(|encoding| !encoding.trim().eq_ignore_ascii_case("identity"))
        {
            return true;
        }
    }
    false
}

/// Replace all occurrences of `needle` in `haystack`.
///
/// Returns `None` when no replacement is needed so callers can preserve the
/// original byte slice without rebuilding arbitrary binary payloads.
fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Option<Vec<u8>> {
    if !contains_bytes(haystack, needle) {
        return None;
    }

    let mut result = Vec::with_capacity(haystack.len());
    let mut cursor = 0;
    while cursor < haystack.len() {
        if haystack[cursor..].starts_with(needle) {
            result.extend_from_slice(replacement);
            cursor += needle.len();
        } else {
            result.push(haystack[cursor]);
            cursor += 1;
        }
    }
    Some(result)
}

/// Returns true if `haystack`, after URL percent-decoding, contains `needle`.
#[cfg(test)]
fn url_decoded_contains(haystack: &[u8], needle: &[u8]) -> bool {
    let decoded: Vec<u8> = percent_decode(haystack).collect();
    contains_bytes(&decoded, needle)
}

/// Returns true if `haystack`, after JSON `\uXXXX` decoding, contains `needle`.
/// Only `\uXXXX` escapes are expanded (sufficient to detect ASCII placeholders
/// hidden via unicode escapes); other JSON escapes pass through.
#[cfg(test)]
fn json_escaped_contains(haystack: &[u8], needle: &[u8]) -> bool {
    let decoded = json_unescape(haystack);
    contains_bytes(&decoded, needle)
}

/// Decode JSON `\uXXXX` escapes in a byte slice.
fn json_unescape(haystack: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i] == b'\\'
            && i + 5 < haystack.len()
            && haystack[i + 1] == b'u'
            && let (Some(a), Some(b), Some(c), Some(d)) = (
                hex_digit(haystack[i + 2]),
                hex_digit(haystack[i + 3]),
                hex_digit(haystack[i + 4]),
                hex_digit(haystack[i + 5]),
            )
        {
            let cp = ((a as u32) << 12) | ((b as u32) << 8) | ((c as u32) << 4) | (d as u32);
            if let Some(ch) = char::from_u32(cp) {
                let mut buf = [0u8; 4];
                decoded.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            i += 6;
            continue;
        }
        decoded.push(haystack[i]);
        i += 1;
    }
    decoded
}

fn hex_digit(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Update the Content-Length header value in `headers` to `new_len`.
///
/// Performs a case-insensitive line scan. If no Content-Length header exists
/// (e.g. chunked transfer encoding), the headers are returned unchanged.
fn update_content_length(headers: &str, new_len: usize) -> String {
    let mut result = String::with_capacity(headers.len());
    for (i, line) in headers.split("\r\n").enumerate() {
        if i > 0 {
            result.push_str("\r\n");
        }
        if line
            .as_bytes()
            .get(..15)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"content-length:"))
        {
            result.push_str(&format!("Content-Length: {new_len}"));
        } else {
            result.push_str(line);
        }
    }
    result
}

/// Size httparse's scratch space by field count rather than header byte length.
fn http_header_slots(bytes: &[u8]) -> Vec<httparse::Header<'_>> {
    vec![httparse::EMPTY_HEADER; bytes.iter().filter(|&&byte| byte == b'\n').count()]
}

/// Reject bare CR or bare LF in a policed HTTP request head. A trailing CR is
/// allowed only while the head is still incomplete and may be completed by the
/// next chunk.
fn has_malformed_http_line_endings(data: &[u8], allow_trailing_cr: bool) -> bool {
    let mut index = 0;
    while index < data.len() {
        match data[index] {
            b'\r' => match data.get(index + 1) {
                Some(b'\n') => index += 2,
                Some(_) => return true,
                None => return !allow_trailing_cr,
            },
            b'\n' => return true,
            _ => index += 1,
        }
    }
    false
}

/// Whether `data` starts with an HTTP request head, including one whose first
/// line is separated by bare CR or LF.
fn looks_like_policed_http_head(data: &[u8]) -> bool {
    let mut rest = data;
    while let Some(first) = rest.first().copied() {
        match first {
            b'\n' => rest = &rest[1..],
            b'\r' if rest.get(1) == Some(&b'\n') => rest = &rest[2..],
            b'\r' => rest = &rest[1..],
            _ => break,
        }
    }
    if rest.is_empty() {
        return looks_like_http_request_prefix(data);
    }

    let Some(line_end) = rest.iter().position(|&byte| matches!(byte, b'\r' | b'\n')) else {
        return looks_like_http_request_prefix(rest);
    };
    let line = String::from_utf8_lossy(&rest[..line_end]);
    if http_request_version(&line).is_some() {
        return true;
    }

    // A bare CR or LF can split the request line before the HTTP version, so
    // scan the head for an HTTP/1.x version token as well. This keeps malformed
    // credentialed requests classified as HTTP (and therefore rejected with
    // 400) instead of slipping into opaque passthrough.
    looks_like_http_request_prefix(rest)
        && find_header_boundary(rest)
            .map(|end| &rest[..end])
            .unwrap_or(rest)
            .windows(8)
            .any(|window| window.starts_with(b"HTTP/1.") && window[7].is_ascii_digit())
}

/// The framing and authority parsers both use CRLF. Decline ambiguous line endings.
fn has_crlf_lines(bytes: &[u8]) -> bool {
    bytes.split_inclusive(|&b| b == b'\n').all(|line| {
        line.strip_suffix(b"\r\n")
            .is_some_and(|line| !line.contains(&b'\r'))
    })
}

/// Find the `\r\n\r\n` boundary between HTTP headers and body.
fn find_header_boundary(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn append_chunk(output: &mut Vec<u8>, payload: &[u8]) {
    if payload.is_empty() {
        return;
    }
    output.extend_from_slice(format!("{:X}\r\n", payload.len()).as_bytes());
    output.extend_from_slice(payload);
    output.extend_from_slice(b"\r\n");
}

/// Split HTTP/1 metadata before decoding so matches cannot move between
/// permitted headers and forbidden query/body locations. Continuation reads
/// carry bytes only from the same body (or opaque stream).
fn detect_blocking_action_with_tail(
    ineligible_for_substitution: &[IneligibleSecret],
    prev_tail: &[u8],
    data: &[u8],
    headers: &str,
    protocol: RequestProtocol,
    location_hint: RequestLocation,
    http2_stream_id: Option<u32>,
) -> Option<SecretViolationReport> {
    if ineligible_for_substitution.is_empty() {
        return None;
    }

    let scan;
    let mut fragments = Vec::new();
    let headers =
        std::str::from_utf8(skip_leading_empty_http_lines(headers.as_bytes())).unwrap_or(headers);
    let summary = if matches!(protocol, RequestProtocol::Http1)
        && !headers.is_empty()
        && !is_scoped_fragment_location(location_hint)
    {
        let (request_line, metadata) = headers.split_once("\r\n").unwrap_or((headers, ""));
        if let Some((method, target, version)) = split_http_request_line(request_line) {
            fragments.push((method.as_bytes(), RequestLocation::Unknown));
            push_request_target_fragments(&mut fragments, target.as_bytes());
            fragments.push((version.as_bytes(), RequestLocation::Unknown));
        } else {
            fragments.push((request_line.as_bytes(), RequestLocation::Unknown));
        }

        fragments.push((metadata.as_bytes(), RequestLocation::Header));
        // Lossy UTF-8 decoding can expand header bytes; locate the body in the raw request.
        let body_start = find_header_boundary(data).unwrap_or(data.len());
        fragments.push((&data[body_start..], RequestLocation::Body));

        request_summary(headers, protocol)
    } else {
        scan = if prev_tail.is_empty() {
            Cow::Borrowed(data)
        } else {
            let mut stitched = Vec::with_capacity(prev_tail.len() + data.len());
            stitched.extend_from_slice(prev_tail);
            stitched.extend_from_slice(data);
            Cow::Owned(stitched)
        };

        fragments.push((scan.as_ref(), location_hint));
        RequestSummary::default()
    };

    detect_blocking_action_in_fragments(
        ineligible_for_substitution,
        &fragments,
        protocol,
        &summary,
        http2_stream_id,
    )
}

/// A URL path is never a substitution target. Split on the literal query
/// delimiter before decoding; an encoded question mark remains part of the path.
fn push_request_target_fragments<'a>(
    fragments: &mut Vec<(&'a [u8], RequestLocation)>,
    target: &'a [u8],
) {
    if let Some(query_start) = target.iter().position(|byte| *byte == b'?') {
        fragments.push((&target[..query_start], RequestLocation::Unknown));
        fragments.push((&target[query_start + 1..], RequestLocation::Query));
    } else {
        fragments.push((target, RequestLocation::Unknown));
    }
}

/// HTTP/2 pseudo-headers are structured fields, not an HTTP/1 request line.
fn detect_http2_header_blocking_action(
    secrets: &[IneligibleSecret],
    headers: &[(Vec<u8>, Vec<u8>)],
    summary: &RequestSummary,
    stream_id: u32,
) -> Option<SecretViolationReport> {
    let mut fragments = Vec::new();
    // Preserve field names so only Authorization values are decoded as Basic auth.
    let metadata: Vec<Vec<u8>> = headers
        .iter()
        .filter(|(name, _)| !name.starts_with(b":"))
        .map(|(name, value)| [name.as_slice(), b": ", value.as_slice()].concat())
        .collect();
    for (name, value) in headers {
        fragments.push((name.as_slice(), RequestLocation::Unknown));
        if name.eq_ignore_ascii_case(b":path") {
            push_request_target_fragments(&mut fragments, value);
        } else if name.starts_with(b":") {
            fragments.push((value.as_slice(), RequestLocation::Unknown));
        }
    }
    for line in &metadata {
        fragments.push((line.as_slice(), RequestLocation::Header));
    }
    detect_blocking_action_in_fragments(
        secrets,
        &fragments,
        RequestProtocol::Http2,
        summary,
        Some(stream_id),
    )
}

/// Check each location for placeholders not permitted on this connection.
/// A permitted secret must not mask another secret's encoded placeholder.
fn detect_blocking_action_in_fragments(
    secrets: &[IneligibleSecret],
    fragments: &[(&[u8], RequestLocation)],
    protocol: RequestProtocol,
    summary: &RequestSummary,
    http2_stream_id: Option<u32>,
) -> Option<SecretViolationReport> {
    if secrets.is_empty() {
        return None;
    }
    let opaque = matches!(protocol, RequestProtocol::Opaque);
    let mut detected = None;

    for &(data, location) in fragments {
        let url_decoded = data
            .contains(&b'%')
            .then(|| percent_decode(data).collect::<Vec<u8>>());
        let json_decoded = data
            .windows(2)
            .any(|window| window == b"\\u")
            .then(|| json_unescape(data));
        let basic_auth_credentials =
            if opaque || matches!(location, RequestLocation::Header | RequestLocation::Trailer) {
                decoded_basic_auth_credentials(&String::from_utf8_lossy(data))
            } else {
                Vec::new()
            };

        for secret in secrets {
            let needle = secret.placeholder.as_bytes();
            let matched = if basic_auth_credentials
                .iter()
                .any(|decoded| decoded.contains(&secret.placeholder))
            {
                Some((
                    if location == RequestLocation::Trailer {
                        location
                    } else {
                        RequestLocation::BasicAuth
                    },
                    PlaceholderMatchForm::BasicAuthDecoded,
                ))
            } else if contains_bytes(data, needle) {
                Some((location, PlaceholderMatchForm::Raw))
            } else if url_decoded
                .as_deref()
                .is_some_and(|decoded| contains_bytes(decoded, needle))
            {
                Some((location, PlaceholderMatchForm::PercentDecoded))
            } else if json_decoded
                .as_deref()
                .is_some_and(|decoded| contains_bytes(decoded, needle))
            {
                Some((location, PlaceholderMatchForm::JsonUnescaped))
            } else {
                None
            };

            if let Some((location, match_form)) = matched {
                let report = SecretViolationReport {
                    action: secret.action,
                    env_var: secret.env_var.clone(),
                    placeholder: secret.placeholder.clone(),
                    protocol,
                    location,
                    match_form,
                    method: summary.method.clone(),
                    path: summary.path.clone(),
                    host: summary.host.clone(),
                    http2_stream_id,
                    cause: secret.cause.clone(),
                    names_credential: secret.names_credential,
                };

                detected = Some(strictest_violation_report(detected, report));
            }
        }
    }

    detected
}

/// Locations whose bytes have already been separated from the request header
/// block by a protocol parser. Never combine them with adjacent locations.
fn is_scoped_fragment_location(location: RequestLocation) -> bool {
    matches!(
        location,
        RequestLocation::Body | RequestLocation::ChunkMetadata | RequestLocation::Trailer
    )
}

fn update_tail_buffer(tail: &mut Vec<u8>, data: &[u8], tail_size: usize) {
    if tail_size == 0 {
        tail.clear();
        return;
    }
    if data.len() >= tail_size {
        tail.clear();
        tail.extend_from_slice(&data[data.len() - tail_size..]);
        return;
    }
    tail.extend_from_slice(data);
    let overflow = tail.len().saturating_sub(tail_size);
    if overflow > 0 {
        tail.drain(..overflow);
    }
}

/// Consume chunked body bytes and return the position after the body when the
/// terminating zero chunk and trailers are complete.
fn consume_chunked_body(
    state: &mut ChunkedBodyState,
    data: &[u8],
) -> Result<Option<usize>, SecretViolationAction> {
    process_chunked_body(state, data, |_| Ok(()))
}

/// Process chunked body bytes and emit complete size/extension lines, decoded
/// payload slices, the terminating zero chunk, and complete trailer lines.
fn process_chunked_body<E>(
    state: &mut ChunkedBodyState,
    data: &[u8],
    mut on_event: E,
) -> Result<Option<usize>, SecretViolationAction>
where
    E: FnMut(ChunkedBodyEvent<'_>) -> Result<(), SecretViolationAction>,
{
    let mut cursor = 0;
    while cursor < data.len() {
        let phase = std::mem::replace(&mut state.phase, ChunkedPhase::SizeLine);
        match phase {
            ChunkedPhase::SizeLine => {
                let byte = data[cursor];
                state.line.push(byte);
                cursor += 1;
                if state.line.len() > MAX_HTTP_HEADER_BYTES {
                    return Err(SecretViolationAction::Block);
                }
                reject_ambiguous_chunk_line_byte(&state.line, byte)?;
                if state.line.ends_with(b"\r\n") {
                    let line = &state.line[..state.line.len() - 2];
                    if line.contains(&b'\r') || line.contains(&b'\n') {
                        return Err(SecretViolationAction::Block);
                    }
                    let size = parse_chunk_size(line)?;
                    // Emit the complete bounded line before clearing it so a
                    // placeholder split across network reads is still scanned
                    // without a cross-location sliding tail.
                    on_event(ChunkedBodyEvent::SizeLine(&state.line))?;
                    state.line.clear();
                    state.phase = if size == 0 {
                        on_event(ChunkedBodyEvent::ZeroChunk)?;
                        ChunkedPhase::TrailerLine
                    } else {
                        ChunkedPhase::Data { remaining: size }
                    };
                } else {
                    state.phase = ChunkedPhase::SizeLine;
                }
            }
            ChunkedPhase::Data { mut remaining } => {
                let take = remaining.min(data.len() - cursor);
                on_event(ChunkedBodyEvent::Payload(&data[cursor..cursor + take]))?;
                cursor += take;
                remaining -= take;
                if remaining == 0 {
                    state.phase = ChunkedPhase::DataCrlf { seen_cr: false };
                } else {
                    state.phase = ChunkedPhase::Data { remaining };
                }
            }
            ChunkedPhase::DataCrlf { mut seen_cr } => {
                if !seen_cr {
                    if data[cursor] != b'\r' {
                        return Err(SecretViolationAction::Block);
                    }
                    seen_cr = true;
                    cursor += 1;
                    state.phase = ChunkedPhase::DataCrlf { seen_cr };
                } else {
                    if data[cursor] != b'\n' {
                        return Err(SecretViolationAction::Block);
                    }
                    state.phase = ChunkedPhase::SizeLine;
                    cursor += 1;
                }
            }
            ChunkedPhase::TrailerLine => {
                let byte = data[cursor];
                state.line.push(byte);
                cursor += 1;
                if state.line.len() > MAX_HTTP_HEADER_BYTES {
                    return Err(SecretViolationAction::Block);
                }
                reject_ambiguous_chunk_line_byte(&state.line, byte)?;
                if state.line.ends_with(b"\r\n") {
                    let content = &state.line[..state.line.len() - 2];
                    if content.contains(&b'\r') || content.contains(&b'\n') {
                        return Err(SecretViolationAction::Block);
                    }
                    if !content.is_empty() {
                        let text = std::str::from_utf8(content)
                            .map_err(|_| SecretViolationAction::Block)?;
                        let Some((name, _)) = text.split_once(':') else {
                            return Err(SecretViolationAction::Block);
                        };
                        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
                            return Err(SecretViolationAction::Block);
                        }
                    }
                    let is_empty = state.line.len() == 2;
                    on_event(ChunkedBodyEvent::TrailerLine(&state.line))?;
                    state.line.clear();
                    if is_empty {
                        return Ok(Some(cursor));
                    }
                    state.phase = ChunkedPhase::TrailerLine;
                } else {
                    state.phase = ChunkedPhase::TrailerLine;
                }
            }
        }
    }

    Ok(None)
}

/// Reject a bare CR or LF in an incomplete chunk-size or trailer line as soon
/// as the next byte proves it is not part of a CRLF pair. A trailing CR is
/// still allowed because the next network read may complete it.
fn reject_ambiguous_chunk_line_byte(line: &[u8], byte: u8) -> Result<(), SecretViolationAction> {
    if byte == b'\n' {
        if !line.ends_with(b"\r\n") {
            return Err(SecretViolationAction::Block);
        }
    } else if line.len() >= 2 && line[line.len() - 2] == b'\r' {
        return Err(SecretViolationAction::Block);
    }
    Ok(())
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, SecretViolationAction> {
    let size = line
        .split(|byte| *byte == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    if size.is_empty() || !size.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SecretViolationAction::Block);
    }
    let size = std::str::from_utf8(size).map_err(|_| SecretViolationAction::Block)?;
    usize::from_str_radix(size, 16).map_err(|_| SecretViolationAction::Block)
}

/// Returns the stricter of two blocking actions, where
/// `BlockAndTerminate` > `BlockAndLog` > `Block`.
fn strictest_violation_report(
    current: Option<SecretViolationReport>,
    candidate: SecretViolationReport,
) -> SecretViolationReport {
    let Some(current) = current else {
        return candidate;
    };
    if candidate.action.priority() > current.action.priority() {
        candidate
    } else {
        current
    }
}

impl BlockingAction {
    fn priority(self) -> u8 {
        match self {
            Self::Block => 0,
            Self::BlockAndLog => 1,
            Self::BlockAndTerminate => 2,
        }
    }
}

impl SecretViolationReport {
    fn apply_request_summary(&mut self, summary: &RequestSummary) {
        if self.method.is_none() {
            self.method = summary.method.clone();
        }
        if self.path.is_none() {
            self.path = summary.path.clone();
        }
        if self.host.is_none() {
            self.host = summary.host.clone();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::secrets::hpack::tests::{PANICKING_BLOCKS, Rng, random_block};
    use crate::netstack::shared::{ResolvedHostnameFamily, SharedState};
    use crate::policy::NetworkPolicy;
    use crate::secrets::config::SecretSubstitution;
    use microsandbox_types::compat;
    use microsandbox_types::{NameSource, NetworkRefusal, SecretRefusalReason};

    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    #[test]
    fn legacy_header_scopes_merge_for_http1_and_http2() {
        for headers in [false, true] {
            for basic_auth in [false, true] {
                let mut wire = serde_json::json!({"on_violation":"block", "secrets":[{
                    "env_var":"KEY", "value":"real-secret", "placeholder":"$KEY",
                    "allowed_hosts":[{"exact":"api.example.com"}],
                    "injection":{"headers":headers,"basic_auth":basic_auth,"query_params":true},
                    "passthrough_hosts":[{"exact":"api.example.com"}],
                    "require_tls_identity":false
                }]});
                compat::v0_5_0::local::secrets::to_current(wire.as_object_mut().unwrap()).unwrap();
                let config: SecretsConfig = serde_json::from_value(wire).unwrap();
                let headers = headers || basic_auth;
                let basic = BASE64.encode("user:$KEY");
                let input = format!(
                    "GET /?key=$KEY HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Basic {basic}\r\nX-Key: $KEY\r\n\r\n"
                );
                for tls in [false, true] {
                    let mut handler = SecretsHandler::new(&config, "api.example.com", tls);
                    let output = handler.substitute(input.as_bytes()).unwrap();
                    let output = String::from_utf8(output.into_owned()).unwrap();
                    let expected_basic = BASE64.encode(if headers {
                        "user:real-secret"
                    } else {
                        "user:$KEY"
                    });
                    assert!(
                        output.contains(&format!("Authorization: Basic {expected_basic}")),
                        "{output}"
                    );
                    assert!(
                        output.contains(if headers {
                            "X-Key: real-secret"
                        } else {
                            "X-Key: $KEY"
                        }),
                        "{output}"
                    );
                    assert!(output.contains("/?key=real-secret"), "{output}");
                    let mut h2 = vec![
                        (b":path".to_vec(), b"/?key=$KEY".to_vec()),
                        (
                            b"authorization".to_vec(),
                            format!("Basic {basic}").into_bytes(),
                        ),
                        (b"x-key".to_vec(), b"$KEY".to_vec()),
                    ];
                    handler.substitute_http2_headers(&mut h2);
                    assert_eq!(h2[1].1, format!("Basic {expected_basic}").as_bytes());
                    assert_eq!(
                        h2[2].1,
                        if headers {
                            b"real-secret".as_slice()
                        } else {
                            b"$KEY".as_slice()
                        }
                    );
                }
                let mut denied = SecretsHandler::new(&config, "denied.example", true);
                assert!(denied.substitute(input.as_bytes()).is_err());
            }
        }
    }

    #[test]
    fn decoded_v06_policy_uses_current_disabled_body_enforcement() {
        let mut wire = serde_json::json!({"on_violation":"block", "secrets":[{
            "env_var":"KEY", "value":"real-secret", "placeholder":"$KEY",
            "allowed_hosts":[{"exact":"api.example.com"}],
            "injection":{"headers":true,"basic_auth":true,"query_params":false,"body":false},
            "require_tls_identity":false
        }]});
        compat::v0_5_0::local::secrets::to_current(wire.as_object_mut().unwrap()).unwrap();
        let config: SecretsConfig = serde_json::from_value(wire).unwrap();
        let request = b"POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\n$KEY";
        let mut handler = SecretsHandler::new(&config, "api.example.com", true);
        assert_eq!(handler.substitute(request).unwrap().as_ref(), request);
        let mut denied = SecretsHandler::new(&config, "denied.example", true);
        assert_eq!(
            denied.substitute(request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn global_passthrough_preserves_fallback_and_per_secret_overrides() {
        let input = b"GET / HTTP/1.1\r\nX-Key: $KEY\r\n\r\n";
        let mut secret = make_secret("$KEY", "real-secret", "allowed.example");
        secret.passthrough_hosts = vec![HostPattern::Exact("entry.example".into())];
        let mut config = make_config(vec![secret]);
        config.passthrough_hosts = Some(vec![HostPattern::Exact("global.example".into())]);
        config.violation_action = SecretViolationAction::BlockAndLog;
        for host in ["entry.example", "global.example"] {
            let mut handler = SecretsHandler::new(&config, host, true);
            assert_eq!(handler.substitute(input).unwrap().as_ref(), input);
        }
        let mut denied = SecretsHandler::new(&config, "denied.example", true);
        assert_eq!(
            denied.substitute(input).unwrap_err(),
            SecretViolationAction::BlockAndLog
        );
        config.secrets[0].passthrough_hosts.clear();
        config.secrets[0].violation_action = Some(SecretViolationAction::BlockAndTerminate);
        let mut overridden = SecretsHandler::new(&config, "global.example", true);
        assert_eq!(
            overridden.substitute(input).unwrap_err(),
            SecretViolationAction::BlockAndTerminate
        );
        // The global default also applies to a secret added later without an override.
        config.secrets[0].violation_action = None;
        let mut inherited = SecretsHandler::new(&config, "global.example", true);
        assert_eq!(inherited.substitute(input).unwrap().as_ref(), input);
    }

    fn make_config(secrets: Vec<SecretEntry>) -> SecretsConfig {
        SecretsConfig {
            passthrough_hosts: None,
            secrets,
            header_credentials: Vec::new(),
            violation_action: SecretViolationAction::Block,
        }
    }

    fn make_secret(placeholder: &str, value: &str, host: &str) -> SecretEntry {
        SecretEntry {
            env_var: "TEST_KEY".into(),
            value: zeroize::Zeroizing::new(value.into()),
            source: None,
            placeholder: placeholder.into(),
            allowed_hosts: vec![HostPattern::Exact(host.into())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        }
    }

    fn make_passthrough_secret(placeholder: &str, value: &str, host: &str) -> SecretEntry {
        let mut secret = make_secret(placeholder, value, host);
        secret.passthrough_hosts = vec![HostPattern::Exact(host.into())];
        secret
    }

    /// A File-backed secret entry: value is empty, source names `path`. Kept
    /// separate from [`make_secret`] rather than adding a source parameter
    /// there, since that helper has many existing non-File callers.
    fn make_file_secret(placeholder: &str, path: &std::path::Path, host: &str) -> SecretEntry {
        // Resolve the test root once: on macOS `tempdir()` is under `/var`,
        // which is a system symlink, and the reader rejects intermediate links.
        let path = path
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
            .zip(path.file_name())
            .map(|(parent, name)| parent.join(name))
            .unwrap_or_else(|| path.to_path_buf());
        SecretEntry {
            env_var: "TEST_FILE_KEY".into(),
            value: zeroize::Zeroizing::new(String::new()),
            source: Some(SecretSource::File { path }),
            placeholder: placeholder.into(),
            allowed_hosts: vec![HostPattern::Exact(host.into())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        }
    }

    #[test]
    fn file_backed_secret_substitutes_current_file_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "tok-AAA\n").unwrap();

        let config = make_config(vec![make_file_secret("$KEY", &path, "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "GET / HTTP/1.1\r\nAuthorization: Bearer tok-AAA\r\n\r\n"
        );
    }

    /// The file is re-read per connection (per `new_inner` invocation), so a
    /// host process rotating the file is picked up by the next connection
    /// without a sandbox restart — no control-socket call is involved.
    #[test]
    fn file_backed_secret_rotation_is_picked_up_by_the_next_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "tok-AAA\n").unwrap();

        let config = make_config(vec![make_file_secret("$KEY", &path, "api.openai.com")]);
        let mut first = SecretsHandler::new(&config, "api.openai.com", true);
        let output = first
            .substitute(b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n")
            .unwrap();
        assert!(
            String::from_utf8(output.into_owned())
                .unwrap()
                .contains("tok-AAA")
        );

        std::fs::write(&path, "tok-BBB\n").unwrap();

        let mut second = SecretsHandler::new(&config, "api.openai.com", true);
        let output = second
            .substitute(b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n")
            .unwrap();
        assert!(
            String::from_utf8(output.into_owned())
                .unwrap()
                .contains("tok-BBB")
        );
    }

    /// A File secret whose file cannot be read fails closed: the placeholder
    /// is blocked, never substituted (and never substituted as an empty
    /// string).
    #[test]
    fn file_backed_secret_missing_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist");

        let config = make_config(vec![make_file_secret("$KEY", &path, "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    /// Even a passthrough policy for the host does not forward a File
    /// secret's placeholder when the file failed to resolve: the operator
    /// wanted a live credential, not a dead placeholder leaked upstream. The
    /// failed resolution skips both passthrough `continue`s and forces an
    /// all-false substitution scope, so the configured violation action still
    /// applies.
    #[test]
    fn file_backed_secret_missing_file_blocks_even_under_passthrough() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist");

        let mut secret = make_file_secret("$KEY", &path, "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    /// The asymmetric boundary that separates the correct fail-closed
    /// translation from the naive port: identical configuration, differing
    /// only in whether the file is readable. Unreadable -> blocked even with
    /// a matching passthrough host; readable -> substituted.
    #[test]
    fn file_backed_secret_readability_decides_block_versus_substitution() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");

        let mut secret = make_file_secret("$KEY", &path, "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);
        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";

        // Unreadable file: blocked, never forwarded.
        let mut missing = SecretsHandler::new(&config, "api.openai.com", true);
        assert_eq!(
            missing.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );

        // Same config, readable file: substituted.
        std::fs::write(&path, "tok-AAA\n").unwrap();
        let mut readable = SecretsHandler::new(&config, "api.openai.com", true);
        let output = readable.substitute(input).unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "GET / HTTP/1.1\r\nAuthorization: Bearer tok-AAA\r\n\r\n"
        );
    }

    /// When a File secret's read fails but another rule makes the same
    /// placeholder eligible with a readable value, the readable secret wins
    /// (the de-dup pass in `new_inner` still drops the ineligible entry).
    #[test]
    fn readable_secret_wins_deduplication_over_failed_file_secret_with_same_placeholder() {
        let dir = tempfile::tempdir().unwrap();
        let missing_path = dir.path().join("does-not-exist");

        let mut failed_file = make_file_secret("$KEY", &missing_path, "unused.example.com");
        failed_file.allowed_hosts = vec![HostPattern::Wildcard("*.github.com".into())];
        let readable = make_secret("$KEY", "real-secret", "api.github.com");
        let config = make_config(vec![readable, failed_file]);
        let mut handler = SecretsHandler::new(&config, "api.github.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "GET / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\n\r\n"
        );
    }

    /// The durable config for a File secret persists only the path; the
    /// serialized bytes and the redacted `Debug` output never carry the
    /// (in this test, absent) credential material.
    #[test]
    fn file_backed_secret_config_persists_path_only_no_credential_bytes() {
        let path = std::path::Path::new("/run/creds/token");
        let entry = make_file_secret("$KEY", path, "api.openai.com");

        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("/run/creds/token"));
        assert!(json.contains("\"kind\":\"file\""));

        let debug = format!("{entry:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("tok-"));
    }

    fn cache_host(shared: &SharedState, host: &str, ip: Ipv4Addr) {
        shared.cache_resolved_hostname(
            host,
            ResolvedHostnameFamily::Ipv4,
            [IpAddr::V4(ip)],
            Duration::from_secs(60),
        );
    }

    fn basic_auth_only() -> SecretSubstitution {
        SecretSubstitution {
            headers: true,
            header_fields: Vec::new(),
            query: false,
            body: false,
        }
    }

    /// The guest destination every plain-HTTP policy handler fixture uses.
    fn policy_guest_dst() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 80)
    }

    /// A plain-HTTP policy handler over a recording sink, admitted at revision 3, so a test can
    /// assert exactly what a refused request authority or header limit records.
    fn recording_policy_handler(
        config: &SecretsConfig,
        host: &str,
    ) -> (
        SecretsHandler,
        Arc<crate::refusal::test_support::CollectingSink>,
    ) {
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        cache_host(&shared, "a.example", ip);
        cache_host(&shared, "b.example", ip);
        let guest_dst = policy_guest_dst();
        let policy = PolicySnapshot::new(Arc::new(NetworkPolicy::allow_all()), 3);
        let handler = SecretsHandler::new_plain_http_policy(
            config,
            host,
            guest_dst,
            policy.clone(),
            Arc::clone(&shared),
        )
        .with_refusal_reporting(shared, guest_dst, &policy);
        (handler, sink)
    }

    fn plain_http_policy_handler(config: &SecretsConfig) -> SecretsHandler {
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        let shared = Arc::new(SharedState::new(16));
        cache_host(&shared, "a.example", ip);
        cache_host(&shared, "b.example", ip);
        SecretsHandler::new_plain_http_policy(
            config,
            "a.example",
            SocketAddr::new(IpAddr::V4(ip), 80),
            PolicySnapshot::initial(Arc::new(NetworkPolicy::allow_all())),
            shared,
        )
    }

    /// `http-authority-mismatch`: the request names a host the connection's secret is not scoped
    /// to, so the record carries that offending authority.
    #[test]
    fn http_authority_mismatch_is_recorded_with_the_offending_authority() {
        let mut secret = make_secret("$KEY", "real-secret", "a.example");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let (mut handler, sink) = recording_policy_handler(&config, "a.example");

        let result = handler.substitute(b"GET / HTTP/1.1\r\nHost: b.example\r\n\r\n");

        assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
        assert_eq!(
            sink.take(),
            vec![NetworkRefusal {
                site: RefusalSite::HttpAuthorityMismatch,
                layer: RefusalLayer::Tenant,
                protocol: microsandbox_types::Protocol::Tcp,
                dst_ip: Some(policy_guest_dst().ip()),
                dst_port: Some(policy_guest_dst().port()),
                name: Some("b.example".to_owned()),
                name_source: NameSource::HttpHost,
                revision: 3,
                credential: None,
                location: None,
                reason: None,
            }]
        );
    }

    /// `http-authority`/`http-authority-mismatch` name evidence is normalized before it is
    /// recorded, and normalization never changes the decision.
    ///
    /// One case per rule in R3 and in the documented normalizer: an authority's hostname is what
    /// is recorded (userinfo and a numeric port removed, `http-host` source, ASCII-lowercased, no
    /// trailing dot), and an authority that is not a hostname — an IP literal, a non-numeric
    /// port, a path, a name past 253 bytes — is recorded as no evidence at all rather than
    /// truncated or passed through.
    #[test]
    fn request_authorities_are_normalized_or_reported_as_no_name_evidence() {
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(longest.len(), 253);
        let too_long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        ]
        .join(".");
        assert_eq!(too_long.len(), 254);

        let mut secret = make_secret("$KEY", "real-secret", "a.example");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);

        for (authority, expected) in [
            // The offending authority's hostname, not the userinfo or the port.
            ("user:pw@evil.test:443", Some("evil.test")),
            ("user@evil.test", Some("evil.test")),
            // Normalization: lowercase, no trailing dot, exactly as R3 defines it.
            ("Evil.Test.", Some("evil.test")),
            ("evil.test:0", Some("evil.test")),
            ("evil.test:65535", Some("evil.test")),
            // The longest name a record may carry.
            (longest.as_str(), Some(longest.as_str())),
            // Not a hostname: dropped rather than mangled into a different domain.
            ("evil.test:abc", None),
            ("evil.test:65536", None),
            ("evil.test/path", None),
            ("https://evil.test", None),
            ("203.0.113.10", None),
            ("203.0.113.10:443", None),
            ("[2001:db8::1]:443", None),
            ("2001:db8::1", None),
            ("evil..test", None),
            ("evil .test", None),
            (too_long.as_str(), None),
        ] {
            let (mut handler, sink) = recording_policy_handler(&config, "a.example");
            let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n");

            let result = handler.substitute(request.as_bytes());

            // Reporting never decides: the request is refused whatever the name looks like.
            assert_eq!(
                result.unwrap_err(),
                SecretViolationAction::Block,
                "{authority:?} must still be refused"
            );
            let recorded = sink.take();
            assert_eq!(recorded.len(), 1, "one record for {authority:?}");
            assert_eq!(recorded[0].site, RefusalSite::HttpAuthorityMismatch);
            assert_eq!(recorded[0].name.as_deref(), expected, "{authority:?}");
            assert_eq!(
                recorded[0].name_source,
                if expected.is_some() {
                    NameSource::HttpHost
                } else {
                    NameSource::Absent
                },
                "{authority:?}: a name is present if and only if its source is not `none`"
            );
        }
    }

    /// A control character in the authority is not a name either; whether the HTTP parser
    /// refuses the header block first, no record may carry a name built from the bytes.
    #[test]
    fn a_control_character_in_the_authority_is_never_a_name() {
        let mut secret = make_secret("$KEY", "real-secret", "a.example");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let (mut handler, sink) = recording_policy_handler(&config, "a.example");

        let request = "GET / HTTP/1.1\r\nHost: evil\u{1}test\r\n\r\n";
        assert_eq!(
            handler.substitute(request.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );
        for refusal in sink.take() {
            assert_eq!(
                (refusal.name, refusal.name_source),
                (None, NameSource::Absent),
                "a control character is not name evidence"
            );
        }
    }

    /// `http-authority-count`: a request with more than one `Host` is refused under that site, and
    /// the fallback name is the connection's own authority.
    #[test]
    fn http_authority_count_is_recorded_with_the_connection_name() {
        let config = make_config(Vec::new());
        let (mut handler, sink) = recording_policy_handler(&config, "a.example");

        let result =
            handler.substitute(b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n");

        assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].site, RefusalSite::HttpAuthorityCount);
        assert_eq!(recorded[0].name.as_deref(), Some("a.example"));
        assert_eq!(recorded[0].name_source, NameSource::HttpHost);
    }

    /// `http-authority-invalid`: an authority with no parseable hostname is refused under its own
    /// site and falls back to the connection name.
    #[test]
    fn http_authority_invalid_is_recorded_with_the_connection_name() {
        let config = make_config(Vec::new());
        let (mut handler, sink) = recording_policy_handler(&config, "a.example");

        let result = handler.substitute(b"GET / HTTP/1.1\r\nHost: \r\n\r\n");

        assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].site, RefusalSite::HttpAuthorityInvalid);
        assert_eq!(recorded[0].name.as_deref(), Some("a.example"));
    }

    /// `http-authority`: a request whose authority the network policy refuses is recorded with
    /// that authority as its name evidence.
    #[test]
    fn http_authority_denial_is_recorded_with_the_request_authority() {
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        cache_host(&shared, "a.example", ip);
        let guest_dst = policy_guest_dst();
        let policy = PolicySnapshot::new(Arc::new(NetworkPolicy::none()), 2);
        let mut handler = SecretsHandler::new_plain_http_policy(
            &make_config(Vec::new()),
            "a.example",
            guest_dst,
            policy.clone(),
            Arc::clone(&shared),
        )
        .with_refusal_reporting(shared, guest_dst, &policy);

        let result = handler.substitute(b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n");

        assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
        assert_eq!(
            sink.take(),
            vec![NetworkRefusal {
                site: RefusalSite::HttpAuthority,
                layer: RefusalLayer::Tenant,
                protocol: microsandbox_types::Protocol::Tcp,
                dst_ip: Some(guest_dst.ip()),
                dst_port: Some(guest_dst.port()),
                name: Some("blocked.example".to_owned()),
                name_source: NameSource::HttpHost,
                revision: 2,
                credential: None,
                location: None,
                reason: None,
            }]
        );
    }

    /// `http-header-limit`: the decoded-header limit is a policy refusal and is recorded; a
    /// header block that is merely malformed is refused without a record.
    #[test]
    fn http_header_limit_is_recorded_and_malformed_blocks_are_not() {
        let config = make_config(Vec::new());
        let (handler, sink) = recording_policy_handler(&config, "a.example");

        // One field past the decoded-field limit, encoded as never-indexed raw literals.
        let mut block = Vec::new();
        for _ in 0..=MAX_HTTP2_HEADER_FIELDS {
            block.extend_from_slice(&[0x10, 1, b'x', 0]);
        }
        let mut state = Http2State::default();
        assert!(matches!(
            state.decode_headers(&block),
            Err(HeaderDecodeError::Limit)
        ));
        let recorded = handler.refuse(RecordedBlock {
            site: RefusalSite::HttpHeaderLimit,
            authority: None,
        });
        assert_eq!(recorded, SecretViolationAction::Block);
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].site, RefusalSite::HttpHeaderLimit);
        assert_eq!(
            recorded[0].name.as_deref(),
            Some("a.example"),
            "the connection name is the fallback"
        );

        // A truncated block is malformed input, not a policy decision: nothing is recorded.
        assert!(matches!(
            state.decode_headers(&[0xff]),
            Err(HeaderDecodeError::Malformed)
        ));
        assert!(sink.take().is_empty());
    }

    /// `secret-violation`: every blocking action records, including the silent `Block`, and the
    /// record carries the request's `Host` rather than the connection name.
    #[test]
    fn secret_violation_is_recorded_for_every_blocking_action() {
        for action in [
            BlockingAction::Block,
            BlockingAction::BlockAndLog,
            BlockingAction::BlockAndTerminate,
        ] {
            // The secret keeps its TLS-only identity, so the placeholder cannot be substituted
            // over plain HTTP and is a violation even on the host it is scoped to.
            let secret = make_secret("$KEY", "real-secret", "a.example");
            let mut config = make_config(vec![secret]);
            config.violation_action = match action {
                BlockingAction::Block => SecretViolationAction::Block,
                BlockingAction::BlockAndLog => SecretViolationAction::BlockAndLog,
                BlockingAction::BlockAndTerminate => SecretViolationAction::BlockAndTerminate,
            };
            let (mut handler, sink) = recording_policy_handler(&config, "a.example");

            let result = handler.substitute(
                b"GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Bearer $KEY\r\n\r\n",
            );

            assert_eq!(result.unwrap_err(), config.violation_action);
            let recorded = sink.take();
            let violations: Vec<_> = recorded
                .iter()
                .filter(|record| record.site == RefusalSite::SecretViolation)
                .collect();
            assert_eq!(violations.len(), 1, "{action:?}: one record per violation");
            assert_eq!(violations[0].name.as_deref(), Some("a.example"));
            assert_eq!(violations[0].name_source, NameSource::HttpHost);
            // A TLS-only secret on its own host over plain HTTP: its identity is unverified here.
            assert_eq!(violations[0].credential.as_deref(), Some("TEST_KEY"));
            assert_eq!(violations[0].location, Some(PlaceholderLocation::Header));
            assert_eq!(
                violations[0].reason,
                Some(SecretRefusalReason::DestinationUnverified)
            );
            assert!(recorded.iter().all(|record| record.revision == 3));
        }
    }

    /// A `host-not-covered` cause, as the classification states it.
    fn host_not_covered(hosts: &[&str]) -> SecretDenialCause {
        let hosts: Vec<HostPattern> = hosts
            .iter()
            .map(|host| HostPattern::Exact((*host).to_owned()))
            .collect();

        SecretDenialCause::HostNotCovered {
            substituted_for: hosts.into(),
        }
    }

    /// The request every precedence row sends to the connection named `sni`.
    fn precedence_request(sni: &str) -> String {
        if sni.is_empty() {
            "GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n".to_owned()
        } else {
            format!("GET / HTTP/1.1\r\nHost: {sni}\r\nAuthorization: Bearer $KEY\r\n\r\n")
        }
    }

    /// Assert what a handler decided and why, as literals: eligibility, cause, and the refusal.
    fn assert_classified(
        mut handler: SecretsHandler,
        request: &str,
        (eligible, ineligible): (usize, usize),
        cause: SecretDenialCause,
    ) {
        assert_eq!(
            handler.eligible_for_substitution.len(),
            eligible,
            "eligible secrets"
        );
        assert_eq!(
            handler.ineligible_for_substitution.len(),
            ineligible,
            "ineligible secrets"
        );
        assert_eq!(handler.ineligible_for_substitution[0].cause, cause);
        assert_eq!(
            handler.substitute(request.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    /// Assert that the reported fix works: the handler substitutes instead of refusing.
    fn assert_substituted(handler: &mut SecretsHandler, request: &str, expected: &str) {
        let output = handler.substitute(request.as_bytes()).unwrap().into_owned();

        assert_eq!(String::from_utf8(output).unwrap(), expected);
    }

    /// The body of a 403 this module built, parsed.
    fn forbidden_body(response: &[u8]) -> serde_json::Value {
        let text = std::str::from_utf8(response).unwrap();
        let (_, body) = text.split_once("\r\n\r\n").unwrap();

        serde_json::from_str(body).unwrap()
    }

    /// Every reason a placeholder is refused for, with the eligibility it implies.
    ///
    /// Each `credential-unavailable` row also proves the R1 principle: restoring the file lets
    /// the request through. The rows run with the file still missing, then again once it is
    /// written, so a row's cause and its fix are asserted against the same configuration.
    #[test]
    fn ineligible_cause_follows_the_documented_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let pinned = pinned_shared("a.example", ip);
        let unpinned = SharedState::new(16);

        let readable = || make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let missing = || make_config(vec![make_file_secret("$KEY", &path, "a.example")]);

        // 1. Outside the secret's hosts.
        assert_classified(
            SecretsHandler::new(&readable(), "b.example", true),
            &precedence_request("b.example"),
            (0, 1),
            host_not_covered(&["a.example"]),
        );

        // 2. Outside the secret's hosts with the file read failed: the destination is the
        //    reported cause, because restoring the file would still refuse.
        assert_classified(
            SecretsHandler::new(&missing(), "b.example", true),
            &precedence_request("b.example"),
            (0, 1),
            host_not_covered(&["a.example"]),
        );

        // 3. Outside the secret's hosts with the file read failed and passthrough allowed:
        //    restoring the file forwards the placeholder, so the credential is the cause.
        let mut passthrough = make_file_secret("$KEY", &path, "a.example");
        passthrough.passthrough_hosts = vec![HostPattern::Exact("b.example".into())];
        assert_classified(
            SecretsHandler::new(&make_config(vec![passthrough]), "b.example", true),
            &precedence_request("b.example"),
            (0, 1),
            SecretDenialCause::CredentialUnavailable,
        );

        // 4. The secret's own host, plain connection, file read failed.
        assert_classified(
            SecretsHandler::new(&missing(), "a.example", true),
            &precedence_request("a.example"),
            (0, 1),
            SecretDenialCause::CredentialUnavailable,
        );

        // 5. The same on a DNS-pinned connection.
        assert_classified(
            SecretsHandler::new_tls_intercepted(&missing(), "a.example", ip, &pinned),
            &precedence_request("a.example"),
            (0, 1),
            SecretDenialCause::CredentialUnavailable,
        );

        // 6. The secret's own host, but the guest's IP is not bound to it.
        assert_classified(
            SecretsHandler::new_tls_intercepted(&readable(), "a.example", ip, &unpinned),
            &precedence_request("a.example"),
            (0, 1),
            SecretDenialCause::DestinationUnverified,
        );

        // 7. The same with the file read failed: the destination is still the reported cause.
        assert_classified(
            SecretsHandler::new_tls_intercepted(&missing(), "a.example", ip, &unpinned),
            &precedence_request("a.example"),
            (0, 1),
            SecretDenialCause::DestinationUnverified,
        );

        // 8. The same with passthrough allowed: restoring the file forwards the placeholder.
        let mut passthrough = make_file_secret("$KEY", &path, "a.example");
        passthrough.passthrough_hosts = vec![HostPattern::Any];
        assert_classified(
            SecretsHandler::new_tls_intercepted(
                &make_config(vec![passthrough]),
                "a.example",
                ip,
                &unpinned,
            ),
            &precedence_request("a.example"),
            (0, 1),
            SecretDenialCause::CredentialUnavailable,
        );

        // 9. A TLS-only secret on its own host over plain HTTP: eligible, then refused because
        //    the connection's identity cannot be verified.
        assert_classified(
            SecretsHandler::new_plain_http(&readable(), "a.example", ip, &pinned),
            &precedence_request("a.example"),
            (1, 1),
            SecretDenialCause::DestinationUnverified,
        );

        // 10. The same with the file read failed: restoring the file would not let the request
        //     through, so the credential is not the reported cause.
        assert_classified(
            SecretsHandler::new_plain_http(&missing(), "a.example", ip, &pinned),
            &precedence_request("a.example"),
            (0, 1),
            SecretDenialCause::DestinationUnverified,
        );

        // 11. No usable `Host`.
        assert_classified(
            SecretsHandler::new_plain_http_invalid_host(&readable()),
            &precedence_request(""),
            (0, 1),
            SecretDenialCause::DestinationUnverified,
        );

        // 12. No usable `Host`, with the file read failed.
        assert_classified(
            SecretsHandler::new_plain_http_invalid_host(&missing()),
            &precedence_request(""),
            (0, 1),
            SecretDenialCause::DestinationUnverified,
        );

        // 13. Proxy-owned CONNECT metadata.
        assert_classified(
            SecretsHandler::new_plain_http_untrusted_metadata(&readable()),
            &precedence_request(""),
            (0, 1),
            SecretDenialCause::DestinationUnverified,
        );

        // 14. Proxy-owned CONNECT metadata, file read failed, global passthrough allowed.
        let mut config = missing();
        config.passthrough_hosts = Some(vec![HostPattern::Any]);
        assert_classified(
            SecretsHandler::new_plain_http_untrusted_metadata(&config),
            &precedence_request(""),
            (0, 1),
            SecretDenialCause::CredentialUnavailable,
        );

        // Now restore every file-backed secret: each `credential-unavailable` row must let the
        // request through, and the `destination-unverified` row must still refuse.
        std::fs::write(&path, "tok-AAA\n").unwrap();

        // 3: the placeholder is forwarded unchanged, as passthrough configured.
        let mut forwarded = SecretsHandler::new(
            &make_config(vec![{
                let mut secret = make_file_secret("$KEY", &path, "a.example");
                secret.passthrough_hosts = vec![HostPattern::Exact("b.example".into())];
                secret
            }]),
            "b.example",
            true,
        );
        assert_substituted(
            &mut forwarded,
            &precedence_request("b.example"),
            &precedence_request("b.example"),
        );

        // 4 and 5: the real value is substituted.
        let restored = "GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Bearer tok-AAA\r\n\r\n";
        let mut plain = SecretsHandler::new(&missing(), "a.example", true);
        assert_substituted(&mut plain, &precedence_request("a.example"), restored);
        let mut intercepted =
            SecretsHandler::new_tls_intercepted(&missing(), "a.example", ip, &pinned);
        assert_substituted(&mut intercepted, &precedence_request("a.example"), restored);

        // 8 and 14: the placeholder is forwarded unchanged.
        let mut passthrough_any = SecretsHandler::new_tls_intercepted(
            &make_config(vec![{
                let mut secret = make_file_secret("$KEY", &path, "a.example");
                secret.passthrough_hosts = vec![HostPattern::Any];
                secret
            }]),
            "a.example",
            ip,
            &unpinned,
        );
        assert_substituted(
            &mut passthrough_any,
            &precedence_request("a.example"),
            &precedence_request("a.example"),
        );
        let mut config = missing();
        config.passthrough_hosts = Some(vec![HostPattern::Any]);
        let mut metadata = SecretsHandler::new_plain_http_untrusted_metadata(&config);
        assert_substituted(
            &mut metadata,
            &precedence_request(""),
            &precedence_request(""),
        );

        // 10: restoring the file is not the fix; the TLS identity is still missing.
        let mut tls_only = SecretsHandler::new_plain_http(&missing(), "a.example", ip, &pinned);
        assert_eq!(
            tls_only
                .substitute(precedence_request("a.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        assert_eq!(
            tls_only.ineligible_for_substitution[0].cause,
            SecretDenialCause::DestinationUnverified
        );
    }

    /// A file-backed secret whose real value cannot be read is stated as such, in the 403 and in
    /// the record; the same handler without a DNS pin names the destination instead.
    #[test]
    fn http1_violation_response_states_each_reason() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        let config = make_config(vec![make_file_secret("$KEY", &path, "a.example")]);
        let request = precedence_request("a.example");
        let guest_dst = SocketAddr::new(IpAddr::V4(ip), 443);
        let policy = PolicySnapshot::initial(Arc::new(NetworkPolicy::none()));

        // DNS-pinned to the secret's own host: only the credential is wrong.
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        cache_host(&shared, "a.example", ip);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "a.example", IpAddr::V4(ip), &shared)
                .with_refusal_reporting(Arc::clone(&shared), guest_dst, &policy);
        assert_eq!(
            handler.substitute(request.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(Some("Remedy."))
            .expect("the first HTTP/1 request is answerable");
        assert_eq!(
            forbidden_body(&response),
            serde_json::json!({
                "code": "secret_policy_denied",
                "domain": "a.example",
                "credential": "TEST_FILE_KEY",
                "location": "header",
                "reason": "credential-unavailable",
                "message": "Blocked: TEST_FILE_KEY was sent in a request header to a.example, but the sandbox could not read its real value. Remedy.",
            })
        );
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].credential.as_deref(), Some("TEST_FILE_KEY"));
        assert_eq!(recorded[0].location, Some(PlaceholderLocation::Header));
        assert_eq!(
            recorded[0].reason,
            Some(SecretRefusalReason::CredentialUnavailable)
        );

        // The same connection without the DNS pin: the destination is the problem.
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "a.example", IpAddr::V4(ip), &shared)
                .with_refusal_reporting(Arc::clone(&shared), guest_dst, &policy);
        assert_eq!(
            handler.substitute(request.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(Some("Remedy."))
            .expect("the first HTTP/1 request is answerable");
        assert_eq!(
            forbidden_body(&response),
            serde_json::json!({
                "code": "secret_policy_denied",
                "domain": "a.example",
                "credential": "TEST_FILE_KEY",
                "location": "header",
                "reason": "destination-unverified",
                "message": "Blocked: TEST_FILE_KEY was sent in a request header to a.example, whose identity could not be verified. Remedy.",
            })
        );
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(
            recorded[0].reason,
            Some(SecretRefusalReason::DestinationUnverified)
        );

        // No usable `Host`: `domain` is null and the sentence says `this host`.
        let mut handler =
            SecretsHandler::new_plain_http_invalid_host(&make_config(vec![make_secret(
                "$KEY",
                "real-secret",
                "a.example",
            )]));
        assert_eq!(
            handler
                .substitute(precedence_request("").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(Some("Remedy."))
            .expect("the first HTTP/1 request is answerable");
        assert_eq!(
            forbidden_body(&response),
            serde_json::json!({
                "code": "secret_policy_denied",
                "domain": serde_json::Value::Null,
                "credential": "TEST_KEY",
                "location": "header",
                "reason": "destination-unverified",
                "message": "Blocked: TEST_KEY was sent in a request header to this host, whose identity could not be verified. Remedy.",
            })
        );
    }

    /// R4's one guest-chosen text: a placeholder the guest sends as its `Host` is echoed as the
    /// destination, because `domain` already echoes that name. The secret's value is not echoed.
    #[test]
    fn a_placeholder_sent_as_host_is_echoed_as_the_destination() {
        let placeholder = "msb-test-placeholder";
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let config = make_config(vec![make_secret(placeholder, "real-secret", "a.example")]);
        let mut handler =
            SecretsHandler::new_plain_http(&config, placeholder, ip, &SharedState::new(16));
        let request = format!("GET / HTTP/1.1\r\nHost: {placeholder}\r\n\r\n");

        assert_eq!(
            handler.substitute(request.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        let body = forbidden_body(&response);

        assert_eq!(
            body,
            serde_json::json!({
                "code": "secret_policy_denied",
                "domain": placeholder,
                "credential": "TEST_KEY",
                "location": "header",
                "reason": "host-not-covered",
                "message": format!(
                    "Blocked: TEST_KEY was sent in a request header to {placeholder}; it is substituted only for a.example."
                ),
            })
        );
        assert!(!body.to_string().contains("real-secret"));
    }

    /// Several declarations of one placeholder are one credential to the reader: a declaration
    /// that does not cover the name takes the reason of one that does, and the hosts list is the
    /// union over every declaration.
    #[test]
    fn duplicate_declarations_read_as_one_credential() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let config = make_config(vec![
            make_secret("$KEY", "v1", "a.example"),
            make_secret("$KEY", "v2", "c.example"),
        ]);
        let union = host_not_covered(&["a.example", "c.example"]);

        // Neither declaration covers `b.example`, but the sentence names both hosts.
        let mut handler = SecretsHandler::new(&config, "b.example", true);
        assert_eq!(handler.eligible_for_substitution.len(), 0);
        assert_eq!(handler.ineligible_for_substitution.len(), 2);
        assert_eq!(handler.ineligible_for_substitution[0].cause, union);
        assert_eq!(handler.ineligible_for_substitution[1].cause, union);
        let SecretDenialCause::HostNotCovered {
            substituted_for: first,
        } = &handler.ineligible_for_substitution[0].cause
        else {
            unreachable!("the cause is host-not-covered");
        };
        let SecretDenialCause::HostNotCovered {
            substituted_for: second,
        } = &handler.ineligible_for_substitution[1].cause
        else {
            unreachable!("the cause is host-not-covered");
        };
        assert!(
            Arc::ptr_eq(first, second),
            "the union is built once per placeholder"
        );
        assert_eq!(
            handler
                .substitute(precedence_request("b.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        assert_eq!(
            forbidden_body(&response)["message"],
            "Blocked: TEST_KEY was sent in a request header to b.example; it is substituted only for a.example and c.example."
        );

        // `c.example` is covered by name but not bound to the guest's IP: the `a.example`
        // declaration defers to it, and the 403 states the destination.
        let unpinned = SharedState::new(16);
        let mut handler = SecretsHandler::new_tls_intercepted(&config, "c.example", ip, &unpinned);
        assert_eq!(handler.eligible_for_substitution.len(), 0);
        assert_eq!(handler.ineligible_for_substitution.len(), 2);
        assert_eq!(
            handler.ineligible_for_substitution[0].cause,
            SecretDenialCause::DestinationUnverified
        );
        assert_eq!(
            handler
                .substitute(precedence_request("c.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        assert_eq!(
            forbidden_body(&response)["reason"],
            "destination-unverified"
        );

        // A verified destination drops the refused duplicate, as before: one credential serves.
        let pinned = pinned_shared("c.example", ip);
        let mut handler = SecretsHandler::new_tls_intercepted(&config, "c.example", ip, &pinned);
        assert_eq!(handler.eligible_for_substitution.len(), 1);
        assert_eq!(handler.ineligible_for_substitution.len(), 0);
        let output = handler
            .substitute(precedence_request("c.example").as_bytes())
            .unwrap()
            .into_owned();
        assert!(String::from_utf8(output).unwrap().contains("Bearer v2"));
    }

    /// Each location a placeholder can be refused at states itself, and nothing a secret holds
    /// beyond its environment variable name reaches the guest.
    #[test]
    fn http1_violation_response_states_the_refused_placeholder() {
        let mut secret = make_secret("$P", "real-secret", "api.anthropic.com");
        secret.env_var = "MSB_AGENT_VM_ANTHROPIC_UNUSED".into();
        let config = make_config(vec![secret]);
        let basic = BASE64.encode("user:$P");

        for (request, location, phrase) in [
            (
                "GET / HTTP/1.1\r\nHost: api.deepseek.com\r\nAuthorization: Bearer $P\r\n\r\n"
                    .to_owned(),
                "header",
                "a request header",
            ),
            (
                "GET /v1?key=$P HTTP/1.1\r\nHost: api.deepseek.com\r\n\r\n".to_owned(),
                "query",
                "the query string",
            ),
            (
                "GET /$P HTTP/1.1\r\nHost: api.deepseek.com\r\n\r\n".to_owned(),
                "unknown",
                "the request line",
            ),
            (
                format!(
                    "GET / HTTP/1.1\r\nHost: api.deepseek.com\r\nAuthorization: Basic {basic}\r\n\r\n"
                ),
                "basic-auth",
                "a Basic auth header",
            ),
        ] {
            let mut handler = SecretsHandler::new(&config, "api.deepseek.com", true);

            assert_eq!(
                handler.substitute(request.as_bytes()).unwrap_err(),
                SecretViolationAction::Block,
                "{request:?}"
            );
            let response = handler
                .http1_violation_response(Some("Remedy."))
                .expect("the first HTTP/1 request is answerable");
            let body = forbidden_body(&response);

            assert_eq!(
                body,
                serde_json::json!({
                    "code": "secret_policy_denied",
                    "domain": "api.deepseek.com",
                    "credential": "MSB_AGENT_VM_ANTHROPIC_UNUSED",
                    "location": location,
                    "reason": "host-not-covered",
                    "message": format!(
                        "Blocked: MSB_AGENT_VM_ANTHROPIC_UNUSED was sent in {phrase} to api.deepseek.com; it is substituted only for api.anthropic.com. Remedy."
                    ),
                })
            );
            let text = body.to_string();
            assert!(!text.contains("real-secret"));
            assert!(!text.contains("$P"));
        }
    }

    /// A `HEAD` request is refused but never answered: no body may follow it (R5).
    #[test]
    fn head_violation_answers_no_403() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let mut handler = SecretsHandler::new(&config, "b.example", true);

        assert_eq!(
            handler
                .substitute(
                    b"HEAD / HTTP/1.1\r\nHost: b.example\r\nAuthorization: Bearer $KEY\r\n\r\n"
                )
                .unwrap_err(),
            SecretViolationAction::Block
        );
        assert!(handler.http1_violation_response(None).is_none());
    }

    /// A stream that is not HTTP is refused and recorded, and answers no 403 (R8).
    #[test]
    fn opaque_stream_violation_records_an_unknown_location() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let guest_dst = SocketAddr::new(ip, 25);
        let policy = PolicySnapshot::initial(Arc::new(NetworkPolicy::none()));
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        let mut handler = SecretsHandler::new_tls_intercepted(&config, "b.example", ip, &shared)
            .with_refusal_reporting(Arc::clone(&shared), guest_dst, &policy);

        assert_eq!(
            handler.substitute(b"EHLO $KEY\r\n").unwrap_err(),
            SecretViolationAction::Block
        );
        assert!(handler.http1_violation_response(None).is_none());

        let recorded = sink.take();
        let violations: Vec<_> = recorded
            .iter()
            .filter(|record| record.site == RefusalSite::SecretViolation)
            .collect();
        assert_eq!(violations.len(), 1, "{recorded:?}");
        assert_eq!(violations[0].credential.as_deref(), Some("TEST_KEY"));
        assert_eq!(violations[0].location, Some(PlaceholderLocation::Unknown));
        assert_eq!(
            violations[0].reason,
            Some(SecretRefusalReason::HostNotCovered)
        );
    }

    /// A refusal a 403 can state, over a recording sink, for one connection.
    fn recorded_handler(
        config: &SecretsConfig,
        sni: &str,
        ip: IpAddr,
        shared: &Arc<SharedState>,
    ) -> SecretsHandler {
        let guest_dst = SocketAddr::new(ip, 443);
        let policy = PolicySnapshot::initial(Arc::new(NetworkPolicy::none()));

        SecretsHandler::new_tls_intercepted(config, sni, ip, shared).with_refusal_reporting(
            Arc::clone(shared),
            guest_dst,
            &policy,
        )
    }

    /// M1/SN-1: a declaration that takes another declaration's reason takes its name too, so the
    /// message names the secret whose fix it reports.
    #[test]
    fn a_deferred_duplicate_names_the_credential_whose_fix_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut readable = make_secret("$KEY", "real-secret", "a.example");
        readable.env_var = "A_KEY".into();
        let mut missing = make_file_secret("$KEY", &path, "b.example");
        missing.env_var = "B_KEY".into();
        let config = make_config(vec![readable, missing]);
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        cache_host(&shared, "a.example", Ipv4Addr::new(203, 0, 113, 10));
        cache_host(&shared, "b.example", Ipv4Addr::new(203, 0, 113, 10));
        let mut handler = recorded_handler(&config, "b.example", ip, &shared);

        assert_eq!(
            handler
                .substitute(precedence_request("b.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        let body = forbidden_body(&response);

        // `A_KEY` is the readable one: naming it would send the reader to fix the wrong secret.
        assert_eq!(body["credential"], "B_KEY");
        assert_eq!(body["reason"], "credential-unavailable");
        assert_eq!(
            body["message"],
            "Blocked: B_KEY was sent in a request header to b.example, but the sandbox could not read its real value."
        );

        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].credential.as_deref(), Some("B_KEY"));
        assert_eq!(
            recorded[0].reason,
            Some(SecretRefusalReason::CredentialUnavailable)
        );
    }

    /// M2/SN-2: a connection with no usable destination name reports the destination, whichever
    /// handler was built for it and whatever the policy's domain rules.
    #[test]
    fn a_hostless_connection_reports_the_destination_whatever_the_handler() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let hostless = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let opaque = b"EHLO $KEY\r\n";

        // The two handlers a plain-HTTP connection with no `Host` gets without domain rules.
        for (handler, request) in [
            (
                SecretsHandler::new_plain_http_invalid_host(&config),
                hostless.as_slice(),
            ),
            (
                SecretsHandler::new_plain_http_untrusted_metadata(&config),
                hostless.as_slice(),
            ),
        ] {
            let mut handler = handler;
            assert_eq!(
                handler.substitute(request).unwrap_err(),
                SecretViolationAction::Block
            );
            assert_eq!(
                handler.ineligible_for_substitution[0].cause,
                SecretDenialCause::DestinationUnverified
            );
        }

        // The handler a connection with domain rules gets: the same empty name, and an opaque
        // stream, which is the only first flight that reaches it with no `Host`.
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        let policy = PolicySnapshot::initial(Arc::new(NetworkPolicy::none()));
        let mut handler = SecretsHandler::new_plain_http_policy(
            &config,
            "",
            policy_guest_dst(),
            policy.clone(),
            Arc::clone(&shared),
        )
        .with_refusal_reporting(Arc::clone(&shared), policy_guest_dst(), &policy);
        assert_eq!(
            handler.substitute(opaque).unwrap_err(),
            SecretViolationAction::Block
        );
        assert_eq!(
            handler.ineligible_for_substitution[0].cause,
            SecretDenialCause::DestinationUnverified
        );
        let recorded = sink.take();
        let violations: Vec<_> = recorded
            .iter()
            .filter(|record| record.site == RefusalSite::SecretViolation)
            .collect();
        assert_eq!(violations.len(), 1, "{recorded:?}");
        assert_eq!(
            violations[0].reason,
            Some(SecretRefusalReason::DestinationUnverified)
        );
        assert_eq!(violations[0].location, Some(PlaceholderLocation::Unknown));
    }

    /// L1/SN-3: a declaration that does not cover the name defers even when its own reason would
    /// have been `credential-unavailable` through a passthrough rule, because the covering
    /// declaration still refuses once that file is restored.
    #[test]
    fn a_non_covering_declaration_defers_whatever_its_own_reason() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut passing = make_file_secret("$KEY", &path, "a.example");
        passing.env_var = "A_KEY".into();
        passing.passthrough_hosts = vec![HostPattern::Exact("b.example".into())];
        let mut covering = make_secret("$KEY", "real-secret", "b.example");
        covering.env_var = "B_KEY".into();
        let config = make_config(vec![passing, covering]);
        let unpinned = SharedState::new(16);

        let mut handler = SecretsHandler::new_tls_intercepted(&config, "b.example", ip, &unpinned);
        assert_eq!(handler.ineligible_for_substitution.len(), 2);
        for ineligible in &handler.ineligible_for_substitution {
            // `A_KEY` alone would be `credential-unavailable` (it passes through this host), but
            // its file is not the fix: `B_KEY` still refuses.
            assert_eq!(ineligible.cause, SecretDenialCause::DestinationUnverified);
            assert_eq!(ineligible.env_var, "B_KEY");
        }
        assert_eq!(
            handler
                .substitute(precedence_request("b.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );

        std::fs::write(&path, "tok-AAA\n").unwrap();
        let mut restored = SecretsHandler::new_tls_intercepted(&config, "b.example", ip, &unpinned);
        assert_eq!(
            restored
                .substitute(precedence_request("b.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
    }

    /// The documented R1 corner, pinned as accepted: a covering declaration whose only fix is a
    /// passthrough rule lends `credential-unavailable` to a deferring declaration, and restoring
    /// that file does not make the request go through.
    #[test]
    fn the_passthrough_only_fix_documents_its_incompleteness() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut covering = make_file_secret("$KEY", &path, "c.example");
        covering.env_var = "C_KEY".into();
        covering.passthrough_hosts = vec![HostPattern::Any];
        let mut deferring = make_secret("$KEY", "real-secret", "d.example");
        deferring.env_var = "D_KEY".into();
        let config = make_config(vec![covering, deferring]);
        let unpinned = SharedState::new(16);
        let request = precedence_request("c.example");

        let mut handler = SecretsHandler::new_tls_intercepted(&config, "c.example", ip, &unpinned);
        for ineligible in &handler.ineligible_for_substitution {
            assert_eq!(ineligible.cause, SecretDenialCause::CredentialUnavailable);
            assert_eq!(ineligible.env_var, "C_KEY");
        }
        assert_eq!(
            handler.substitute(request.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );

        // The reported fix is incomplete: with the file restored, `C_KEY` forwards the
        // placeholder and `D_KEY` still refuses, now as `host-not-covered`.
        std::fs::write(&path, "tok-AAA\n").unwrap();
        let mut restored = SecretsHandler::new_tls_intercepted(&config, "c.example", ip, &unpinned);
        assert_eq!(restored.ineligible_for_substitution.len(), 1);
        assert_eq!(
            restored.ineligible_for_substitution[0].cause,
            SecretDenialCause::HostNotCovered {
                substituted_for: vec![
                    HostPattern::Exact("c.example".into()),
                    HostPattern::Exact("d.example".into()),
                ]
                .into(),
            }
        );
        assert_eq!(
            restored.substitute(request.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    /// R4/SN-6: a name that carries a configured placeholder is never stated, in the 403 or the
    /// record, and the sentence says "a credential" instead.
    #[test]
    fn a_credential_name_that_carries_a_placeholder_is_never_stated() {
        // The name is the placeholder itself.
        let mut named_by_placeholder = make_secret("$KEY", "real-secret", "a.example");
        named_by_placeholder.env_var = "$KEY".into();
        let config = make_config(vec![named_by_placeholder]);
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        let mut handler = recorded_handler(
            &config,
            "b.example",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            &shared,
        );
        assert_eq!(
            handler
                .substitute(precedence_request("b.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        let body = forbidden_body(&response);
        assert!(body.get("credential").is_none(), "{body}");
        assert_eq!(
            body["message"],
            "Blocked: a credential was sent in a request header to b.example; it is substituted only for a.example."
        );
        assert!(!String::from_utf8_lossy(&response).contains("$KEY"));
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].credential, None);
        assert!(
            !serde_json::to_string(&recorded[0])
                .unwrap()
                .contains("$KEY")
        );

        // Another declaration's placeholder in this name: the same rule.
        let mut carrying = make_secret("$KEY", "real-secret", "a.example");
        carrying.env_var = "MIXED_$OTHER".into();
        let mut other = make_secret("$OTHER", "other-secret", "b.example");
        other.env_var = "OTHER_KEY".into();
        let config = make_config(vec![carrying, other]);
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        let mut handler = recorded_handler(
            &config,
            "c.example",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            &shared,
        );
        assert_eq!(
            handler
                .substitute(precedence_request("c.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        let text = String::from_utf8_lossy(&response).into_owned();
        assert!(!text.contains("$KEY"), "{text}");
        assert!(!text.contains("$OTHER"), "{text}");
        assert_eq!(forbidden_body(&response)["message"], {
            "Blocked: a credential was sent in a request header to c.example; it is substituted only for a.example."
        });
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].credential, None);
    }

    /// L4/SN-4: repeats in the hosts list are removed ASCII case-insensitively and the first
    /// spelling is kept, so one host is named once.
    #[test]
    fn the_hosts_list_removes_case_only_repeats() {
        let repeated = make_config(vec![
            make_secret("$KEY", "v1", "API.example.com"),
            make_secret("$KEY", "v2", "api.example.com"),
        ]);
        let mut handler = SecretsHandler::new(&repeated, "b.example", true);
        assert_eq!(
            handler
                .substitute(precedence_request("b.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        assert_eq!(
            forbidden_body(&response)["message"],
            "Blocked: TEST_KEY was sent in a request header to b.example; it is substituted only for API.example.com."
        );
        let SecretDenialCause::HostNotCovered { substituted_for } =
            &handler.ineligible_for_substitution[0].cause
        else {
            unreachable!("the cause is host-not-covered");
        };
        assert_eq!(substituted_for.len(), 1);

        // Five distinct hosts, one of them spelled two ways: three are named, two are counted.
        let mut rest = make_secret("$KEY", "v3", "b.example");
        rest.allowed_hosts = vec![
            HostPattern::Exact("b.example".into()),
            HostPattern::Exact("c.example".into()),
            HostPattern::Exact("d.example".into()),
            HostPattern::Exact("e.example".into()),
        ];
        let counted = make_config(vec![
            make_secret("$KEY", "v1", "API.example.com"),
            make_secret("$KEY", "v2", "api.example.com"),
            rest,
        ]);
        let mut handler = SecretsHandler::new(&counted, "f.example", true);
        assert_eq!(
            handler
                .substitute(precedence_request("f.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        assert_eq!(
            forbidden_body(&response)["message"],
            "Blocked: TEST_KEY was sent in a request header to f.example; it is substituted only for API.example.com, b.example, c.example and 2 more."
        );
    }

    /// R8: an HTTP/2 refusal records the same three fields and answers no 403.
    #[test]
    fn an_http2_refusal_records_the_credential_location_and_reason() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        let policy = PolicySnapshot::initial(Arc::new(NetworkPolicy::none()));
        let mut handler = SecretsHandler::new(&config, "b.example", true).with_refusal_reporting(
            Arc::clone(&shared),
            policy_guest_dst(),
            &policy,
        );
        let request = h2_request(
            &[
                (&b":method"[..], &b"GET"[..]),
                (&b":scheme"[..], &b"https"[..]),
                (&b":path"[..], &b"/v1"[..]),
                (&b":authority"[..], &b"b.example"[..]),
                (&b"authorization"[..], &b"Bearer $KEY"[..]),
            ],
            false,
        );

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
        assert!(handler.http1_violation_response(None).is_none());

        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].credential.as_deref(), Some("TEST_KEY"));
        assert_eq!(recorded[0].location, Some(PlaceholderLocation::Header));
        assert_eq!(
            recorded[0].reason,
            Some(SecretRefusalReason::HostNotCovered)
        );
    }

    /// Every location a report can name reports itself: trailers and chunk metadata included.
    #[test]
    fn trailer_and_chunk_metadata_refusals_report_their_own_location() {
        let mut body_secret = make_secret("$KEY", "real-secret", "a.example");
        body_secret.substitution.body = true;
        let with_body = make_config(vec![body_secret]);
        let header_only = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);

        for (config, request, location) in [
            (
                &header_only,
                b"POST / HTTP/1.1\r\nHost: b.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Token: $KEY\r\n\r\n".as_slice(),
                PlaceholderLocation::Trailer,
            ),
            (
                &with_body,
                b"POST / HTTP/1.1\r\nHost: b.example\r\nTransfer-Encoding: chunked\r\n\r\n1;token=$KEY\r\nx\r\n0\r\n\r\n".as_slice(),
                PlaceholderLocation::ChunkMetadata,
            ),
        ] {
            let (shared, sink) = crate::refusal::test_support::recording_state(16);
            let policy = PolicySnapshot::initial(Arc::new(NetworkPolicy::none()));
            let mut handler = SecretsHandler::new(config, "b.example", true).with_refusal_reporting(
                Arc::clone(&shared),
                policy_guest_dst(),
                &policy,
            );

            assert_eq!(
                handler.substitute(request).unwrap_err(),
                SecretViolationAction::Block,
                "{location:?}"
            );
            let recorded = sink.take();
            assert_eq!(recorded.len(), 1, "{location:?}: {recorded:?}");
            assert_eq!(recorded[0].location, Some(location));
            assert_eq!(
                recorded[0].reason,
                Some(SecretRefusalReason::HostNotCovered)
            );
            assert_eq!(recorded[0].credential.as_deref(), Some("TEST_KEY"));
        }
    }

    /// AC7 at the reading side: a readable file-backed value never reaches the 403 or the record.
    #[test]
    fn a_read_file_value_never_appears_in_the_denial() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "tok-AAA\n").unwrap();
        let config = make_config(vec![make_file_secret("$KEY", &path, "a.example")]);
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        let policy = PolicySnapshot::initial(Arc::new(NetworkPolicy::none()));
        let mut handler = SecretsHandler::new(&config, "b.example", true).with_refusal_reporting(
            Arc::clone(&shared),
            policy_guest_dst(),
            &policy,
        );

        assert_eq!(
            handler
                .substitute(precedence_request("b.example").as_bytes())
                .unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_violation_response(None)
            .expect("the first HTTP/1 request is answerable");
        assert!(!String::from_utf8_lossy(&response).contains("tok-AAA"));
        assert_eq!(forbidden_body(&response)["credential"], "TEST_FILE_KEY");

        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert!(
            !serde_json::to_string(&recorded[0])
                .unwrap()
                .contains("tok-AAA")
        );
    }

    /// A placeholder in `Host` never becomes a record's `name`.
    ///
    /// The authority is checked before substitution, so the decision here is
    /// `http-authority-mismatch`: the `Host` is not the secret's proven host. What this pins is the
    /// name rule — the placeholder is guest-known text and a record's `name` is what an approval
    /// UI would render, so an authority that is not a hostname is reported as no evidence.
    #[test]
    fn a_placeholder_in_host_is_never_recorded_as_a_name() {
        let secret = make_secret("$KEY", "real-secret", "a.example");
        let config = make_config(vec![secret]);
        let (mut handler, sink) = recording_policy_handler(&config, "a.example");

        let result = handler.substitute(b"GET / HTTP/1.1\r\nHost: $KEY\r\n\r\n");

        assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "one refusal, one record: {recorded:?}");
        assert_eq!(recorded[0].site, RefusalSite::HttpAuthorityMismatch);
        assert_eq!(
            recorded[0].name, None,
            "a placeholder is not a hostname and must never be recorded as a name"
        );
        assert_eq!(recorded[0].name_source, NameSource::Absent);
    }

    /// An IP-literal `Host` is an address, not a name, so the refusal records no name evidence
    /// even though the authority is the thing that was refused.
    #[test]
    fn an_ip_literal_host_is_never_recorded_as_a_name() {
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        let (shared, sink) = crate::refusal::test_support::recording_state(16);
        cache_host(&shared, "a.example", ip);
        let guest_dst = policy_guest_dst();
        let policy = PolicySnapshot::initial(Arc::new(NetworkPolicy::none()));
        let mut handler = SecretsHandler::new_plain_http_policy(
            &make_config(Vec::new()),
            "a.example",
            guest_dst,
            policy.clone(),
            Arc::clone(&shared),
        )
        .with_refusal_reporting(shared, guest_dst, &policy);

        let result = handler.substitute(b"GET / HTTP/1.1\r\nHost: 203.0.113.10:8080\r\n\r\n");

        assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
        let recorded = sink.take();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].site, RefusalSite::HttpAuthority);
        assert_eq!(recorded[0].name, None, "an address is not a name");
        assert_eq!(recorded[0].name_source, NameSource::Absent);
    }

    #[test]
    fn plain_http_policy_keeps_secret_identity_across_allowed_host_switch() {
        let mut secret = make_secret("$KEY", "real-secret", "a.example");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let mut handler = plain_http_policy_handler(&config);
        let first = handler
            .substitute(b"GET /one HTTP/1.1\r\nHost: a.example\r\nAuth: $KEY\r\n\r\n")
            .unwrap();
        assert!(String::from_utf8_lossy(&first).contains("Auth: real-secret"));

        // Both hosts resolve to the same IP and are network-allowed, but only A
        // is permitted to receive this secret. The second request must not leak it.
        assert!(
            handler
                .substitute(b"GET\t/two HTTP/1.1\r\nHost: b.exam")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            handler
                .substitute(b"ple\r\nAuth: $KEY\r\n\r\n")
                .unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn plain_http_policy_keeps_passthrough_identity_across_host_switch() {
        let mut secret = make_secret("$KEY", "real-secret", "secret.example");
        secret.passthrough_hosts = vec![HostPattern::Exact("a.example".into())];
        let config = make_config(vec![secret]);
        let mut handler = plain_http_policy_handler(&config);
        let first = b"GET /one HTTP/1.1\r\nHost: a.example\r\nAuth: $KEY\r\n\r\n";
        assert_eq!(handler.substitute(first).unwrap().as_ref(), first);
        assert_eq!(
            handler
                .substitute(b"GET /two HTTP/1.1\r\nHost: b.example\r\nAuth: $KEY\r\n\r\n",)
                .unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn plain_http_policy_preserves_secret_free_host_switches() {
        let mut handler = plain_http_policy_handler(&SecretsConfig::default());
        let pipeline = b"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\nGET /two HTTP/1.1\r\nHost: b.example\r\n\r\n";
        assert_eq!(handler.substitute(pipeline).unwrap().as_ref(), pipeline);
    }

    #[test]
    fn plain_http_policy_preserves_host_agnostic_secret_switches() {
        let mut secret = make_secret("$KEY", "real-secret", "a.example");
        secret.allowed_hosts = vec![HostPattern::Any];
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let mut handler = plain_http_policy_handler(&config);
        let second = handler
            .substitute(b"GET / HTTP/1.1\r\nHost: b.example\r\nAuth: $KEY\r\n\r\n")
            .unwrap();
        assert!(String::from_utf8_lossy(&second).contains("Auth: real-secret"));
    }

    #[test]
    fn plain_http_policy_keeps_secret_identity_for_http2_authority() {
        let mut secret = make_secret("$KEY", "real-secret", "a.example");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let mut handler = plain_http_policy_handler(&config);
        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"http"),
                (b":authority", b"b.example"),
                (b":path", b"/"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );
        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    fn split_http_body(data: &[u8]) -> (&[u8], &[u8]) {
        let boundary = find_header_boundary(data).expect("HTTP header boundary");
        data.split_at(boundary)
    }

    fn decode_chunked_payload(data: &[u8]) -> (Vec<u8>, Vec<u8>, usize) {
        let mut cursor = 0;
        let mut decoded = Vec::new();
        let mut trailers = Vec::new();

        loop {
            let line_end = data[cursor..]
                .windows(2)
                .position(|window| window == b"\r\n")
                .map(|pos| cursor + pos)
                .expect("chunk size line");
            let size = parse_chunk_size(&data[cursor..line_end]).expect("valid chunk size");
            cursor = line_end + 2;

            if size == 0 {
                loop {
                    let trailer_end = data[cursor..]
                        .windows(2)
                        .position(|window| window == b"\r\n")
                        .map(|pos| cursor + pos + 2)
                        .expect("trailer line");
                    trailers.extend_from_slice(&data[cursor..trailer_end]);
                    let empty = trailer_end - cursor == 2;
                    cursor = trailer_end;
                    if empty {
                        return (decoded, trailers, cursor);
                    }
                }
            }

            decoded.extend_from_slice(&data[cursor..cursor + size]);
            cursor += size;
            assert_eq!(&data[cursor..cursor + 2], b"\r\n");
            cursor += 2;
        }
    }

    fn encode_h2_header_block(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut encoder = HpackEncoder::with_dynamic_size(4096);
        let mut block = Vec::new();
        for (name, value) in headers {
            encoder
                .encode(
                    (name.to_vec(), value.to_vec(), HpackEncoder::NEVER_INDEXED),
                    &mut block,
                )
                .unwrap();
        }
        block
    }

    fn h2_request(headers: &[(&[u8], &[u8])], end_stream: bool) -> Vec<u8> {
        let encoded = encode_h2_header_block(headers);
        let mut out = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut out, 0x4, 0, 0, &[]).unwrap();
        append_http2_header_frames(&mut out, 1, end_stream, &encoded).unwrap();
        out
    }

    fn h2_request_with_split_headers(headers: &[(&[u8], &[u8])], split_at: usize) -> Vec<u8> {
        let encoded = encode_h2_header_block(headers);
        let split_at = split_at.min(encoded.len());
        let mut out = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut out, 0x4, 0, 0, &[]).unwrap();
        append_http2_frame(&mut out, HTTP2_FRAME_HEADERS, 0, 1, &encoded[..split_at]).unwrap();
        append_http2_frame(
            &mut out,
            HTTP2_FRAME_CONTINUATION,
            HTTP2_FLAG_END_HEADERS | HTTP2_FLAG_END_STREAM,
            1,
            &encoded[split_at..],
        )
        .unwrap();
        out
    }

    fn h2_request_with_data(headers: &[(&[u8], &[u8])], data: &[u8]) -> Vec<u8> {
        let mut out = h2_request(headers, false);
        append_http2_frame(&mut out, HTTP2_FRAME_DATA, HTTP2_FLAG_END_STREAM, 1, data).unwrap();
        out
    }

    fn append_h2_headers(
        out: &mut Vec<u8>,
        stream_id: u32,
        headers: &[(&[u8], &[u8])],
        end_stream: bool,
    ) {
        let encoded = encode_h2_header_block(headers);
        append_http2_header_frames(out, stream_id, end_stream, &encoded).unwrap();
    }

    fn decode_first_h2_headers(data: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        assert!(data.starts_with(HTTP2_PREFACE));
        let mut cursor = HTTP2_PREFACE.len();
        let mut decoder = HpackDecoder::with_dynamic_size(4096);
        let mut header_block = Vec::new();
        let mut in_headers = false;

        while cursor + 9 <= data.len() {
            let len = http2_frame_payload_len(&data[cursor..cursor + 9]);
            let raw = &data[cursor..cursor + 9 + len];
            cursor += 9 + len;
            let frame = parse_http2_frame(raw).unwrap();
            match frame.kind {
                HTTP2_FRAME_HEADERS => {
                    header_block.extend_from_slice(
                        http2_headers_fragment(frame.flags, frame.payload).unwrap(),
                    );
                    if frame.flags & HTTP2_FLAG_END_HEADERS != 0 {
                        break;
                    }
                    in_headers = true;
                }
                HTTP2_FRAME_CONTINUATION if in_headers => {
                    header_block.extend_from_slice(frame.payload);
                    if frame.flags & HTTP2_FLAG_END_HEADERS != 0 {
                        break;
                    }
                }
                _ => {}
            }
        }

        let mut encoded = header_block;
        let mut headers = Vec::new();
        decoder.decode(&mut encoded, &mut headers).unwrap();
        headers
            .into_iter()
            .map(|(name, value, _flags)| (name, value))
            .collect()
    }

    fn h2_header_value(headers: &[(Vec<u8>, Vec<u8>)], name: &[u8]) -> String {
        let value = headers
            .iter()
            .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
            .expect("header present");
        String::from_utf8(value.to_vec()).unwrap()
    }

    /// One decoded HTTP/2 header field, keeping the HPACK decoder flags.
    type HeaderField = (Vec<u8>, Vec<u8>, u8);

    /// One decoded HTTP/2 header block, keeping per-field decoder flags.
    type HeaderBlock = Vec<HeaderField>;

    /// Like [`decode_first_h2_headers`], but retaining each field's decoder
    /// flags so a test can assert the never-indexed representation.
    fn decode_first_h2_headers_with_flags(data: &[u8]) -> HeaderBlock {
        assert!(data.starts_with(HTTP2_PREFACE));
        let mut cursor = HTTP2_PREFACE.len();
        let mut decoder = HpackDecoder::with_dynamic_size(4096);
        let mut header_block = Vec::new();
        let mut in_headers = false;

        while cursor + 9 <= data.len() {
            let len = http2_frame_payload_len(&data[cursor..cursor + 9]);
            let raw = &data[cursor..cursor + 9 + len];
            cursor += 9 + len;
            let frame = parse_http2_frame(raw).unwrap();
            match frame.kind {
                HTTP2_FRAME_HEADERS => {
                    header_block.extend_from_slice(
                        http2_headers_fragment(frame.flags, frame.payload).unwrap(),
                    );
                    if frame.flags & HTTP2_FLAG_END_HEADERS != 0 {
                        break;
                    }
                    in_headers = true;
                }
                HTTP2_FRAME_CONTINUATION if in_headers => {
                    header_block.extend_from_slice(frame.payload);
                    if frame.flags & HTTP2_FLAG_END_HEADERS != 0 {
                        break;
                    }
                }
                _ => {}
            }
        }

        let mut encoded = header_block;
        let mut headers = Vec::new();
        decoder.decode(&mut encoded, &mut headers).unwrap();
        headers
    }

    /// Decode every HTTP/2 header block in `data` (dropping the flags).
    fn decode_h2_header_blocks(data: &[u8]) -> Vec<Vec<(Vec<u8>, Vec<u8>)>> {
        decode_h2_header_blocks_with_flags(data)
            .into_iter()
            .map(|block| {
                block
                    .into_iter()
                    .map(|(name, value, _flags)| (name, value))
                    .collect()
            })
            .collect()
    }

    /// Decode every HTTP/2 header block, **keeping** the HPACK decoder flags so
    /// tests can assert the never-indexed representation of the injected field.
    fn decode_h2_header_blocks_with_flags(data: &[u8]) -> Vec<HeaderBlock> {
        assert!(data.starts_with(HTTP2_PREFACE));
        let mut cursor = HTTP2_PREFACE.len();
        let mut decoder = HpackDecoder::with_dynamic_size(4096);
        let mut blocks = Vec::new();
        let mut header_block: Option<Vec<u8>> = None;

        while cursor + 9 <= data.len() {
            let len = http2_frame_payload_len(&data[cursor..cursor + 9]);
            let raw = &data[cursor..cursor + 9 + len];
            cursor += 9 + len;
            let frame = parse_http2_frame(raw).unwrap();
            match frame.kind {
                HTTP2_FRAME_HEADERS => {
                    header_block = Some(
                        http2_headers_fragment(frame.flags, frame.payload)
                            .unwrap()
                            .to_vec(),
                    );
                    if frame.flags & HTTP2_FLAG_END_HEADERS != 0 {
                        let encoded = header_block.take().unwrap();
                        blocks.push(decode_h2_block(&mut decoder, encoded));
                    }
                }
                HTTP2_FRAME_CONTINUATION => {
                    let block = header_block.as_mut().expect("CONTINUATION without HEADERS");
                    block.extend_from_slice(frame.payload);
                    if frame.flags & HTTP2_FLAG_END_HEADERS != 0 {
                        let encoded = header_block.take().unwrap();
                        blocks.push(decode_h2_block(&mut decoder, encoded));
                    }
                }
                _ => {}
            }
        }
        assert!(header_block.is_none(), "unterminated header block");
        blocks
    }

    fn decode_h2_block(decoder: &mut HpackDecoder, mut encoded: Vec<u8>) -> HeaderBlock {
        let mut headers = Vec::new();
        decoder.decode(&mut encoded, &mut headers).unwrap();
        headers
    }

    /// The HPACK decoder flags carried on the named field (assumes it exists).
    fn h2_header_flags(headers: &[HeaderField], name: &[u8]) -> u8 {
        headers
            .iter()
            .find(|(header_name, _, _)| header_name.eq_ignore_ascii_case(name))
            .map(|(_, _, flags)| *flags)
            .expect("header present")
    }

    /// Assert the named field was emitted with the never-indexed representation:
    /// its value cannot have entered the HPACK dynamic table. Loading the
    /// assertion on the decoder flag (rather than only the decoded value) is
    /// what makes it fail if `encode_headers` ever regresses from
    /// `NEVER_INDEXED` to an indexed encoder.
    fn assert_field_never_indexed(headers: &[HeaderField], name: &[u8]) {
        let flags = h2_header_flags(headers, name);
        assert_eq!(
            flags & HpackDecoder::NEVER_INDEXED,
            HpackDecoder::NEVER_INDEXED,
            "{name:?} must use the never-indexed representation (flags {flags:#04x})"
        );
        assert_eq!(
            flags & HpackDecoder::WITH_INDEXING,
            0,
            "{name:?} must not be incrementally indexed (flags {flags:#04x})"
        );
    }

    fn credential_field_count(headers: &[(Vec<u8>, Vec<u8>)]) -> usize {
        headers
            .iter()
            .filter(|(name, _)| name == b"x-api-key")
            .count()
    }

    //----------------------------------------------------------------------------------------------
    // Header credentials
    //----------------------------------------------------------------------------------------------

    fn resolved_credential(value: &str) -> ResolvedHeaderCredential {
        resolved_credential_for("api.example.com", 443, "x-api-key", value)
    }

    fn resolved_credential_for(
        host: &str,
        port: u16,
        header: &str,
        value: &str,
    ) -> ResolvedHeaderCredential {
        ResolvedHeaderCredential::from_definition(
            &microsandbox_types::DurableHeaderCredential {
                id: "test".into(),
                reference: "test-ref".into(),
                origin: microsandbox_types::HttpsOrigin {
                    host: host.into(),
                    port,
                },
                header: header.into(),
                format: "%s".into(),
            },
            zeroize::Zeroizing::new(value.into()),
        )
    }

    fn creds_only_config() -> SecretsConfig {
        SecretsConfig {
            secrets: Vec::new(),
            header_credentials: Vec::new(),
            passthrough_hosts: None,
            violation_action: SecretViolationAction::Block,
        }
    }

    /// Shared state with a live DNS-cache binding from `ip` to `host`.
    fn pinned_shared(host: &str, ip: IpAddr) -> SharedState {
        let shared = SharedState::new(16);
        let family = match ip {
            IpAddr::V4(_) => ResolvedHostnameFamily::Ipv4,
            IpAddr::V6(_) => ResolvedHostnameFamily::Ipv6,
        };
        shared.cache_resolved_hostname(host, family, [ip], Duration::from_secs(300));
        shared
    }

    fn creds_handler_on(
        shared: &SharedState,
        sni: &str,
        credentials: Vec<ResolvedHeaderCredential>,
        dst: SocketAddr,
    ) -> SecretsHandler {
        let config = creds_only_config();
        SecretsHandler::new_tls_intercepted(&config, sni, dst.ip(), shared)
            .with_header_credentials(credentials)
            .with_guest_dst(dst)
    }

    fn creds_handler(credentials: Vec<ResolvedHeaderCredential>, dst_port: u16) -> SecretsHandler {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let shared = pinned_shared("api.example.com", ip);
        creds_handler_on(
            &shared,
            "api.example.com",
            credentials,
            SocketAddr::from(([203, 0, 113, 9], dst_port)),
        )
    }

    #[test]
    fn header_credential_sets_absent_field_with_no_secret_entry() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let output = handler.substitute(input).unwrap().into_owned();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\nx-api-key: sk-secret\r\n\r\n"
        );
    }

    #[test]
    fn header_credential_replaces_existing_field_case_insensitively() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\nX-API-Key: guest-value\r\n\r\n";
        let output = handler.substitute(input).unwrap().into_owned();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text.matches("x-api-key:").count(), 1);
        assert!(!text.contains("guest-value"));
        assert!(text.ends_with("x-api-key: sk-secret\r\n\r\n"));
    }

    #[test]
    fn header_credential_preserves_other_headers_and_body() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let input = b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\nX-Trace: abc\r\n\r\nhello";
        let output = handler.substitute(input).unwrap().into_owned();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Content-Length: 5\r\n"), "{text}");
        assert!(text.contains("X-Trace: abc\r\n"), "{text}");
        assert!(
            text.ends_with("\r\nx-api-key: sk-secret\r\n\r\nhello"),
            "{text}"
        );
    }

    #[test]
    fn header_credential_not_injected_for_wrong_guest_port() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 8443);
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(output.as_ref(), input);
    }

    #[test]
    fn header_credential_blocks_connection_token_naming_the_field() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: x-api-key\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn header_credential_blocks_duplicate_content_length() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let input = b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn header_credential_unsafe_value_blocks() {
        let mut handler = creds_handler(vec![resolved_credential("bad\r\nvalue")], 443);
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn header_credential_http2_sets_field_on_initial_stream() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let shared = pinned_shared("api.example.com", ip);
        let mut handler = creds_handler_on(
            &shared,
            "api.example.com",
            vec![resolved_credential("sk-secret")],
            SocketAddr::from(([203, 0, 113, 9], 443)),
        );

        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
            ],
            true,
        );
        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(h2_header_value(&headers, b"x-api-key"), "sk-secret");
        assert_field_never_indexed(&decode_first_h2_headers_with_flags(&output), b"x-api-key");
    }

    #[test]
    fn header_credential_http2_http_scheme_is_not_injected() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let shared = pinned_shared("api.example.com", ip);
        let mut handler = creds_handler_on(
            &shared,
            "api.example.com",
            vec![resolved_credential("sk-secret")],
            SocketAddr::from(([203, 0, 113, 9], 443)),
        );

        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"http"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
            ],
            true,
        );
        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert!(
            !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(b"x-api-key")),
            "credential must not be injected for a non-https :scheme"
        );
    }

    /// Mutation note: deleting the `credential_identity_allows` conjunct from
    /// `credential_authorized` makes this test inject and fail.
    #[test]
    fn header_credential_direct_tls_requires_a_dns_pin() {
        let shared = SharedState::new(16);
        let mut handler = creds_handler_on(
            &shared,
            "api.example.com",
            vec![resolved_credential("sk-secret")],
            SocketAddr::from(([203, 0, 113, 9], 443)),
        );
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(output.as_ref(), input);
    }

    #[test]
    fn header_credential_dns_pin_to_another_ip_is_not_injected() {
        let pinned_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let other_ip = Ipv4Addr::new(203, 0, 113, 10);
        let shared = pinned_shared("api.example.com", pinned_ip);
        let mut handler = creds_handler_on(
            &shared,
            "api.example.com",
            vec![resolved_credential("sk-secret")],
            SocketAddr::from((other_ip, 443)),
        );
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(output.as_ref(), input);
    }

    #[test]
    fn header_credential_dns_pin_to_another_host_is_not_injected() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let shared = pinned_shared("other.example.com", ip);
        let mut handler = creds_handler_on(
            &shared,
            "api.example.com",
            vec![resolved_credential("sk-secret")],
            SocketAddr::from(([203, 0, 113, 9], 443)),
        );
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(output.as_ref(), input);
    }

    #[test]
    fn header_credential_stale_dns_pin_is_not_injected() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let shared = SharedState::new(16);
        shared.cache_resolved_hostname(
            "api.example.com",
            ResolvedHostnameFamily::Ipv4,
            [ip],
            Duration::ZERO,
        );
        let mut handler = creds_handler_on(
            &shared,
            "api.example.com",
            vec![resolved_credential("sk-secret")],
            SocketAddr::from(([203, 0, 113, 9], 443)),
        );
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(output.as_ref(), input);
    }

    /// A CONNECT authority without a DNS pin must not receive an origin-scoped
    /// header credential, even when the TLS identity carries that authority.
    #[test]
    fn header_credential_connect_authority_requires_a_dns_pin() {
        let config = creds_only_config();
        let mut handler =
            SecretsHandler::new_tls_intercepted_via_connect(&config, "api.example.com")
                .with_header_credentials(vec![resolved_credential("sk-secret")])
                .with_guest_dst(SocketAddr::from(([203, 0, 113, 9], 443)));
        let input = b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(output.as_ref(), input);
    }

    #[test]
    fn header_credential_http2_direct_tls_requires_a_dns_pin() {
        let shared = SharedState::new(16);
        let mut handler = creds_handler_on(
            &shared,
            "api.example.com",
            vec![resolved_credential("sk-secret")],
            SocketAddr::from(([203, 0, 113, 9], 443)),
        );
        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
            ],
            true,
        );
        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert!(
            !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(b"x-api-key")),
            "no DNS pin must mean no injection"
        );
    }

    #[test]
    fn header_credential_http2_blocks_ambiguous_pseudoheaders() {
        let cases: &[&[(&[u8], &[u8])]] = &[
            &[
                (b":method", b"GET"),
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b":path", b"/other"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b"x-trace", b"1"),
                (b":path", b"/"),
            ],
            &[
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
            ],
            &[
                (b":method", b"GET"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b":bogus", b"x"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b"X-Trace", b"1"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b""),
            ],
        ];

        for case in cases {
            let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
            let request = h2_request(case, true);
            assert_eq!(
                handler.substitute(&request).unwrap_err(),
                SecretViolationAction::Block,
                "ambiguous pseudoheaders must block: {case:?}"
            );
        }
    }

    #[test]
    fn header_credential_http2_blocks_connection_token_naming_the_field() {
        let cases: &[&[(&[u8], &[u8])]] = &[
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b"connection", b"x-api-key"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b"connection", b"keep-alive, x-api-key"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b"connection", b"X-API-Key"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b"connection", b"keep-alive"),
                (b"connection", b"x-api-key"),
            ],
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b"connection", b"x-api-key,"),
            ],
        ];

        for case in cases {
            let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
            let request = h2_request(case, true);
            assert_eq!(
                handler.substitute(&request).unwrap_err(),
                SecretViolationAction::Block,
                "a Connection token naming the credential field must block: {case:?}"
            );
        }
    }

    #[test]
    fn header_credential_http2_permits_an_unrelated_connection_token() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/"),
                (b"connection", b"keep-alive"),
            ],
            true,
        );
        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(h2_header_value(&headers, b"x-api-key"), "sk-secret");
        assert_eq!(h2_header_value(&headers, b"connection"), "keep-alive");
    }

    #[test]
    fn header_credential_http2_connect_is_forwarded_uninjected() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let request = h2_request(
            &[
                (b":method", b"CONNECT"),
                (b":authority", b"api.example.com:443"),
            ],
            true,
        );
        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(credential_field_count(&headers), 0);
    }

    #[test]
    fn header_credential_http2_decides_per_stream() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let mut request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/authorized"),
            ],
            false,
        );
        append_h2_headers(
            &mut request,
            3,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com:8443"),
                (b":path", b"/other"),
            ],
            true,
        );

        let output = handler.substitute(&request).unwrap().into_owned();
        let blocks = decode_h2_header_blocks(&output);
        assert_eq!(blocks.len(), 2);
        assert_eq!(h2_header_value(&blocks[0], b"x-api-key"), "sk-secret");
        assert_eq!(credential_field_count(&blocks[1]), 0);
        let flagged = decode_h2_header_blocks_with_flags(&output);
        assert_field_never_indexed(&flagged[0], b"x-api-key");
    }

    #[test]
    fn header_credential_http2_never_modifies_a_trailer_block() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let mut request = h2_request(
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/upload"),
            ],
            false,
        );
        append_h2_headers(&mut request, 1, &[(b"x-api-key", b"guest-value")], true);

        let output = handler.substitute(&request).unwrap().into_owned();
        let blocks = decode_h2_header_blocks(&output);
        assert_eq!(blocks.len(), 2);
        assert_eq!(h2_header_value(&blocks[0], b"x-api-key"), "sk-secret");
        assert_eq!(h2_header_value(&blocks[1], b"x-api-key"), "guest-value");
        assert!(!h2_header_value(&blocks[1], b"x-api-key").contains("sk-secret"));
    }

    #[test]
    fn header_credential_http2_continuation_fragmented_block_is_injected() {
        let encoded_headers: &[(&[u8], &[u8])] = &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/split"),
        ];
        let request = h2_request_with_split_headers(encoded_headers, 7);
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(h2_header_value(&headers, b"x-api-key"), "sk-secret");
        assert_eq!(h2_header_value(&headers, b":path"), "/split");
        assert_field_never_indexed(&decode_first_h2_headers_with_flags(&output), b"x-api-key");
    }

    fn padded_head(prefix: &str, pad: usize) -> Vec<u8> {
        let mut head = prefix.as_bytes().to_vec();
        head.extend_from_slice(b"X-Pad: ");
        head.extend(std::iter::repeat_n(b'a', pad));
        head.extend_from_slice(b"\r\n\r\n");
        head
    }

    #[test]
    fn header_credential_http1_blocks_when_inserted_head_exceeds_limit() {
        let prefix = "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n";
        let overhead = prefix.len() + b"X-Pad: ".len() + 4 + 22;
        let pad = MAX_HTTP_HEADER_BYTES - overhead + 1;
        let input = padded_head(prefix, pad);
        assert!(input.len() <= MAX_HTTP_HEADER_BYTES);

        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        assert_eq!(
            handler.substitute(&input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn header_credential_http1_allows_head_just_under_limit() {
        let prefix = "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n";
        let overhead = prefix.len() + b"X-Pad: ".len() + 4 + 22;
        let pad = MAX_HTTP_HEADER_BYTES - overhead;
        let input = padded_head(prefix, pad);

        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let output = handler.substitute(&input).unwrap().into_owned();
        assert!(output.len() <= MAX_HTTP_HEADER_BYTES);
        assert!(output.ends_with(b"x-api-key: sk-secret\r\n\r\n"));
    }

    fn credential_bearing_config_with_header_secret() -> (SecretsConfig, IpAddr, SharedState) {
        let mut secret = make_secret("$KEY", "real-secret", "api.example.com");
        secret.substitution = SecretSubstitution {
            headers: true,
            header_fields: Vec::new(),
            query: false,
            body: false,
        };
        let config = make_config(vec![secret]);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let shared = pinned_shared("api.example.com", ip);
        (config, ip, shared)
    }

    /// #1664 in the presence of the fork's feature: an allowed placeholder in a
    /// header must be substituted and the credential set, not blocked, even
    /// though the body location is not a substitution target.
    #[test]
    fn credential_does_not_regress_allowed_header_substitution() {
        let (config, ip, shared) = credential_bearing_config_with_header_secret();
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.example.com", ip, &shared)
                .with_header_credentials(vec![resolved_credential("sk-secret")])
                .with_guest_dst(SocketAddr::from(([203, 0, 113, 9], 443)));
        let input =
            b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap().into_owned();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer real-secret\r\nx-api-key: sk-secret\r\n\r\n"
        );
    }

    /// #836 in the presence of the fork's feature: a `P`-prefixed fragment
    /// split across two `substitute` calls must not stall, and the credential
    /// is still set on the assembled request.
    #[test]
    fn credential_bearing_connection_does_not_stall_on_a_p_fragment() {
        let (config, ip, shared) = credential_bearing_config_with_header_secret();
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.example.com", ip, &shared)
                .with_header_credentials(vec![resolved_credential("sk-secret")])
                .with_guest_dst(SocketAddr::from(([203, 0, 113, 9], 443)));

        assert_eq!(handler.substitute(b"P").unwrap().as_ref(), b"");
        let output = handler
            .substitute(
                b"OST /v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
            )
            .unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer real-secret\r\nx-api-key: sk-secret\r\n\r\n"
        );
    }

    /// The strongest single check that the feature is inert when unauthorized:
    /// a corpus through a zero-credential handler and through one whose only
    /// credential targets a *different* origin must be byte-identical.
    #[test]
    fn header_credential_differential_is_byte_identical_when_unauthorized() {
        let (config, ip, shared) = credential_bearing_config_with_header_secret();
        let dst = SocketAddr::from(([203, 0, 113, 9], 443));
        let corpus: &[&[u8]] = &[
            b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
            b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
            b"GET /v1?q=abc HTTP/1.1\r\nHost: api.example.com\r\nX-Trace: abc\r\n\r\n",
            b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 3\r\n\r\nabc",
        ];
        for input in corpus {
            // Both handlers share the same secret config; they differ only in
            // the credential list (none vs. one for a non-matching origin).
            let mut zero =
                SecretsHandler::new_tls_intercepted(&config, "api.example.com", ip, &shared)
                    .with_guest_dst(dst);
            let mut unmatched =
                SecretsHandler::new_tls_intercepted(&config, "api.example.com", ip, &shared)
                    .with_header_credentials(vec![resolved_credential_for(
                        "other.example.com",
                        443,
                        "x-api-key",
                        "sk-secret",
                    )])
                    .with_guest_dst(dst);
            let a = zero.substitute(input).unwrap().into_owned();
            let b = unmatched.substitute(input).unwrap().into_owned();
            assert_eq!(
                a, b,
                "unauthorized credential changed the bytes for {input:?}"
            );
        }
    }

    /// Every body byte 0x00..=0xFF and a sample of non-ASCII Unicode must reach
    /// the server unchanged while the credential header is set.
    #[test]
    fn credential_header_is_set_while_every_body_byte_is_preserved() {
        let mut body: Vec<u8> = (0u8..=255).collect();
        body.extend_from_slice("héllo-\u{1f600}".as_bytes());

        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let mut input = format!(
            "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        input.extend_from_slice(&body);

        let output = handler.substitute(&input).unwrap().into_owned();
        assert!(output.ends_with(&body), "body bytes were not preserved");
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("x-api-key: sk-secret\r\n"));
    }

    /// The buffered-body replay must apply the credential exactly once even
    /// when the body is split across several `substitute` calls.
    #[test]
    fn credential_with_body_substitution_split_across_writes_applies_once() {
        let mut secret = make_secret("$KEY", "real-secret", "api.example.com");
        secret.substitution = SecretSubstitution {
            headers: true,
            header_fields: Vec::new(),
            query: false,
            body: true,
        };
        let config = make_config(vec![secret]);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let shared = pinned_shared("api.example.com", ip);
        let body = b"$KEY-body";
        let head = format!(
            "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.example.com", ip, &shared)
                .with_header_credentials(vec![resolved_credential("sk-secret")])
                .with_guest_dst(SocketAddr::from(([203, 0, 113, 9], 443)));

        // First write: head + the first two body bytes. The handler buffers.
        let first = [head.as_bytes(), &body[..2]].concat();
        let mut out = handler.substitute(&first).unwrap().into_owned();
        // Second write: the rest of the body.
        out.extend_from_slice(&handler.substitute(&body[2..]).unwrap());

        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("x-api-key:").count(), 1, "{text}");
        assert!(text.ends_with("\r\n\r\nreal-secret-body"), "{text}");
    }

    #[test]
    fn violation_report_includes_secret_and_basic_auth_context() {
        let secret = IneligibleSecret {
            env_var: "OPENAI_API_KEY".into(),
            placeholder: "$KEY".into(),
            action: BlockingAction::BlockAndLog,
            cause: SecretDenialCause::DestinationUnverified,
            covers_name: false,
            names_credential: true,
        };
        let encoded = BASE64.encode(b"user:$KEY");
        let headers = format!(
            "POST /v1/chat/completions?token=redacted HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Basic {encoded}\r\n\r\n"
        );

        let report = detect_blocking_action_with_tail(
            &[secret],
            &[],
            headers.as_bytes(),
            &headers,
            RequestProtocol::Http1,
            RequestLocation::Unknown,
            None,
        )
        .expect("violation report");

        assert_eq!(report.action, BlockingAction::BlockAndLog);
        assert_eq!(report.env_var, "OPENAI_API_KEY");
        assert_eq!(report.placeholder, "$KEY");
        assert_eq!(report.location, RequestLocation::BasicAuth);
        assert!(matches!(
            report.match_form,
            PlaceholderMatchForm::BasicAuthDecoded
        ));
        assert_eq!(report.method.as_deref(), Some("POST"));
        assert_eq!(report.path.as_deref(), Some("/v1/chat/completions"));
        assert_eq!(report.host.as_deref(), Some("evil.example.com"));
    }

    #[test]
    fn violation_report_classifies_percent_decoded_query_match() {
        let secret = IneligibleSecret {
            env_var: "SERVICE_TOKEN".into(),
            placeholder: "abc/key".into(),
            action: BlockingAction::BlockAndLog,
            cause: SecretDenialCause::DestinationUnverified,
            covers_name: false,
            names_credential: true,
        };
        let headers =
            "GET /leak?token=abc%2Fkey&other=redacted HTTP/1.1\r\nHost: evil.example.com\r\n\r\n";

        let report = detect_blocking_action_with_tail(
            &[secret],
            &[],
            headers.as_bytes(),
            headers,
            RequestProtocol::Http1,
            RequestLocation::Unknown,
            None,
        )
        .expect("violation report");

        assert_eq!(report.env_var, "SERVICE_TOKEN");
        assert_eq!(report.location, RequestLocation::Query);
        assert!(matches!(
            report.match_form,
            PlaceholderMatchForm::PercentDecoded
        ));
        assert_eq!(report.method.as_deref(), Some("GET"));
        assert_eq!(report.path.as_deref(), Some("/leak"));
        assert_eq!(report.host.as_deref(), Some("evil.example.com"));
    }

    #[test]
    fn http1_harmless_encoding_preserves_substitution_across_reads() {
        for body in [
            r#"{"x":"plain"}"#,
            r#"{"x":"100%"}"#,
            r#"{"x":"a%20b"}"#,
            r#"{"x":"\u0041"}"#,
            r#"{"x":"\\user"}"#,
        ] {
            for query in [false, true] {
                let mut secret = make_secret("$KEY", "real-secret", "api.example.com");
                secret.substitution.headers = !query;
                secret.substitution.query = query;
                let config = make_config(vec![secret]);
                let target = if query { "/?key=$KEY" } else { "/" };
                let auth = if query {
                    ""
                } else {
                    "Authorization: Bearer $KEY\r\n"
                };
                let request = format!(
                    "POST {target} HTTP/1.1\r\nHost: api.example.com\r\n{auth}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let expected = request.replace("$KEY", "real-secret");
                for split in 0..=request.len() {
                    let mut handler = SecretsHandler::new(&config, "api.example.com", true);
                    let mut output = Vec::new();
                    for bytes in [&request.as_bytes()[..split], &request.as_bytes()[split..]] {
                        if bytes.is_empty() {
                            continue;
                        }
                        output.extend_from_slice(&handler.substitute(bytes).unwrap_or_else(
                            |action| {
                                panic!("body={body:?}, query={query}, split={split}: {action:?}")
                            },
                        ));
                    }
                    assert_eq!(output, expected.as_bytes(), "body={body:?}, split={split}");
                }
            }
        }
    }

    #[test]
    fn http1_every_body_byte_preserves_header_substitution() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.example.com")]);
        for byte in 0..=u8::MAX {
            // Every byte is legal in an HTTP body, including NUL and invalid UTF-8.
            let bodies = [
                vec![byte],
                format!("%{byte:02X}").into_bytes(),
                format!(r"\u{byte:04x}").into_bytes(),
            ];
            let exhaustive = matches!(byte, 0x00 | b'$' | b'%' | b'\\' | b'A' | 0xFF);
            for body in bodies {
                let headers = format!(
                    "POST / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let mut request = headers.as_bytes().to_vec();
                request.extend_from_slice(&body);
                let mut expected = headers.replace("$KEY", "real-secret").into_bytes();
                expected.extend_from_slice(&body);
                let key_pos = headers.find("$KEY").unwrap();
                let splits: Vec<usize> = if exhaustive {
                    (0..=request.len()).collect()
                } else {
                    vec![
                        0,
                        key_pos + 1,
                        headers.len() - 2,
                        headers.len(),
                        request.len() - 1,
                        request.len(),
                    ]
                };
                for split in splits {
                    let mut handler = SecretsHandler::new(&config, "api.example.com", true);
                    let mut output = Vec::new();
                    for bytes in [&request[..split], &request[split..]] {
                        if !bytes.is_empty() {
                            output.extend_from_slice(&handler.substitute(bytes).unwrap_or_else(
                                |action| {
                                    panic!(
                                        "byte={byte:02x}, body={body:?}, split={split}: {action:?}"
                                    )
                                },
                            ));
                        }
                    }
                    assert_eq!(
                        output, expected,
                        "byte={byte:02x}, body={body:?}, split={split}"
                    );
                }
            }
        }
    }

    #[test]
    fn http1_unrelated_header_and_query_characters_preserve_substitution() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.example.com")]);
        for byte in 0..=u8::MAX {
            // Encode arbitrary query bytes; header values permit printable ASCII.
            let note = if (b' '..=b'~').contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!(r"\u{byte:04x}")
            };
            let request = format!(
                "GET /?note=%{byte:02X} HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\nX-Note: {note}\r\n\r\n"
            );
            let mut handler = SecretsHandler::new(&config, "api.example.com", true);
            assert_eq!(
                handler.substitute(request.as_bytes()).unwrap().as_ref(),
                request.replace("$KEY", "real-secret").as_bytes(),
                "byte={byte:02x}"
            );
        }
    }

    #[test]
    fn http1_allowed_header_cannot_mask_forbidden_encoded_locations() {
        let basic = format!("Authorization: Basic {}\r\n", BASE64.encode(b"user:$KEY"));
        let mut notes = vec![
            Vec::new(),
            b"X-Note: %20\r\n".to_vec(),
            b"X-Note: \\u0041\r\n".to_vec(),
        ];
        // HTTP header values permit obs-text bytes, which need not be valid UTF-8.
        notes.extend(
            (0x80..=u8::MAX).map(|byte| [b"X-Note: ".as_slice(), &[byte], b"\r\n"].concat()),
        );
        for auth in ["Authorization: Bearer $KEY\r\n", basic.as_str()] {
            for body in ["$BLOCKED", "%24BLOCKED", r"\u0024BLOCKED"] {
                let config = make_config(vec![
                    make_secret("$KEY", "real-secret", "api.example.com"),
                    make_secret("$BLOCKED", "other-secret", "other.example"),
                ]);
                for (note_idx, note) in notes.iter().enumerate() {
                    let mut request =
                        format!("POST / HTTP/1.1\r\nHost: api.example.com\r\n{auth}").into_bytes();
                    request.extend_from_slice(note);
                    let header_end_prefix = request.len();
                    let tail = format!("Content-Length: {}\r\n\r\n{body}", body.len());
                    let body_start = header_end_prefix + tail.len() - body.len();
                    request.extend_from_slice(tail.as_bytes());
                    let exhaustive = note_idx < 4 || note_idx + 1 == notes.len();
                    let splits: Vec<usize> = if exhaustive {
                        (0..=request.len()).collect()
                    } else {
                        vec![
                            0,
                            header_end_prefix,
                            body_start,
                            body_start + 2,
                            request.len(),
                        ]
                    };
                    for split in splits {
                        let mut handler = SecretsHandler::new(&config, "api.example.com", true);
                        let mut blocked = false;
                        for bytes in [&request[..split], &request[split..]] {
                            if bytes.is_empty() {
                                continue;
                            }
                            if let Err(action) = handler.substitute(bytes) {
                                assert_eq!(action, SecretViolationAction::Block);
                                blocked = true;
                                break;
                            }
                        }
                        assert!(
                            blocked,
                            "auth={auth:?}, note={note:?}, body={body:?}, split={split}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn http_request_locations_enforce_the_same_policy_in_both_protocols() {
        for target in ["/", "/$KEY", "/%24KEY", "/?key=$KEY", "/?key=%24KEY"] {
            for header_value in ["plain", "$KEY", "%24KEY"] {
                for headers in [false, true] {
                    for query in [false, true] {
                        let mut secret = make_secret("$KEY", "real-secret", "api.example.com");
                        secret.substitution.headers = headers;
                        secret.substitution.query = query;
                        secret.substitution.body = true;
                        let config = make_config(vec![secret]);
                        let expected_target = match target.split_once('?') {
                            Some((path, value)) if query => {
                                format!("{path}?{}", value.replace("$KEY", "real-secret"))
                            }
                            _ => target.to_string(),
                        };
                        let expected_header = if headers {
                            header_value.replace("$KEY", "real-secret")
                        } else {
                            header_value.to_string()
                        };
                        for http2 in [false, true] {
                            let mut handler = SecretsHandler::new(&config, "api.example.com", true);
                            let request = if http2 {
                                h2_request(
                                    &[
                                        (b":method", b"GET"),
                                        (b":scheme", b"https"),
                                        (b":authority", b"api.example.com"),
                                        (b":path", target.as_bytes()),
                                        (b"x-key", header_value.as_bytes()),
                                    ],
                                    true,
                                )
                            } else {
                                format!("GET {target} HTTP/1.1\r\nHost: api.example.com\r\nX-Key: {header_value}\r\n\r\n").into_bytes()
                            };
                            let output = handler.substitute(&request).unwrap();
                            if http2 {
                                let fields = decode_first_h2_headers(&output);
                                assert_eq!(h2_header_value(&fields, b":path"), expected_target);
                                assert_eq!(h2_header_value(&fields, b"x-key"), expected_header);
                            } else {
                                assert_eq!(output.as_ref(), format!("GET {expected_target} HTTP/1.1\r\nHost: api.example.com\r\nX-Key: {expected_header}\r\n\r\n").as_bytes());
                            }
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn substitute_in_headers() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "GET / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\n\r\n"
        );
    }

    #[test]
    fn header_field_allowlist_scopes_substitution() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.header_fields = vec!["authorization".into()];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nX-Trace: redacted\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "GET / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\nX-Trace: redacted\r\n\r\n"
        );
    }

    #[test]
    fn header_field_allowlist_forwards_placeholder_in_other_headers() {
        // A placeholder in a non-allowlisted header is a disabled location: on
        // a trusted destination it is forwarded unchanged, not substituted.
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.header_fields = vec!["authorization".into()];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET / HTTP/1.1\r\nX-Other: $KEY\r\nAuthorization: Bearer redacted\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(output.as_ref(), input);
    }

    #[test]
    fn empty_header_field_allowlist_substitutes_every_header() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET / HTTP/1.1\r\nX-Custom: $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "GET / HTTP/1.1\r\nX-Custom: real-secret\r\n\r\n"
        );
    }

    #[test]
    fn header_field_allowlist_scopes_basic_auth() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.header_fields = vec!["authorization".into()];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let encoded = BASE64.encode(b"user:$KEY");
        let input = format!("GET / HTTP/1.1\r\nAuthorization: Basic {encoded}\r\n\r\n");
        let output = handler.substitute(input.as_bytes()).unwrap();
        let auth = String::from_utf8(output.into_owned())
            .unwrap()
            .split("Authorization: Basic ")
            .nth(1)
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(BASE64.decode(auth).unwrap(), b"user:real-secret");
    }

    #[test]
    fn header_field_allowlist_forwards_basic_auth_when_authorization_excluded() {
        // Excluding `authorization` from the allowlist leaves the encoded Basic
        // credential placeholder unchanged on a trusted destination.
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.header_fields = vec!["x-api-key".into()];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let encoded = BASE64.encode(b"user:$KEY");
        let input = format!("GET / HTTP/1.1\r\nAuthorization: Basic {encoded}\r\n\r\n");
        let output = handler.substitute(input.as_bytes()).unwrap();
        assert_eq!(output.as_ref(), input.as_bytes());
    }

    #[test]
    fn header_field_allowlist_scopes_http2_substitution() {
        let ip = Ipv4Addr::new(203, 0, 113, 60);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.header_fields = vec!["authorization".into()];
        let config = make_config(vec![secret]);

        let allowed = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);
        let output = handler.substitute(&allowed).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(
            h2_header_value(&headers, b"authorization"),
            "Bearer real-secret"
        );

        let forwarded = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/"),
                (b"x-trace", b"$KEY"),
            ],
            true,
        );
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);
        let output = handler.substitute(&forwarded).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(h2_header_value(&headers, b"x-trace"), "$KEY");
    }

    #[test]
    fn tls_intercepted_http2_encoded_query_is_forwarded_when_query_scope_disabled() {
        let ip = Ipv4Addr::new(203, 0, 113, 61);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        // Default substitution enables headers but not the query. On a trusted
        // destination a percent-encoded placeholder in the `:path` query is a
        // disabled location and is forwarded unchanged.
        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/?token=%24KEY"),
            ],
            true,
        );
        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(h2_header_value(&headers, b":path"), "/?token=%24KEY");
    }

    #[test]
    fn no_substitute_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn split_http1_post_is_not_misclassified_as_http2_preface() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        assert_eq!(handler.substitute(b"P").unwrap().as_ref(), b"");

        let output = handler
            .substitute(b"OST / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n")
            .unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "POST / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\n\r\n"
        );
    }

    #[test]
    fn allowed_placeholder_substitutes_when_another_secret_is_ineligible() {
        let allowed = make_secret("$ALLOWED", "allowed-secret", "api.openai.com");
        let blocked = make_secret("$BLOCKED", "blocked-secret", "api.github.com");
        let config = make_config(vec![allowed, blocked]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $ALLOWED\r\n\r\n";
        let output = handler.substitute(input).unwrap();

        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "GET / HTTP/1.1\r\nAuthorization: Bearer allowed-secret\r\n\r\n"
        );
    }

    #[test]
    fn same_placeholder_substitutes_when_duplicate_secret_is_ineligible() {
        let allowed = make_secret("$KEY", "real-secret", "api.github.com");
        let mut duplicate_host = make_secret("$KEY", "real-secret", "unused.example.com");
        duplicate_host.allowed_hosts =
            vec![HostPattern::Wildcard("*.githubusercontent.com".into())];
        let config = make_config(vec![allowed, duplicate_host]);
        let mut handler = SecretsHandler::new(&config, "api.github.com", true);

        let input =
            b"POST /user HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nContent-Length: 4\r\n\r\n$KEY";
        let output = handler.substitute(input).unwrap();

        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "POST /user HTTP/1.1\r\nAuthorization: Bearer real-secret\r\nContent-Length: 4\r\n\r\n$KEY"
        );
    }

    #[test]
    fn passthrough_host_forwards_placeholder_unchanged() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.anthropic.com".into())];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.anthropic.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(&*output, input);
    }

    #[test]
    fn per_secret_passthrough_host_forwards_placeholder_unchanged() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.anthropic.com".into())];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.anthropic.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(&*output, input);
    }

    #[test]
    fn any_host_passthrough_forwards_disallowed_placeholder_unchanged() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Any];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(&*output, input);
    }

    #[test]
    fn passthrough_only_connection_has_no_handler_work() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Any];
        let config = make_config(vec![secret]);
        let handler = SecretsHandler::new(&config, "evil.com", true);

        assert!(handler.is_empty());
    }

    #[test]
    fn passthrough_host_does_not_allow_other_disallowed_placeholders() {
        let mut passthrough = make_secret("$PASSTHROUGH", "real-secret-a", "api.openai.com");
        passthrough.passthrough_hosts = vec![HostPattern::Exact("api.anthropic.com".into())];
        let blocked = make_secret("$BLOCKED", "real-secret-b", "api.github.com");
        let config = make_config(vec![passthrough, blocked]);
        let mut handler = SecretsHandler::new(&config, "api.anthropic.com", true);

        let input = b"GET / HTTP/1.1\r\nX-A: $PASSTHROUGH\r\nX-B: $BLOCKED\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn per_secret_passthrough_blocks_for_non_matching_host() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.anthropic.com".into())];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn passthrough_blocks_for_non_matching_host() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.anthropic.com".into())];
        let mut config = make_config(vec![secret]);
        config.violation_action = SecretViolationAction::BlockAndLog;
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::BlockAndLog
        );
    }

    #[test]
    fn global_block_and_terminate_marks_violation_as_terminating() {
        let mut config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        config.violation_action = SecretViolationAction::BlockAndTerminate;
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::BlockAndTerminate
        );
    }

    #[test]
    fn per_secret_block_and_terminate_marks_violation_as_terminating() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.violation_action = Some(SecretViolationAction::BlockAndTerminate);
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::BlockAndTerminate
        );
    }

    #[test]
    fn disabled_body_substitution_preserves_placeholder_only_for_verified_allowed_host() {
        let body = b"{\"key\":\"$KEY\"}";
        for action in [
            SecretViolationAction::Block,
            SecretViolationAction::BlockAndLog,
            SecretViolationAction::BlockAndTerminate,
        ] {
            for host in ["api.example.com", "denied.example"] {
                for pinned in [false, true] {
                    for framing in ["fixed", "chunked", "http2"] {
                        let ip = Ipv4Addr::new(203, 0, 113, 10);
                        let shared = SharedState::new(16);
                        if pinned {
                            cache_host(&shared, host, ip);
                        }
                        let mut secret = make_secret("$KEY", "real-secret", "api.example.com");
                        secret.violation_action = Some(action.clone());
                        let config = make_config(vec![secret]);
                        let mut handler = SecretsHandler::new_tls_intercepted(
                            &config,
                            host,
                            IpAddr::V4(ip),
                            &shared,
                        );
                        let request = if framing == "http2" {
                            h2_request_with_data(
                                &[
                                    (b":method", b"POST"),
                                    (b":scheme", b"https"),
                                    (b":authority", host.as_bytes()),
                                    (b":path", b"/"),
                                ],
                                body,
                            )
                        } else if framing == "chunked" {
                            [
                                format!(
                                    "POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                                    body.len()
                                )
                                .as_bytes(),
                                body,
                                b"\r\n0\r\n\r\n",
                            ]
                            .concat()
                        } else {
                            [
                                format!(
                                    "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n",
                                    body.len()
                                )
                                .as_bytes(),
                                body,
                            ]
                            .concat()
                        };
                        let result = handler.substitute(&request);
                        if pinned && host == "api.example.com" {
                            let output = result.unwrap();
                            if framing == "http2" {
                                assert!(output.ends_with(body));
                                assert!(!contains_bytes(&output, b"real-secret"));
                            } else {
                                assert_eq!(output.as_ref(), request);
                            }
                        } else {
                            assert_eq!(result.unwrap_err(), action);
                        }
                    }
                }
            }
        }
    }

    /// A first line that splits into three tokens is an HTTP request only when
    /// its version starts with `HTTP/` (#562, D8). `MAIL FROM:<a> x` is not, so
    /// the stream is scanned as text and refused instead of being buffered for a
    /// header block that never arrives.
    #[test]
    fn three_token_first_line_that_is_not_http_refuses_instead_of_buffering() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let result = handler.substitute(b"MAIL FROM:<a> x\r\nAUTH PLAIN $KEY\r\n");

        assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
    }

    /// An opaque stream has no request locations, so even a Basic-auth-shaped
    /// match for a secret that never substitutes in headers refuses.
    #[test]
    fn opaque_stream_refuses_placeholder_of_a_body_only_secret() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.require_tls_identity = false;
        secret.substitution.headers = false;
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        for input in [
            b"BINARY3 v1\0\r\nAuthorization: Basic dXNlcjokS0VZ\r\n\r\n".as_slice(),
            b"BINARY3 v1\0opaque $KEY\0".as_slice(),
        ] {
            let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);

            assert_eq!(handler.substitute(input), Err(SecretViolationAction::Block));
        }
    }

    #[test]
    #[allow(deprecated)] // Both public names must enforce the same network policy.
    fn placeholder_permission_keeps_substitution_and_blocking_independent() {
        for legacy in [None, Some(false), Some(true)] {
            let secret = crate::config::builder::SecretBuilder::new()
                .env("API_KEY")
                .value("real-secret")
                .placeholder("$KEY")
                .allow("api.openai.com");
            let secret = match legacy {
                Some(true) => secret.allow_passthrough_for("placeholder.example"),
                Some(false) => secret.allow_placeholder_for("placeholder.example"),
                None => secret,
            };
            let config = make_config(vec![secret.build().unwrap()]);
            let input = b"POST / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nContent-Length: 15\r\n\r\n{\"key\": \"$KEY\"}";
            let mut allowed = SecretsHandler::new(&config, "api.openai.com", true);
            let output =
                String::from_utf8(allowed.substitute(input).unwrap().into_owned()).unwrap();
            assert!(output.contains("Authorization: Bearer real-secret"));
            assert!(output.contains("{\"key\": \"$KEY\"}"));
            let mut placeholder_host = SecretsHandler::new(&config, "placeholder.example", true);
            if legacy.is_some() {
                assert_eq!(placeholder_host.substitute(input).unwrap().as_ref(), input);
            } else {
                assert_eq!(
                    placeholder_host.substitute(input).unwrap_err(),
                    SecretViolationAction::Block
                );
            }
            let mut forbidden = SecretsHandler::new(&config, "evil.example.com", true);
            assert_eq!(
                forbidden.substitute(input).unwrap_err(),
                SecretViolationAction::Block
            );
        }
    }

    #[test]
    fn body_injection_when_enabled() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"POST / HTTP/1.1\r\nContent-Length: 15\r\n\r\n{\"key\": \"$KEY\"}";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            String::from_utf8(output.into_owned()).unwrap(),
            "POST / HTTP/1.1\r\nContent-Length: 22\r\n\r\n{\"key\": \"real-secret\"}"
        );
    }

    #[test]
    fn body_injection_updates_content_length() {
        let mut secret = make_secret("$KEY", "a]longer]secret]value", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let body = "{\"key\": \"$KEY\"}";
        let input = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let output = handler.substitute(input.as_bytes()).unwrap();
        let result = String::from_utf8(output.into_owned()).unwrap();

        let expected_body = "{\"key\": \"a]longer]secret]value\"}";
        assert!(result.contains(expected_body));
        assert!(result.contains(&format!("Content-Length: {}", expected_body.len())));
    }

    #[test]
    fn body_injection_buffers_until_content_length_complete() {
        let mut secret = make_secret("$KEY", "longer-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let body = b"{\"key\":\"$KEY\"}";
        let mut chunk1 = format!(
            "POST / HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        chunk1.extend_from_slice(&body[..5]);

        let out1 = handler.substitute(&chunk1).unwrap();
        assert!(out1.is_empty());

        let out2 = handler.substitute(&body[5..]).unwrap();
        let result = String::from_utf8(out2.into_owned()).unwrap();
        let expected_body = "{\"key\":\"longer-secret\"}";
        assert!(result.contains(expected_body));
        assert!(result.contains(&format!("Content-Length: {}", expected_body.len())));
    }

    #[test]
    fn body_injection_blocks_content_length_over_buffer_limit() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = format!(
            "POST / HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: {}\r\n\r\n",
            MAX_HTTP_BODY_BUFFER_BYTES + 1
        );

        assert_eq!(
            handler.substitute(input.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn invalid_content_length_is_blocked() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input =
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: nope\r\n\r\nxx$KEYyy";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn conflicting_content_lengths_are_blocked() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 8\r\nContent-Length: 9\r\n\r\nxx$KEYyy";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn body_injection_no_content_length_header() {
        let mut secret = make_secret("$KEY", "longer-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        // Chunked requests do not carry Content-Length; body substitution
        // decodes and re-encodes chunked framing instead.
        let input =
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nF\r\n{\"key\": \"$KEY\"}\r\n0\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        let result = String::from_utf8(output.into_owned()).unwrap();
        assert!(!result.contains("$KEY"));
        assert!(result.contains("longer-secret"));
        assert!(!result.contains("Content-Length"));
    }

    #[test]
    fn chunked_body_injection_rewrites_split_placeholder_across_chunks() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nxx$K\r\n2\r\nEY\r\n0\r\n\r\n";
        let output = handler.substitute(input).unwrap().into_owned();
        let (_, body) = split_http_body(&output);
        let (decoded, trailers, consumed) = decode_chunked_payload(body);

        assert_eq!(decoded, b"xxreal-secret");
        assert_eq!(trailers, b"\r\n");
        assert_eq!(consumed, body.len());
    }

    #[test]
    fn chunked_body_injection_rewrites_placeholder_split_across_tls_reads() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let chunk1 = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nxx$K\r\n";
        let chunk2 = b"2\r\nEY\r\n0\r\n\r\n";

        let mut output = handler.substitute(chunk1).unwrap().into_owned();
        output.extend_from_slice(handler.substitute(chunk2).unwrap().as_ref());
        let (_, body) = split_http_body(&output);
        let (decoded, trailers, consumed) = decode_chunked_payload(body);

        assert_eq!(decoded, b"xxreal-secret");
        assert_eq!(trailers, b"\r\n");
        assert_eq!(consumed, body.len());
    }

    #[test]
    fn chunked_body_injection_preserves_trailers_and_recurses_to_next_request() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let mut input = b"POST /a HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\nX-Trailer: yes\r\n\r\n".to_vec();
        input.extend_from_slice(b"GET /b HTTP/1.1\r\nHost: api.openai.com\r\nAuth: $KEY\r\n\r\n");

        let output = handler.substitute(&input).unwrap().into_owned();
        let (_, body_and_next) = split_http_body(&output);
        let (decoded, trailers, consumed) = decode_chunked_payload(body_and_next);
        let next_request = &body_and_next[consumed..];

        assert_eq!(decoded, b"real-secret");
        assert_eq!(trailers, b"X-Trailer: yes\r\n\r\n");
        assert_eq!(
            next_request,
            b"GET /b HTTP/1.1\r\nHost: api.openai.com\r\nAuth: real-secret\r\n\r\n"
        );
    }

    #[test]
    fn chunked_body_injection_blocks_content_encoded_placeholder() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn unsupported_transfer_encoding_chain_is_blocked() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn transfer_encoding_with_content_length_is_blocked() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn split_chunked_body_payload_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let input = b"POST / HTTP/1.1\r\nHost: evil.com\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n$K\r\n2\r\nEY\r\n0\r\n\r\n";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn split_chunked_trailer_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let first = b"POST / HTTP/1.1\r\nHost: evil.com\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Token: $K";
        assert_eq!(handler.substitute(first).unwrap().as_ref(), first);
        assert_eq!(
            handler.substitute(b"EY\r\n\r\n").unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn split_chunked_trailer_preserves_placeholder_on_allowed_host() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        // Trailers are not part of the substitutable header section. The
        // rewrite path buffers this partial line, then forwards the placeholder
        // unchanged because this destination is allowed to receive the credential.
        let first = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Token: $K";
        let output = handler.substitute(first).unwrap();
        assert!(!output.as_ref().ends_with(b"$K"));
        assert_eq!(
            handler.substitute(b"EY\r\n\r\n").unwrap().as_ref(),
            b"X-Token: $KEY\r\n\r\n"
        );
    }

    #[test]
    fn split_chunk_extension_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let first =
            b"POST / HTTP/1.1\r\nHost: evil.com\r\nTransfer-Encoding: chunked\r\n\r\n1;token=$K";
        assert_eq!(handler.substitute(first).unwrap().as_ref(), first);
        assert_eq!(
            handler.substitute(b"EY\r\nx\r\n0\r\n\r\n").unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn split_chunk_extension_blocks_during_body_rewrite() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![
            secret,
            make_secret("$BLOCKED", "other-secret", "other.example"),
        ]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let first = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n1;token=$B";
        let output = handler.substitute(first).unwrap();
        assert!(!output.as_ref().ends_with(b"$B"));
        assert_eq!(
            handler.substitute(b"LOCKED\r\nx\r\n0\r\n\r\n").unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn chunked_passthrough_allows_split_metadata_placeholders() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("evil.com".into())];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let fragments: [&[u8]; 3] = [
            b"POST / HTTP/1.1\r\nHost: evil.com\r\nTransfer-Encoding: chunked\r\n\r\n1;token=$K",
            b"EY\r\nx\r\n0\r\nX-Token: $K",
            b"EY\r\n\r\n",
        ];
        for fragment in fragments {
            assert_eq!(handler.substitute(fragment).unwrap().as_ref(), fragment);
        }
    }

    #[test]
    fn chunked_rewrite_substitutes_body_and_preserves_passthrough_trailer() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\nX-Token: $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap().into_owned();
        let (_, body) = split_http_body(&output);
        let (decoded, trailers, consumed) = decode_chunked_payload(body);

        assert_eq!(decoded, b"real-secret");
        assert_eq!(trailers, b"X-Token: $KEY\r\n\r\n");
        assert_eq!(consumed, body.len());
    }

    #[test]
    fn chunked_detection_does_not_join_distinct_protocol_locations() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        // None of these semantic locations contains the complete placeholder:
        // a chunk extension ends in `$K`, payload starts with `EY`, a later
        // payload ends in `$K`, and the trailer starts with `EY`.
        let input = b"POST / HTTP/1.1\r\nHost: evil.com\r\nTransfer-Encoding: chunked\r\n\r\n2;note=$K\r\nEY\r\n2\r\n$K\r\n0\r\nEY: yes\r\n\r\n";
        assert_eq!(handler.substitute(input).unwrap().as_ref(), input);
    }

    #[test]
    fn basic_auth_placeholder_in_chunked_trailer_is_blocked() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        // base64("admin:$KEY") has no raw placeholder bytes, so trailer
        // detection must retain the encoded Basic-auth scan used by headers.
        let input = b"POST / HTTP/1.1\r\nHost: evil.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nAuthorization: Basic YWRtaW46JEtFWQ==\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn chunked_trailer_violation_keeps_original_request_context() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);
        handler.http1_request_summary = Some(http1_request_summary(
            "POST /upload?ignored=yes HTTP/1.1\r\nHost: evil.com\r\n\r\n",
        ));

        let trailer = b"Authorization: Basic YWRtaW46JEtFWQ==\r\n";
        let report = handler
            .detect_http1_fragment_blocking_action(
                &[],
                trailer,
                std::str::from_utf8(trailer).unwrap(),
                RequestLocation::Trailer,
            )
            .unwrap();

        assert_eq!(report.location, RequestLocation::Trailer);
        assert!(matches!(
            report.match_form,
            PlaceholderMatchForm::BasicAuthDecoded
        ));
        assert_eq!(report.method.as_deref(), Some("POST"));
        assert_eq!(report.path.as_deref(), Some("/upload"));
        assert_eq!(report.host.as_deref(), Some("evil.com"));
    }

    #[test]
    fn oversized_secret_placeholder_is_rejected() {
        let placeholder = "x".repeat(MAX_SECRET_PLACEHOLDER_BYTES + 1);
        let config = make_config(vec![make_secret(
            &placeholder,
            "real-secret",
            "api.openai.com",
        )]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        assert_eq!(
            handler.substitute(b"GET / HTTP/1.1\r\n\r\n").unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn header_only_substitution_preserves_content_length() {
        let config = make_config(vec![make_secret("$KEY", "longer-value", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input =
            b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nContent-Length: 5\r\n\r\nhello";
        let output = handler.substitute(input).unwrap();
        let result = String::from_utf8(output.into_owned()).unwrap();
        // Body unchanged, Content-Length should stay 5.
        assert!(result.contains("Content-Length: 5"));
        assert!(result.ends_with("hello"));
    }

    #[test]
    fn eligible_secret_preserves_binary_body_without_placeholder() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let body = vec![0x1f, 0x8b, 0x08, 0x00, 0xff, 0x00, 0x80, 0xfe];
        let mut input = format!(
            "POST /git-upload-pack HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        input.extend_from_slice(&body);

        let output = handler.substitute(&input).unwrap();
        assert_eq!(&*output, input.as_slice());
    }

    #[test]
    fn body_injection_blocks_content_encoded_placeholder() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let body = b"compressed-looking-$KEY-bytes";
        let mut input = format!(
            "POST /git-upload-pack HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        input.extend_from_slice(body);

        assert_eq!(
            handler.substitute(&input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn body_injection_blocks_split_content_encoded_placeholder() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let first = b"POST /git-upload-pack HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n$K";

        let output = handler.substitute(first).unwrap();
        assert_eq!(&*output, first.as_slice());
        assert_eq!(
            handler.substitute(b"EY").unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn eligible_secret_preserves_binary_chunk_without_placeholder() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = [0x1f, 0x8b, 0x08, 0x00, 0xff, 0x00, 0x80, 0xfe];
        let output = handler.substitute(&input).unwrap();
        assert_eq!(&*output, input.as_slice());
    }

    #[test]
    fn body_injection_preserves_non_utf8_bytes() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let body = [0xff, b'$', b'K', b'E', b'Y', 0xfe];
        let mut input =
            format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        input.extend_from_slice(&body);

        let output = handler.substitute(&input).unwrap().into_owned();
        let expected_body = [b"\xffreal-secret".as_slice(), &[0xfe]].concat();
        let expected = [
            format!(
                "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                expected_body.len()
            )
            .as_bytes(),
            expected_body.as_slice(),
        ]
        .concat();

        assert_eq!(output, expected);
    }

    #[test]
    fn no_secrets_passthrough() {
        let config = make_config(vec![]);
        let mut handler = SecretsHandler::new(&config, "anything.com", true);

        let input = b"GET / HTTP/1.1\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(&*output, input);
    }

    #[test]
    fn require_tls_identity_blocks_on_non_intercepted() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        // tls_intercepted = false — secret requires TLS identity
        let mut handler = SecretsHandler::new(&config, "api.openai.com", false);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn new_plain_http_blocks_require_tls_identity_secrets() {
        // new_plain_http must NOT substitute require_tls_identity=true secrets
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let shared = SharedState::new(4);
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        cache_host(&shared, "api.openai.com", ip);
        let mut handler =
            SecretsHandler::new_plain_http(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 4\r\n\r\n$KEY";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn new_plain_http_substitutes_when_tls_identity_not_required() {
        // new_plain_http MUST substitute secrets with require_tls_identity=false
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let shared = SharedState::new(4);
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        cache_host(&shared, "api.openai.com", ip);
        let mut handler =
            SecretsHandler::new_plain_http(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input = b"POST / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: api.openai.com\r\nContent-Length: 4\r\n\r\n$KEY";
        let output = handler.substitute(input).unwrap();
        assert_eq!(output.as_ref(), b"POST / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\nHost: api.openai.com\r\nContent-Length: 4\r\n\r\n$KEY");
    }

    #[test]
    fn new_plain_http_substitutes_explicit_ipv4_literal_without_dns() {
        let mut secret = make_secret("$KEY", "real-secret", "192.168.1.10");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let shared = SharedState::new(4);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let mut handler = SecretsHandler::new_plain_http(&config, "192.168.1.10", ip, &shared);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: 192.168.1.10\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            output.as_ref(),
            b"GET / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\nHost: 192.168.1.10\r\n\r\n"
        );
    }

    #[test]
    fn new_plain_http_blocks_ipv4_literal_when_guest_ip_mismatches() {
        let mut secret = make_secret("$KEY", "real-secret", "192.168.1.10");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let shared = SharedState::new(4);
        let other_ip = Ipv4Addr::new(192, 0, 2, 10);
        cache_host(&shared, "192.168.1.10", other_ip);

        let mut handler =
            SecretsHandler::new_plain_http(&config, "192.168.1.10", other_ip.into(), &shared);
        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: 192.168.1.10\r\n\r\n";
        let result = handler.substitute(input);

        assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
    }

    #[test]
    fn new_plain_http_blocks_ipv4_literal_when_require_tls_identity_true() {
        let secret = make_secret("$KEY", "real-secret", "192.168.1.10");
        let config = make_config(vec![secret]);
        let shared = SharedState::new(4);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let mut handler = SecretsHandler::new_plain_http(&config, "192.168.1.10", ip, &shared);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: 192.168.1.10\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn new_plain_http_substitutes_explicit_ipv6_literal_without_dns() {
        let mut secret = make_secret("$KEY", "real-secret", "2001:db8::1");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let shared = SharedState::new(4);
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let mut handler = SecretsHandler::new_plain_http(&config, "2001:db8::1", ip, &shared);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: [2001:db8::1]\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            output.as_ref(),
            b"GET / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\nHost: [2001:db8::1]\r\n\r\n"
        );
    }

    #[test]
    fn new_plain_http_substitutes_ipv4_literal_with_ipv4_mapped_ipv6_guest_ip() {
        let mut secret = make_secret("$KEY", "real-secret", "192.168.1.10");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let shared = SharedState::new(4);
        let ip: IpAddr = "::ffff:192.168.1.10".parse().unwrap();
        let mut handler = SecretsHandler::new_plain_http(&config, "192.168.1.10", ip, &shared);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: 192.168.1.10\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert_eq!(
            output.as_ref(),
            b"GET / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\nHost: 192.168.1.10\r\n\r\n"
        );
    }

    #[test]
    fn new_plain_http_invalid_host_blocks_host_bound_secret() {
        // Host could not be proven: a host-bound secret must not be substituted,
        // and its placeholder must not leak unchanged to the server.
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        // violation_action is Block, so the placeholder is blocked, not forwarded.
        assert!(handler.substitute(input).is_err());
    }

    #[test]
    fn new_plain_http_invalid_host_substitutes_when_all_secrets_any() {
        // When every secret allows HostPattern::Any the host is irrelevant, so
        // substitution is allowed even with no provable host.
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.require_tls_identity = false;
        secret.allowed_hosts = vec![HostPattern::Any];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);

        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        assert!(
            String::from_utf8(output.into_owned())
                .unwrap()
                .contains("real-secret")
        );
    }

    #[test]
    fn new_plain_http_invalid_host_blocks_any_secret_when_mixed() {
        // The all-Any exception is all-or-nothing: a single host-bound secret
        // alongside an Any secret makes every secret ineligible.
        let mut any_secret = make_secret("$ANY", "any-value", "api.openai.com");
        any_secret.require_tls_identity = false;
        any_secret.allowed_hosts = vec![HostPattern::Any];
        let mut bound_secret = make_secret("$BOUND", "bound-value", "api.openai.com");
        bound_secret.require_tls_identity = false;
        let config = make_config(vec![any_secret, bound_secret]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);

        // Even the Any secret's placeholder is now blocked, not substituted.
        let input = b"GET / HTTP/1.1\r\nAuthorization: Bearer $ANY\r\n\r\n";
        assert!(handler.substitute(input).is_err());
    }

    #[test]
    fn opaque_prefix_never_receives_secret_substitution() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.require_tls_identity = false;
        secret.allowed_hosts = vec![HostPattern::Any];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);
        let input = b"BINARY3 v1\0opaque\r\nAuthorization: $KEY\r\n\r\n";

        assert_eq!(handler.substitute(input).unwrap().as_ref(), input);
    }

    #[test]
    fn opaque_prefix_blocks_basic_auth_encoded_placeholder() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);
        let input = b"BINARY3 v1\0\r\nAuthorization: Basic dXNlcjokS0VZ\r\n\r\n";

        assert_eq!(handler.substitute(input), Err(SecretViolationAction::Block));
    }

    #[test]
    fn opaque_prefix_blocks_basic_auth_split_after_long_prefix() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);
        let decoded_prefix = format!("user:{}", "x".repeat(97));
        assert_eq!(decoded_prefix.len() % 3, 0);
        let encoded_prefix = BASE64.encode(&decoded_prefix);
        let encoded = BASE64.encode(format!("{decoded_prefix}$KEY"));
        let first = format!("BINARY3 v1\0\r\nAuthorization: Basic {encoded_prefix}");

        assert_eq!(
            handler.substitute(first.as_bytes()).unwrap(),
            first.as_bytes()
        );
        assert_eq!(
            handler.substitute(format!("{}\r\n\r\n", &encoded[encoded_prefix.len()..]).as_bytes()),
            Err(SecretViolationAction::Block)
        );
    }

    #[test]
    fn opaque_prefix_forwards_oversized_authorization_like_data() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);
        let mut input = b"BINARY3 v1\0\r\naUtHoRiZaTiOn: ".to_vec();
        input.resize(input.len() + MAX_HTTP_HEADER_BYTES + 1, b'x');

        assert_eq!(handler.substitute(&input).unwrap(), input.as_slice());
    }

    #[test]
    fn opaque_prefix_blocks_oversized_basic_auth_split_placeholder() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);
        let decoded_prefix = vec![b'x'; 3 * (MAX_HTTP_HEADER_BYTES / 4 + 1)];
        let encoded_prefix = BASE64.encode(&decoded_prefix);
        let encoded = BASE64.encode([decoded_prefix.as_slice(), b"$KEY"].concat());
        let first = format!("BINARY3 v1\0\r\nAuthorization: Basic {encoded_prefix}");

        assert_eq!(
            handler.substitute(first.as_bytes()).unwrap(),
            first.as_bytes()
        );
        assert_eq!(
            handler.substitute(format!("{}\r\n", &encoded[encoded_prefix.len()..]).as_bytes()),
            Err(SecretViolationAction::Block)
        );
    }

    #[test]
    fn opaque_prefix_blocks_basic_auth_with_split_header_name() {
        let config = make_config(vec![make_secret("$", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);
        let first = b"BINARY3 v1\0opaque\r\nAuthorizatio";

        assert_eq!(handler.substitute(first).unwrap(), &first[..]);
        assert_eq!(
            handler.substitute(b"n: Basic dXNlcjok\r\n\r\n"),
            Err(SecretViolationAction::Block)
        );
    }

    #[test]
    fn opaque_prefix_blocks_placeholder_split_across_writes() {
        let mut secret = make_secret("$MSB_KEY", "real-secret", "api.openai.com");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);

        assert_eq!(
            handler.substitute(b"BINARY3 v1\0opaque $MS").unwrap(),
            &b"BINARY3 v1\0opaque $MS"[..]
        );
        assert_eq!(
            handler.substitute(b"B_KEY\0request"),
            Err(SecretViolationAction::Block)
        );
    }

    #[test]
    fn opaque_prefix_keeps_later_ascii_writes_opaque() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);

        assert_eq!(
            handler.substitute(b"BINARY3 v1\0opaque").unwrap(),
            &b"BINARY3 v1\0opaque"[..]
        );
        assert_eq!(handler.substitute(b"PING").unwrap(), &b"PING"[..]);
    }

    #[test]
    fn tab_delimited_non_http_prefix_is_not_buffered() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new_plain_http_invalid_host(&config);

        assert_eq!(
            handler.substitute(b"PING\tpayload").unwrap(),
            &b"PING\tpayload"[..]
        );
    }

    #[test]
    fn opaque_prefix_uses_connection_policy() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let mut handler = plain_http_policy_handler(&config);

        assert_eq!(
            handler.substitute(b"AMQP\0\0\x09\x01").unwrap(),
            &b"AMQP\0\0\x09\x01"[..]
        );
        assert_eq!(
            handler.substitute(b"PING HTTP/1.1").unwrap(),
            &b"PING HTTP/1.1"[..]
        );
        assert_eq!(
            handler.substitute(b" $KEY"),
            Err(SecretViolationAction::Block)
        );
    }

    #[test]
    fn http_shaped_binary_control_is_blocked_when_authority_is_required() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let mut handler = plain_http_policy_handler(&config);

        assert_eq!(
            handler.substitute(b"GET\0 / HTTP/1.1\r\nHost: b.example\r\n\r\n"),
            Err(SecretViolationAction::Block)
        );
    }

    #[test]
    fn basic_auth_decodes_substitutes_and_reencodes_credentials() {
        let mut user = make_secret("$MSB_USER", "alice", "api.openai.com");
        user.env_var = "USER".into();
        user.substitution = basic_auth_only();
        let mut password = make_secret("$MSB_PASSWORD", "s3cr3t", "api.openai.com");
        password.env_var = "PASSWORD".into();
        password.substitution = basic_auth_only();
        let config = make_config(vec![user, password]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let encoded = BASE64.encode(b"$MSB_USER:$MSB_PASSWORD");
        let input = format!("GET / HTTP/1.1\r\nAuthorization: Basic {encoded}\r\n\r\n");
        let output = handler.substitute(input.as_bytes()).unwrap();
        let result = String::from_utf8(output.into_owned()).unwrap();

        assert!(result.contains(&format!(
            "Authorization: Basic {}",
            BASE64.encode(b"alice:s3cr3t")
        )));
        assert!(!result.contains("$MSB_USER"));
        assert!(!result.contains("$MSB_PASSWORD"));
    }

    #[test]
    fn basic_auth_encoded_placeholder_is_blocked_for_wrong_host() {
        let mut secret = make_secret("$MSB_PASSWORD", "s3cr3t", "api.openai.com");
        secret.substitution = basic_auth_only();
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let encoded = BASE64.encode(b"user:$MSB_PASSWORD");
        let input = format!("GET / HTTP/1.1\r\nAuthorization: Basic {encoded}\r\n\r\n");

        assert_eq!(
            handler.substitute(input.as_bytes()).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn basic_auth_encoded_placeholder_is_not_replaced_when_scope_disabled() {
        let mut secret = make_secret("$MSB_PASSWORD", "s3cr3t", "api.openai.com");
        secret.substitution = SecretSubstitution {
            headers: false,
            header_fields: Vec::new(),
            query: false,
            body: true,
        };
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let encoded = BASE64.encode(b"user:$MSB_PASSWORD");
        let input = format!("GET / HTTP/1.1\r\nAuthorization: Basic {encoded}\r\n\r\n");
        assert_eq!(
            handler.substitute(input.as_bytes()).unwrap().as_ref(),
            input.as_bytes()
        );
    }

    #[test]
    fn query_params_substitution() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution = SecretSubstitution {
            headers: false,
            header_fields: Vec::new(),
            query: true,
            body: false,
        };
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET /api?key=$KEY HTTP/1.1\r\nHost: api.openai.com\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        let result = String::from_utf8(output.into_owned()).unwrap();
        // Request line should be substituted.
        assert!(result.contains("GET /api?key=real-secret HTTP/1.1"));
        // Other headers should NOT be substituted.
    }

    #[test]
    fn query_params_do_not_substitute_path() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution = SecretSubstitution {
            headers: false,
            header_fields: Vec::new(),
            query: true,
            body: false,
        };
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET /path/$KEY?token=$KEY HTTP/1.1\r\nHost: api.openai.com\r\n\r\n";
        let output = handler.substitute(input).unwrap();
        let result = String::from_utf8(output.into_owned()).unwrap();

        assert!(result.contains("GET /path/$KEY?token=real-secret HTTP/1.1"));
    }

    #[test]
    fn header_injection_does_not_substitute_request_line_query() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"GET /api?key=$KEY HTTP/1.1\r\nHost: api.openai.com\r\n\r\n";
        assert_eq!(handler.substitute(input).unwrap().as_ref(), input);
    }

    #[test]
    fn url_encoded_placeholder_in_query_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        // `%24KEY` is the URL-encoded form of `$KEY`.
        let input = b"GET /api?token=%24KEY HTTP/1.1\r\nHost: evil.com\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn url_encoded_placeholder_in_body_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let input = b"POST / HTTP/1.1\r\nContent-Length: 13\r\n\r\nkey=%24KEY&x=1";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn json_escaped_placeholder_in_body_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        // `$KEY` is the JSON unicode-escape form of `$KEY`.
        let input =
            b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"k\":\"\\u0024KEY\"}";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn split_url_encoded_placeholder_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let chunk1 = b"POST / HTTP/1.1\r\nHost: evil.com\r\nContent-Length: 14\r\n\r\nkey=%24K";
        let chunk2 = b"EY&x=1";

        assert!(handler.substitute(chunk1).is_ok());
        assert_eq!(
            handler.substitute(chunk2).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn split_json_escaped_placeholder_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let chunk1 =
            b"POST / HTTP/1.1\r\nHost: evil.com\r\nContent-Length: 17\r\n\r\n{\"k\":\"\\u0024K";
        let chunk2 = b"EY\"}";

        assert!(handler.substitute(chunk1).is_ok());
        assert_eq!(
            handler.substitute(chunk2).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn placeholder_split_across_writes_blocks_for_wrong_host() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        // Send the placeholder bytes across two separate substitute() calls.
        let first = b"GET / HTTP/1.1\r\nX-Token: $K";
        let second = b"EY\r\nHost: evil.com\r\n\r\n";

        // The first chunk doesn't contain the full placeholder, so it forwards.
        assert!(handler.substitute(first).is_ok());
        // The second chunk completes the placeholder when stitched with the tail.
        assert_eq!(
            handler.substitute(second).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn split_headers_do_not_leak_header_secret_into_body() {
        let config = make_config(vec![make_passthrough_secret(
            "$KEY",
            "real-secret",
            "example.com",
        )]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let chunk1 = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 8\r\n";
        let out1 = handler.substitute(chunk1).unwrap();
        assert!(out1.is_empty());

        let chunk2 = b"\r\nxx$KEYyy";
        let out2 = handler.substitute(chunk2).unwrap();
        let result = String::from_utf8(out2.into_owned()).unwrap();

        assert!(result.contains("xx$KEYyy"));
        assert!(!result.contains("real-secret"));
    }

    #[test]
    fn url_decoded_contains_basic() {
        assert!(url_decoded_contains(b"foo%24KEYbar", b"$KEY"));
        assert!(!url_decoded_contains(b"fooKEYbar", b"$KEY"));
        // Invalid escapes pass through unchanged.
        assert!(url_decoded_contains(b"%2", b"%2"));
    }

    #[test]
    fn json_escaped_contains_basic() {
        assert!(json_escaped_contains(b"\"\\u0024KEY\"", b"$KEY"));
        assert!(json_escaped_contains(
            b"\\u0024\\u004B\\u0045\\u0059",
            b"$KEY"
        ));
        assert!(!json_escaped_contains(b"KEY", b"$KEY"));
    }

    #[test]
    fn body_in_separate_chunk_preserves_non_utf8_bytes() {
        // substitute() is called once per chunk from the TLS stream. A
        // single HTTP request can arrive as (headers) then (body) in
        // separate calls; the second call carries body bytes with no
        // `\r\n\r\n` boundary and must be recognised as body continuation,
        // not parsed as a fresh request.
        //
        // The body embeds a literal `$KEY` between non-UTF-8 bytes. Without
        // framing state the continuation chunk is parsed as headers,
        // `may_substitute_in_headers` finds the placeholder, the chunk is
        // lossy-decoded (mangling the surrounding bytes), and the
        // header-only secret leaks into the body.
        let config = make_config(vec![make_passthrough_secret(
            "$KEY",
            "real-secret",
            "example.com",
        )]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        // Chunk 1: headers only; Content-Length announces 13 body bytes.
        let chunk1 = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 13\r\n\r\n";
        handler.substitute(chunk1).unwrap();

        // Chunk 2: 13 body bytes, no boundary marker. `$KEY` sits between
        // 0xff / 0xfe bytes so misclassification corrupts both.
        let mut body: Vec<u8> = vec![0x00, 0x80, 0xc0, 0xff, 0xfe];
        body.extend_from_slice(b"$KEY");
        body.extend_from_slice(&[0x81, 0xc1, 0xee, 0xef]);
        assert_eq!(body.len(), 13);

        let out = handler.substitute(&body).unwrap();
        assert_eq!(out.as_ref(), body.as_slice());
    }

    #[test]
    fn body_split_across_two_chunks_round_trips() {
        // Body bytes arrive across two substitute() calls: the first chunk
        // carries headers + the first slice of body, the second chunk
        // carries the remainder. Both halves must pass through byte-for-byte
        // (the state machine decrements `remaining` correctly).
        //
        // The second chunk embeds a literal `$KEY` between non-UTF-8 bytes,
        // so a regression where continuation chunks fall back to the header
        // path both leaks the secret and clobbers the surrounding bytes.
        let config = make_config(vec![make_passthrough_secret(
            "$KEY",
            "real-secret",
            "example.com",
        )]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let mut body: Vec<u8> = vec![0x00, 0x80, 0xc0, 0xff, 0xfe, 0xfd, 0xfc];
        body.extend_from_slice(b"$KEY");
        body.extend_from_slice(&[0x81, 0xc1, 0xee, 0xef]);
        assert_eq!(body.len(), 15);

        let mut chunk1 =
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 15\r\n\r\n".to_vec();
        chunk1.extend_from_slice(&body[..5]);

        let out1 = handler.substitute(&chunk1).unwrap();
        let boundary = out1
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .unwrap();
        assert_eq!(&out1[boundary..], &body[..5]);

        let out2 = handler.substitute(&body[5..]).unwrap();
        assert_eq!(out2.as_ref(), &body[5..]);
    }

    #[test]
    fn framing_state_resets_after_request_completes() {
        // Once a body has been fully forwarded, the next chunk must be
        // parsed as a fresh request — not continued as body. A regression
        // here would silently treat the next request line as body bytes.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let body: Vec<u8> = vec![0x00, 0x80, 0xc0, 0xff, 0xfe];
        let mut chunk1 =
            b"POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n".to_vec();
        chunk1.extend_from_slice(&body);
        handler.substitute(&chunk1).unwrap();

        // Second request on the same connection. With state correctly reset
        // to AwaitingHeaders, this is parsed normally and forwarded.
        let chunk2 = b"GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let out2 = handler.substitute(chunk2).unwrap();
        assert_eq!(out2.as_ref(), chunk2.as_slice());
    }

    #[test]
    fn violation_detected_in_body_continuation_chunk() {
        // Placeholder bytes for a host that is not allowed to receive the
        // real secret arrive in a body-continuation chunk. The body-only
        // path must still run violation detection.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let chunk1 = b"POST /a HTTP/1.1\r\nHost: evil.com\r\nContent-Length: 16\r\n\r\n";
        handler.substitute(chunk1).unwrap();

        let chunk2 = b"prefix:$KEY:suffix";
        assert_eq!(
            handler.substitute(chunk2).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn header_only_secret_preserves_placeholder_in_body_continuation_chunk() {
        // Security regression: a secret with the default substitution scopes
        // (substitute_headers=true, substitute_body=false) must NOT substitute its
        // placeholder when the placeholder appears in body bytes. Without
        // the framing fix, a body-continuation chunk was parsed as headers
        // and run through `substitute_in_headers`, which replaces the
        // placeholder on every line — leaking the real secret value into a
        // request body the user explicitly opted out of injecting into.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        // Chunk 1: headers only. Content-Length announces 24 body bytes.
        let chunk1 = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 24\r\n\r\n";
        handler.substitute(chunk1).unwrap();

        // Chunk 2: ASCII body containing a literal `$KEY` token. The
        // placeholder must remain unchanged, never replaced with the secret value.
        let body = b"prefix:$KEY:more-padding";
        assert_eq!(body.len(), 24);
        assert_eq!(handler.substitute(body).unwrap().as_ref(), body);
    }

    #[test]
    fn pipelined_request_in_body_continuation_chunk_is_substituted() {
        // HTTP/1.1 pipelining: request 1's body ends partway through chunk
        // 2 and request 2's headers follow in the same chunk. Without
        // recursion into the spillover, request 2's bytes are forwarded
        // verbatim as body and its substitutable placeholder never
        // reaches the substitution loop.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        // Chunk 1: request 1 headers + 4 of 5 body bytes.
        let mut chunk1 =
            b"POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n".to_vec();
        chunk1.extend_from_slice(b"abcd");
        handler.substitute(&chunk1).unwrap();

        // Chunk 2: last body byte, then a complete pipelined request with
        // `$KEY` in a header.
        let mut chunk2 = b"e".to_vec();
        chunk2.extend_from_slice(b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\n\r\n");

        let out = handler.substitute(&chunk2).unwrap();

        let mut expected = b"e".to_vec();
        expected.extend_from_slice(
            b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\n\r\n",
        );
        assert_eq!(out.as_ref(), expected.as_slice());
    }

    #[test]
    fn pipelined_request_in_same_chunk_as_headers_is_substituted() {
        // Headers-path pipelining: a single chunk carries request 1's
        // headers + complete body + the start of request 2. The header
        // parser must scope the body to Content-Length and recurse on
        // the trailing bytes; otherwise request 2's headers get treated
        // as request 1's body and no substitution runs.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let mut chunk =
            b"POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n".to_vec();
        chunk.extend_from_slice(b"abcde");
        chunk.extend_from_slice(b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\n\r\n");

        let out = handler.substitute(&chunk).unwrap();

        let mut expected =
            b"POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n".to_vec();
        expected.extend_from_slice(b"abcde");
        expected.extend_from_slice(
            b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\n\r\n",
        );
        assert_eq!(out.as_ref(), expected.as_slice());
    }

    #[test]
    fn three_pipelined_requests_in_one_chunk_all_substitute() {
        // Three pipelined requests in one chunk. The recursion nests
        // twice. Each request has a substitutable placeholder in a
        // header that must be replaced.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let r1 =
            b"POST /a HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\nContent-Length: 3\r\n\r\nbod";
        let r2 =
            b"PUT /b HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\nContent-Length: 2\r\n\r\nXY";
        let r3 = b"GET /c HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\n\r\n";
        let mut chunk = Vec::new();
        chunk.extend_from_slice(r1);
        chunk.extend_from_slice(r2);
        chunk.extend_from_slice(r3);

        let out = handler.substitute(&chunk).unwrap();

        let r1_out = b"POST /a HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\nContent-Length: 3\r\n\r\nbod";
        let r2_out = b"PUT /b HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\nContent-Length: 2\r\n\r\nXY";
        let r3_out = b"GET /c HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\n\r\n";
        let mut expected = Vec::new();
        expected.extend_from_slice(r1_out);
        expected.extend_from_slice(r2_out);
        expected.extend_from_slice(r3_out);

        assert_eq!(out.as_ref(), expected.as_slice());
    }

    #[test]
    fn pipelined_spillover_without_substitution_stays_zero_copy() {
        // No eligible secret matches this host; the chunk just needs to
        // be forwarded. Even with a pipelined boundary inside the chunk,
        // the output should be the original borrowed slice (no allocation).
        let config = make_config(vec![make_secret("$KEY", "real-secret", "other.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let r1 = b"POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nbod";
        let r2 = b"GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut chunk = Vec::new();
        chunk.extend_from_slice(r1);
        chunk.extend_from_slice(r2);

        let out = handler.substitute(&chunk).unwrap();
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out.as_ref(), chunk.as_slice());
    }

    #[test]
    fn violation_in_pipelined_next_request_basic_auth_is_detected() {
        // Request 1's body ends in this chunk and request 2's headers
        // follow. Request 2 carries `Authorization: Basic <b64>` whose
        // decoded credentials contain a placeholder for a host that is
        // NOT allowed to receive the real secret. The base64 form
        // has no literal `$KEY` bytes, so the body-path byte scan
        // cannot see it. Only the recursive header pass decodes the
        // credentials and detects the violation.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "evil.com", true);

        let chunk1 = b"POST /a HTTP/1.1\r\nHost: evil.com\r\nContent-Length: 3\r\n\r\n";
        handler.substitute(chunk1).unwrap();

        // base64("admin:$KEY") = "YWRtaW46JEtFWQ==" - no literal `$KEY` in the
        // encoded form, so byte-level scanning over the body chunk misses it.
        let mut chunk2 = b"foo".to_vec();
        chunk2.extend_from_slice(
            b"POST /b HTTP/1.1\r\nHost: evil.com\r\nAuthorization: Basic YWRtaW46JEtFWQ==\r\n\r\n",
        );
        assert_eq!(
            handler.substitute(&chunk2).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn pipelined_get_without_content_length_recurses_into_next_request() {
        // Per RFC 9112 §6.3 case 6, a request with no Content-Length and no
        // Transfer-Encoding has a zero-length body. Any trailing bytes are
        // the start of the next pipelined request, not body of this one.
        // A regression that treats them as body misses substitution and
        // violation detection for the entire rest of the connection.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let mut chunk = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        chunk.extend_from_slice(b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\n\r\n");

        let out = handler.substitute(&chunk).unwrap();

        let mut expected = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        expected.extend_from_slice(
            b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\n\r\n",
        );
        assert_eq!(out.as_ref(), expected.as_slice());
    }

    #[test]
    fn substitution_resumes_after_chunked_request_body_terminator() {
        // A chunked-encoded request must not poison the connection state.
        // After the chunked body terminator (`0\r\n\r\n`), the next bytes
        // are the start of a fresh request whose headers must be parsed
        // and substituted. A regression that stays in `InBody { None }`
        // forever misses every subsequent keep-alive request's headers.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        // Chunk 1: request 1 headers with `Transfer-Encoding: chunked`.
        let chunk1 = b"POST /a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        handler.substitute(chunk1).unwrap();

        // Chunk 2: a 5-byte chunk (`hello`), the chunked terminator, then
        // a pipelined request with `$KEY` in a header.
        let mut chunk2 = b"5\r\nhello\r\n0\r\n\r\n".to_vec();
        chunk2.extend_from_slice(b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\n\r\n");

        let out = handler.substitute(&chunk2).unwrap();

        let mut expected = b"5\r\nhello\r\n0\r\n\r\n".to_vec();
        expected.extend_from_slice(
            b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\n\r\n",
        );
        assert_eq!(out.as_ref(), expected.as_slice());
    }

    #[test]
    fn exact_host_requires_dns_pin_for_tls_intercepted_secret() {
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        let shared = SharedState::new(16);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input = b"GET / HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );

        cache_host(&shared, "api.openai.com", ip);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);
        let output = handler.substitute(input).unwrap();

        assert!(
            String::from_utf8(output.into_owned())
                .unwrap()
                .contains("real-secret")
        );
    }

    #[test]
    fn any_host_bypasses_dns_pin_for_tls_intercepted_secret() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.allowed_hosts = vec![HostPattern::Any];
        let config = make_config(vec![secret]);
        let shared = SharedState::new(16);
        let mut handler = SecretsHandler::new_tls_intercepted(
            &config,
            "unresolved.example",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)),
            &shared,
        );

        let input =
            b"GET / HTTP/1.1\r\nHost: unresolved.example\r\nAuthorization: Bearer $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();

        assert!(
            String::from_utf8(output.into_owned())
                .unwrap()
                .contains("real-secret")
        );
    }

    #[test]
    fn host_alias_matches_gateway_without_dns_pin() {
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        let shared = SharedState::new(16);
        shared.set_gateway_ips(Some(gateway), None);

        let config = make_config(vec![make_secret("$KEY", "real-secret", crate::HOST_ALIAS)]);
        let mut handler = SecretsHandler::new_tls_intercepted(
            &config,
            crate::HOST_ALIAS,
            IpAddr::V4(gateway),
            &shared,
        );

        let input = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer $KEY\r\n\r\n",
            crate::HOST_ALIAS
        );
        let output = handler.substitute(input.as_bytes()).unwrap();

        assert!(
            String::from_utf8(output.into_owned())
                .unwrap()
                .contains("real-secret")
        );
    }

    #[test]
    fn tls_ip_authority_compares_addresses_without_allowing_hostname_fronting() {
        let shared = SharedState::new(16);
        let config = SecretsConfig::default();
        for (identity, authority, allowed) in [
            ("2001:db8::1", "[2001:db8::1]:443", true),
            ("2001:db8::1", "[2001:0db8:0:0:0:0:0:1]:443", true),
            ("2001:db8::1", "[2001:db8::2]:443", false),
            ("2001:db8::1", "example.com", false),
            ("192.0.2.1", "192.0.2.1:443", true),
            ("192.0.2.1", "192.0.2.2", false),
            ("192.0.2.1", "example.com", false),
            ("example.com", "192.0.2.1", false),
        ] {
            let ip = identity
                .parse()
                .unwrap_or_else(|_| "192.0.2.1".parse().unwrap());
            cache_host(&shared, "example.com", "192.0.2.1".parse().unwrap());
            let mut handler = SecretsHandler::new_tls_intercepted(&config, identity, ip, &shared);
            let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            assert_eq!(
                handler.substitute(request.as_bytes()).is_ok(),
                allowed,
                "identity={identity}, authority={authority}"
            );
        }
    }

    #[test]
    fn tls_intercepted_http_host_must_match_sni() {
        let ip = Ipv4Addr::new(203, 0, 113, 30);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input = b"GET / HTTP/1.1\r\nHost: evil.com\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn connect_tls_intercepted_http_host_must_match_sni() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted_via_connect(&config, "api.openai.com");

        let input = b"GET / HTTP/1.1\r\nHost: evil.com\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http_host_validation_buffers_split_headers() {
        let ip = Ipv4Addr::new(203, 0, 113, 31);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let out1 = handler
            .substitute(b"GET / HTTP/1.1\r\nHost: evil.com\r\n")
            .unwrap();
        assert!(out1.is_empty());
        assert_eq!(
            handler
                .substitute(b"Authorization: Bearer $KEY\r\n\r\n")
                .unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http_host_validation_survives_leading_empty_block() {
        let ip = Ipv4Addr::new(203, 0, 113, 32);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        assert_eq!(
            handler.substitute(b"\r\n\r\n").unwrap().as_ref(),
            b"\r\n\r\n"
        );
        assert_eq!(
            handler
                .substitute(b"GET / HTTP/1.1\r\nHost: evil.com\r\nAuth: $KEY\r\n\r\n")
                .unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http_host_validation_blocks_leading_empty_request() {
        let ip = Ipv4Addr::new(203, 0, 113, 34);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input = b"\r\nGET / HTTP/1.1\r\nHost: evil.com\r\nAuth: $KEY\r\n\r\n";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http_host_validation_buffers_split_leading_empty_request() {
        let ip = Ipv4Addr::new(203, 0, 113, 35);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let out1 = handler
            .substitute(b"\r\nGET / HTTP/1.1\r\nHost: evil.com\r\n")
            .unwrap();
        assert!(out1.is_empty());
        assert_eq!(
            handler.substitute(b"Auth: $KEY\r\n\r\n").unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http_blocks_malformed_request_line() {
        let ip = Ipv4Addr::new(203, 0, 113, 36);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input = b"GET / \r\nHost: api.openai.com\r\nAuth: $KEY\r\n\r\n";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http_absolute_target_must_match_sni() {
        let ip = Ipv4Addr::new(203, 0, 113, 37);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input =
            b"GET https://evil.com/path HTTP/1.1\r\nHost: api.openai.com\r\nAuth: $KEY\r\n\r\n";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http_absolute_target_allows_matching_sni() {
        let ip = Ipv4Addr::new(203, 0, 113, 38);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input = b"GET https://api.openai.com/path HTTP/1.1\r\nHost: api.openai.com\r\nAuth: $KEY\r\n\r\n";
        let output = handler.substitute(input).unwrap();

        assert!(
            String::from_utf8(output.into_owned())
                .unwrap()
                .contains("real-secret")
        );
    }

    #[test]
    fn tls_intercepted_http_duplicate_host_is_blocked() {
        let ip = Ipv4Addr::new(203, 0, 113, 39);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let input =
            b"GET / HTTP/1.1\r\nHost: api.openai.com\r\nHost: api.openai.com\r\nAuth: $KEY\r\n\r\n";

        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    const WS_REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    const WS_ACCEPT: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

    fn strict_intercept_handler() -> SecretsHandler {
        SecretsHandler::new_tls_intercepted_via_connect(&SecretsConfig::default(), "example.com")
            .with_require_http(true)
    }

    #[test]
    fn strict_intercept_validates_each_http_request() {
        let mut handler = strict_intercept_handler();
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut output = Vec::new();
        for byte in request {
            output.extend_from_slice(&handler.substitute(&[*byte]).unwrap());
        }
        assert_eq!(output, request);
        for invalid in [
            b"GET / HTTP/1.1\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n",
            b"unrecognized message\r\n",
            &[0, 1, 2],
        ] {
            let mut reused = strict_intercept_handler();
            assert_eq!(reused.substitute(request).unwrap(), request.as_slice());
            assert_eq!(
                reused.substitute(invalid).unwrap_err(),
                SecretViolationAction::Block
            );
        }
        for (authority, allowed) in [(b"example.com".as_slice(), true), (b"other.example", false)] {
            let message = h2_request(
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", authority),
                    (b":path", b"/"),
                ],
                true,
            );
            assert_eq!(
                strict_intercept_handler().substitute(&message).is_ok(),
                allowed
            );
        }
    }

    #[test]
    fn strict_websocket_needs_a_matching_upstream_handshake() {
        let frame = [0x89, 0x80, 1, 2, 3, 4]; // A masked ping with an empty payload.
        let rejected = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        let wrong_key = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: wrong\r\n\r\n";
        let missing_upgrade = b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        for response in [
            b"".as_slice(),
            &WS_ACCEPT[..WS_ACCEPT.len() - 1],
            rejected,
            wrong_key,
            missing_upgrade,
        ] {
            let mut handler = strict_intercept_handler();
            assert_eq!(handler.substitute(WS_REQUEST).unwrap(), WS_REQUEST);
            handler.observe_upstream(response);
            assert_eq!(
                handler.substitute(&frame).unwrap_err(),
                SecretViolationAction::Block
            );
        }
        let mut handler = strict_intercept_handler();
        assert_eq!(handler.substitute(WS_REQUEST).unwrap(), WS_REQUEST);
        handler.observe_upstream(b"HTTP/1.1 103 Early Hints\r\n\r\n");
        for byte in WS_ACCEPT {
            handler.observe_upstream(&[*byte]);
        }
        assert_eq!(handler.substitute(&frame).unwrap(), frame.as_slice());
    }

    #[test]
    fn strict_websocket_preserves_opaque_secret_checks() {
        let config = make_config(vec![make_secret("$PRIVATE", "value", "other.example")]);
        let mut handler = SecretsHandler::new_tls_intercepted_via_connect(&config, "example.com")
            .with_require_http(true);
        handler.substitute(WS_REQUEST).unwrap();
        handler.observe_upstream(WS_ACCEPT);
        assert!(handler.opaque);
        handler.substitute(b"$PRI").unwrap();
        assert_eq!(
            handler.substitute(b"VATE").unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn strict_websocket_rejected_upgrade_can_resume_http() {
        let mut handler = strict_intercept_handler();
        handler.substitute(WS_REQUEST).unwrap();
        handler.observe_upstream(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        let retry = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(handler.substitute(retry).unwrap().as_ref(), retry);
        assert!(
            handler
                .substitute(b"GET / HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n")
                .is_err()
        );
    }

    #[test]
    fn strict_websocket_tracks_the_response_on_a_reused_connection() {
        let fixed = format!("Content-Length: {}\r\n\r\n", WS_ACCEPT.len());
        for (framing, chunked) in [
            (fixed.as_str(), false),
            ("Transfer-Encoding: chunked\r\n\r\n", true),
        ] {
            let mut handler = strict_intercept_handler();
            handler
                .substitute(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .unwrap();
            handler.observe_upstream(format!("HTTP/1.1 200 OK\r\n{framing}").as_bytes());
            handler.substitute(WS_REQUEST).unwrap();
            if chunked {
                handler.observe_upstream(format!("{:x}\r\n", WS_ACCEPT.len()).as_bytes());
            }
            handler.observe_upstream(WS_ACCEPT);
            assert!(
                !handler.opaque,
                "the preceding response body cannot acknowledge an upgrade"
            );
            if chunked {
                handler.observe_upstream(b"\r\n0\r\n\r\n");
            }
            handler.observe_upstream(WS_ACCEPT);
            assert!(handler.opaque);
        }
    }

    #[test]
    fn tls_intercepted_http2_authority_must_match_sni() {
        let ip = Ipv4Addr::new(203, 0, 113, 33);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"evil.com"),
                (b":path", b"/"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn connect_tls_intercepted_http2_authority_must_match_sni() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted_via_connect(&config, "api.openai.com");

        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"evil.com"),
                (b":path", b"/"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn http2_trailers_preserve_permitted_placeholders_and_block_other_hosts() {
        for (allowed, passthrough) in [(true, false), (false, true), (false, false)] {
            let mut secret = make_secret("$KEY", "real-secret", "api.example.com");
            if !allowed {
                secret.allowed_hosts = vec![HostPattern::Exact("other.example".into())];
            }
            if passthrough {
                secret.passthrough_hosts = vec![HostPattern::Exact("api.example.com".into())];
            }
            let config = make_config(vec![secret]);
            let mut handler = SecretsHandler::new(&config, "api.example.com", true);
            let initial = h2_request(
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"api.example.com"),
                    (b":path", b"/"),
                ],
                false,
            );
            assert!(handler.substitute(&initial).is_ok());
            let mut trailers = Vec::new();
            append_h2_headers(&mut trailers, 1, &[(b"x-key", b"$KEY")], true);
            let result = handler.substitute(&trailers);
            if allowed || passthrough {
                let mut output = HTTP2_PREFACE.to_vec();
                output.extend_from_slice(&result.unwrap());
                assert_eq!(
                    h2_header_value(&decode_first_h2_headers(&output), b"x-key"),
                    "$KEY"
                );
            } else {
                assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
            }
        }
    }

    #[test]
    fn tls_intercepted_http2_substitutes_header_secret() {
        let ip = Ipv4Addr::new(203, 0, 113, 34);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );

        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(
            h2_header_value(&headers, b"authorization"),
            "Bearer real-secret"
        );
    }

    #[test]
    fn tls_intercepted_http2_preface_can_span_tls_reads() {
        let ip = Ipv4Addr::new(203, 0, 113, 38);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );

        assert_eq!(handler.substitute(&request[..1]).unwrap().as_ref(), b"");

        let output = handler.substitute(&request[1..]).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(
            h2_header_value(&headers, b"authorization"),
            "Bearer real-secret"
        );
    }

    #[test]
    fn tls_intercepted_http2_substitutes_query_and_basic_auth() {
        let ip = Ipv4Addr::new(203, 0, 113, 35);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution = SecretSubstitution {
            headers: true,
            header_fields: Vec::new(),
            query: true,
            body: false,
        };
        let config = make_config(vec![secret]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);
        let auth = format!("Basic {}", BASE64.encode(b"user:$KEY"));

        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/v1/chat?token=$KEY"),
                (b"authorization", auth.as_bytes()),
            ],
            true,
        );

        let output = handler.substitute(&request).unwrap().into_owned();
        let headers = decode_first_h2_headers(&output);
        assert_eq!(
            h2_header_value(&headers, b":path"),
            "/v1/chat?token=real-secret"
        );
        let auth = h2_header_value(&headers, b"authorization");
        let decoded = split_auth_scheme(&auth)
            .and_then(|(_, encoded)| BASE64.decode(encoded).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap();
        assert_eq!(decoded, "user:real-secret");
    }

    #[test]
    fn tls_intercepted_http2_split_header_block_is_validated() {
        let ip = Ipv4Addr::new(203, 0, 113, 36);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let request = h2_request_with_split_headers(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"evil.com"),
                (b":path", b"/"),
                (b"authorization", b"Bearer $KEY"),
            ],
            8,
        );

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http2_body_placeholder_blocks_until_body_rewrite_exists() {
        let ip = Ipv4Addr::new(203, 0, 113, 37);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let request = h2_request_with_data(
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/"),
            ],
            b"{\"key\":\"$KEY\"}",
        );

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http2_body_placeholder_split_across_data_frames_blocks() {
        let ip = Ipv4Addr::new(203, 0, 113, 39);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        append_h2_headers(
            &mut request,
            1,
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/"),
            ],
            false,
        );
        append_http2_frame(&mut request, HTTP2_FRAME_DATA, 0, 1, b"$KE").unwrap();
        append_http2_frame(
            &mut request,
            HTTP2_FRAME_DATA,
            HTTP2_FLAG_END_STREAM,
            1,
            b"Y",
        )
        .unwrap();

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http2_data_tails_are_tracked_per_stream() {
        let ip = Ipv4Addr::new(203, 0, 113, 40);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        for stream_id in [1, 3] {
            append_h2_headers(
                &mut request,
                stream_id,
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"api.openai.com"),
                    (b":path", b"/"),
                ],
                false,
            );
        }
        append_http2_frame(&mut request, HTTP2_FRAME_DATA, 0, 1, b"$KE").unwrap();
        append_http2_frame(
            &mut request,
            HTTP2_FRAME_DATA,
            HTTP2_FLAG_END_STREAM,
            3,
            b"Y",
        )
        .unwrap();

        assert!(handler.substitute(&request).is_ok());
    }

    #[test]
    fn tls_intercepted_http2_large_data_frame_without_placeholder_passes() {
        let ip = Ipv4Addr::new(203, 0, 113, 41);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);
        let payload = vec![b'a'; 1024 * 1024];

        let request = h2_request_with_data(
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/"),
            ],
            &payload,
        );

        let output = handler.substitute(&request).unwrap().into_owned();
        assert!(output.ends_with(&payload));
    }

    #[test]
    fn tls_intercepted_http2_data_before_headers_is_blocked() {
        let ip = Ipv4Addr::new(203, 0, 113, 42);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        append_http2_frame(
            &mut request,
            HTTP2_FRAME_DATA,
            HTTP2_FLAG_END_STREAM,
            1,
            b"body",
        )
        .unwrap();

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http2_decoded_header_list_size_is_bounded() {
        let ip = Ipv4Addr::new(203, 0, 113, 43);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);
        let mut encoder = HpackEncoder::with_dynamic_size(4096);

        let mut first_block = Vec::new();
        for (name, value) in [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":authority".as_slice(), b"api.openai.com".as_slice()),
            (b":path".as_slice(), b"/".as_slice()),
        ] {
            encoder
                .encode(
                    (name.to_vec(), value.to_vec(), HpackEncoder::NEVER_INDEXED),
                    &mut first_block,
                )
                .unwrap();
        }
        encoder
            .encode(
                (
                    b"x-fill".to_vec(),
                    vec![b'a'; 4000],
                    HpackEncoder::WITH_INDEXING,
                ),
                &mut first_block,
            )
            .unwrap();

        let mut second_block = Vec::new();
        for (name, value) in [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":authority".as_slice(), b"api.openai.com".as_slice()),
            (b":path".as_slice(), b"/".as_slice()),
        ] {
            encoder
                .encode(
                    (name.to_vec(), value.to_vec(), HpackEncoder::NEVER_INDEXED),
                    &mut second_block,
                )
                .unwrap();
        }
        for _ in 0..20 {
            encoder.encode(62u32, &mut second_block).unwrap();
        }

        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        append_http2_header_frames(&mut request, 1, true, &first_block).unwrap();
        append_http2_header_frames(&mut request, 3, true, &second_block).unwrap();

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http2_limits_concurrent_open_streams() {
        let ip = Ipv4Addr::new(203, 0, 113, 44);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        for i in 0..=MAX_HTTP2_TRACKED_STREAMS {
            append_h2_headers(
                &mut request,
                1 + (i as u32 * 2),
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"api.openai.com"),
                    (b":path", b"/"),
                ],
                false,
            );
        }

        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http2_closed_streams_release_tracking_state() {
        let ip = Ipv4Addr::new(203, 0, 113, 45);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        for i in 0..=MAX_HTTP2_TRACKED_STREAMS {
            append_h2_headers(
                &mut request,
                1 + (i as u32 * 2),
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"api.openai.com"),
                    (b":path", b"/"),
                ],
                true,
            );
        }

        assert!(handler.substitute(&request).is_ok());
    }

    // The HTTP/2 stream-id reuse checks below are ported from #1227
    // (originally authored by Liraz Siri). They fail closed when a client
    // presents a completed stream id as a new request.

    #[test]
    fn tls_intercepted_http2_rejects_reused_stream_id_after_headers_end_stream() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/first"),
            ],
            true,
        );
        handler.substitute(&request).unwrap();

        let mut reused = Vec::new();
        append_h2_headers(
            &mut reused,
            1,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/reused"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );

        assert_eq!(
            handler.substitute(&reused).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http2_rejects_reused_stream_id_after_data_end_stream() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
        let request = h2_request(
            &[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/first"),
            ],
            false,
        );
        handler.substitute(&request).unwrap();

        let mut completed = Vec::new();
        append_http2_frame(
            &mut completed,
            HTTP2_FRAME_DATA,
            HTTP2_FLAG_END_STREAM,
            1,
            b"",
        )
        .unwrap();
        handler.substitute(&completed).unwrap();

        let mut reused = Vec::new();
        append_h2_headers(
            &mut reused,
            1,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/reused"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );

        assert_eq!(
            handler.substitute(&reused).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn tls_intercepted_http2_allows_higher_stream_id_after_close() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
        let request = h2_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/first"),
            ],
            true,
        );
        handler.substitute(&request).unwrap();

        let mut next = Vec::new();
        append_h2_headers(
            &mut next,
            3,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.openai.com"),
                (b":path", b"/next"),
                (b"authorization", b"Bearer $KEY"),
            ],
            true,
        );

        let output = handler.substitute(&next).unwrap();
        let mut framed = HTTP2_PREFACE.to_vec();
        framed.extend_from_slice(&output);
        let headers = decode_first_h2_headers(&framed);
        assert_eq!(
            h2_header_value(&headers, b"authorization"),
            "Bearer real-secret"
        );
    }

    #[test]
    fn chunked_body_internal_terminator_bytes_do_not_end_request() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let chunk1 = b"POST /a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        handler.substitute(chunk1).unwrap();

        let mut chunk2 = b"B\r\nAA\r\n0\r\n\r\nBB\r\n0\r\n\r\n".to_vec();
        chunk2.extend_from_slice(b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\n\r\n");

        let out = handler.substitute(&chunk2).unwrap();

        let mut expected = b"B\r\nAA\r\n0\r\n\r\nBB\r\n0\r\n\r\n".to_vec();
        expected.extend_from_slice(
            b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\n\r\n",
        );
        assert_eq!(out.as_ref(), expected.as_slice());
    }

    #[test]
    fn split_chunked_terminator_resumes_next_request() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "example.com")]);
        let mut handler = SecretsHandler::new(&config, "example.com", true);

        let chunk1 = b"POST /a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        handler.substitute(chunk1).unwrap();

        let chunk2 = b"5\r\nhello\r\n0\r";
        let out2 = handler.substitute(chunk2).unwrap();
        assert_eq!(out2.as_ref(), chunk2.as_slice());

        let mut chunk3 = b"\n\r\n".to_vec();
        chunk3.extend_from_slice(b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\n\r\n");

        let out3 = handler.substitute(&chunk3).unwrap();

        let mut expected = b"\n\r\n".to_vec();
        expected.extend_from_slice(
            b"GET /b HTTP/1.1\r\nHost: example.com\r\nAuth: real-secret\r\n\r\n",
        );
        assert_eq!(out3.as_ref(), expected.as_slice());
    }

    /// Frames carrying `block` as one request header block on `stream_id`,
    /// split across HEADERS and CONTINUATION when `split_at` falls inside it.
    fn append_h2_raw_block(out: &mut Vec<u8>, stream_id: u32, block: &[u8], split_at: usize) {
        let end = HTTP2_FLAG_END_HEADERS | HTTP2_FLAG_END_STREAM;
        if split_at == 0 || split_at >= block.len() {
            append_http2_frame(out, HTTP2_FRAME_HEADERS, end, stream_id, block).unwrap();
            return;
        }
        let (head, tail) = block.split_at(split_at);
        append_http2_frame(
            out,
            HTTP2_FRAME_HEADERS,
            HTTP2_FLAG_END_STREAM,
            stream_id,
            head,
        )
        .unwrap();
        append_http2_frame(out, HTTP2_FRAME_CONTINUATION, end, stream_id, tail).unwrap();
    }

    #[test]
    fn http2_malformed_hpack_block_is_blocked() {
        // Each block made httlib-hpack 0.1.3 index out of bounds, which aborts
        // the sandbox process in release builds (`panic = "abort"`).
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        for block in PANICKING_BLOCKS {
            for split_at in 0..block.len() {
                let mut request = HTTP2_PREFACE.to_vec();
                append_h2_raw_block(&mut request, 1, block, split_at);
                let handlers = [
                    SecretsHandler::new(&config, "a.example", false),
                    SecretsHandler::new(&config, "a.example", true),
                    // A domain egress rule alone installs a handler on plain
                    // TCP, with no secrets configured.
                    plain_http_policy_handler(&make_config(Vec::new())),
                ];
                for mut handler in handlers {
                    assert_eq!(
                        handler.substitute(&request).unwrap_err(),
                        SecretViolationAction::Block,
                        "{block:02x?} split at {split_at}"
                    );
                }
            }
        }
    }

    #[test]
    fn http2_random_header_blocks_never_panic() {
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let request_prefix = encode_h2_header_block(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"a.example"),
            (b":path", b"/"),
        ]);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut processed = [0usize; 3];
        for _ in 0..500 {
            // Up to three requests on one connection, so later blocks decode
            // against dynamic-table entries added by earlier ones. Half of the
            // blocks start with a valid request, so they also reach the checks
            // that run after decoding.
            let mut request = HTTP2_PREFACE.to_vec();
            append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
            for stream_id in [1, 3, 5].into_iter().take(1 + rng.below(3)) {
                let mut block = Vec::new();
                if rng.below(2) == 0 {
                    block.extend_from_slice(&request_prefix);
                }
                block.extend(random_block(&mut rng));
                let split_at = rng.below(block.len() + 1);
                append_h2_raw_block(&mut request, stream_id, &block, split_at);
            }
            let handlers = [
                SecretsHandler::new(&config, "a.example", false),
                SecretsHandler::new(&config, "a.example", true),
                plain_http_policy_handler(&make_config(Vec::new())),
            ];
            for (index, mut handler) in handlers.into_iter().enumerate() {
                if handler.substitute(&request).is_ok() {
                    processed[index] += 1;
                }
            }
        }
        // Coverage witness: a parser regression that rejected every flight
        // early would otherwise leave this test passing without exercising the
        // decode path. Each handler variant must process at least one request.
        for (index, count) in processed.iter().enumerate() {
            assert!(
                *count > 0,
                "handler {index} never processed a random request successfully"
            );
        }
    }

    #[test]
    fn http2_dynamic_table_reference_across_streams_is_decoded() {
        // Deterministic later-stream dynamic reference: stream 1 inserts
        // `x-a: 1` with incremental indexing, so index 62 names it; stream 3
        // sends only `be` (indexed field 62). A successful decode proves the
        // dynamic table carries across streams instead of every flight being
        // rejected before it can reference an earlier entry.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let fields: [(&[u8], &[u8]); 4] = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"a.example"),
            (b":path", b"/"),
        ];
        let mut request_block = encode_h2_header_block(&fields);
        request_block.extend_from_slice(&[0x40, 0x03, b'x', b'-', b'a', 0x01, b'1']);
        let mut reference_block = encode_h2_header_block(&fields);
        reference_block.push(0xbe);

        let mut handler = SecretsHandler::new(&config, "a.example", false);
        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        append_http2_header_frames(&mut request, 1, true, &request_block).unwrap();
        handler.substitute(&request).unwrap();

        let mut next = Vec::new();
        append_http2_header_frames(&mut next, 3, true, &reference_block).unwrap();
        let mut output = HTTP2_PREFACE.to_vec();
        output.extend_from_slice(&handler.substitute(&next).unwrap());
        assert_eq!(
            h2_header_value(&decode_first_h2_headers(&output), b"x-a"),
            "1"
        );
    }

    #[test]
    fn tls_intercepted_http2_output_is_unchanged_for_indexed_guest_blocks() {
        let ip = Ipv4Addr::new(203, 0, 113, 45);
        let shared = SharedState::new(16);
        cache_host(&shared, "api.openai.com", ip);
        let config = make_config(vec![make_secret("$KEY", "real-secret", "api.openai.com")]);
        let mut handler =
            SecretsHandler::new_tls_intercepted(&config, "api.openai.com", IpAddr::V4(ip), &shared);

        // The guest indexes every field (Huffman-coded) in the first block, so
        // the second block is made only of dynamic-table references.
        let flags = HpackEncoder::WITH_INDEXING
            | HpackEncoder::HUFFMAN_NAME
            | HpackEncoder::HUFFMAN_VALUE
            | HpackEncoder::BEST_FORMAT;
        let fields: [(&[u8], &[u8]); 5] = [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"api.openai.com"),
            (b":path", b"/"),
            (b"authorization", b"Bearer $KEY"),
        ];
        let mut encoder = HpackEncoder::with_dynamic_size(4096);
        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        for stream_id in [1, 3] {
            let mut block = Vec::new();
            for (name, value) in fields {
                encoder
                    .encode((name.to_vec(), value.to_vec(), flags), &mut block)
                    .unwrap();
            }
            if stream_id == 3 {
                assert!(block.iter().all(|octet| octet & 0x80 != 0), "{block:02x?}");
            }
            append_http2_header_frames(&mut request, stream_id, true, &block).unwrap();
        }

        let output = handler.substitute(&request).unwrap().into_owned();

        // Every output field is a never-indexed literal with raw strings, so
        // the bytes do not depend on how the guest encoded its block.
        let mut substituted = fields;
        substituted[4].1 = b"Bearer real-secret";
        let mut expected = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut expected, 0x4, 0, 0, &[]).unwrap();
        append_h2_headers(&mut expected, 1, &substituted, true);
        append_h2_headers(&mut expected, 3, &substituted, true);
        assert_eq!(output, expected);
    }

    #[test]
    fn http2_size_update_only_trailer_block_is_accepted_and_applied() {
        // A trailer block may hold only table size updates (RFC 7541 §4.2).
        // The request adds `x-a: 1` to the guest's dynamic table; `be` in the
        // next request refers to it. `20` (size 0) evicts it, so that
        // reference must fail after the update and succeed without it.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let fields: [(&[u8], &[u8]); 4] = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"a.example"),
            (b":path", b"/"),
        ];
        let mut request_block = encode_h2_header_block(&fields);
        request_block.extend_from_slice(&[0x40, 0x03, b'x', b'-', b'a', 0x01, b'1']);
        let mut next_block = encode_h2_header_block(&fields);
        next_block.push(0xbe);

        for (trailer, evicted) in [
            (&[][..], false),
            (&[0x20][..], true),
            (&[0x20, 0x3f, 0xe1, 0x1f][..], true),
        ] {
            let mut handler = SecretsHandler::new(&config, "a.example", false);
            let mut request = HTTP2_PREFACE.to_vec();
            append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
            append_http2_header_frames(&mut request, 1, false, &request_block).unwrap();
            append_http2_header_frames(&mut request, 1, true, trailer).unwrap();
            let output = handler.substitute(&request).unwrap().into_owned();
            // The trailer is forwarded as an empty header block.
            let mut empty_trailer = Vec::new();
            append_http2_header_frames(&mut empty_trailer, 1, true, &[]).unwrap();
            assert!(output.ends_with(&empty_trailer), "{trailer:02x?}");

            let mut next = Vec::new();
            append_http2_header_frames(&mut next, 3, true, &next_block).unwrap();
            let result = handler.substitute(&next);
            if evicted {
                assert_eq!(
                    result.unwrap_err(),
                    SecretViolationAction::Block,
                    "{trailer:02x?}"
                );
            } else {
                let mut output = HTTP2_PREFACE.to_vec();
                output.extend_from_slice(&result.unwrap());
                assert_eq!(
                    h2_header_value(&decode_first_h2_headers(&output), b"x-a"),
                    "1"
                );
            }
        }
    }

    #[test]
    fn http2_header_block_limit_is_64_kib_across_continuation_frames() {
        // A trailer has no pseudo-header fields, so one raw literal can fill
        // the block while its decoded size (name + value + 4) stays below the
        // decoded-size limit. The block is sent as HEADERS plus three 16 KiB
        // CONTINUATION frames.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        for extra in [0, 1] {
            let mut request = h2_request(
                &[
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"a.example"),
                    (b":path", b"/"),
                ],
                false,
            );
            let value = vec![b'v'; 64 * 1024 - 12 + extra];
            let block = encode_h2_header_block(&[(b"x-fill", &value)]);
            assert_eq!(block.len(), MAX_HTTP2_HEADER_BLOCK_BYTES + extra);
            append_http2_header_frames(&mut request, 1, true, &block).unwrap();

            let mut handler = SecretsHandler::new(&config, "a.example", false);
            let result = handler.substitute(&request);
            if extra == 0 {
                // Re-encoding uses the same never-indexed raw literals.
                assert_eq!(result.unwrap().into_owned(), request);
            } else {
                assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
            }
        }
    }

    /// A request header block with the four pseudo-headers followed by one
    /// `a: <value>` field whose value is Huffman-compressed. The decoded value
    /// is exactly `value_len` bytes, so the caller controls the decoder's
    /// decoded-size total. `b'a'` has a 5-bit Huffman code (the shortest), so
    /// even a 100,000-byte value compresses to about 62.5 KiB and stays under
    /// the 64 KiB block cap.
    fn h2_request_block_with_huffman_value(value_len: usize) -> Vec<u8> {
        let mut block = encode_h2_header_block(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"a.example"),
            (b":path", b"/"),
        ]);
        let mut encoder = HpackEncoder::with_dynamic_size(4096);
        encoder
            .encode(
                (
                    b"a".to_vec(),
                    vec![b'a'; value_len],
                    HpackEncoder::NEVER_INDEXED | HpackEncoder::HUFFMAN_VALUE,
                ),
                &mut block,
            )
            .unwrap();
        block
    }

    /// A trailer block of `unit` repetitions filled to the 64 KiB block cap.
    fn h2_size_update_storm_block(unit: &[u8]) -> Vec<u8> {
        let mut block = Vec::new();
        while block.len() + unit.len() <= MAX_HTTP2_HEADER_BLOCK_BYTES {
            block.extend_from_slice(unit);
        }
        block
    }

    #[test]
    fn http2_header_field_count_boundary_is_1024() {
        // The field limit is checked before each field is pushed, so exactly
        // 1,024 fields decode and the 1,025th blocks.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        for (extra, accepted) in [(1020usize, true), (1021, false)] {
            let mut fields: Vec<(&[u8], &[u8])> = vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"a.example"),
                (b":path", b"/"),
            ];
            for _ in 0..extra {
                fields.push((b"x-a", b"1"));
            }
            let request = h2_request(&fields, true);
            let mut handler = SecretsHandler::new(&config, "a.example", false);
            let result = handler.substitute(&request);
            if accepted {
                assert!(result.is_ok(), "1,024 fields must be accepted");
            } else {
                assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
            }
        }
    }

    #[test]
    fn http2_decoded_size_boundary_is_exact_for_huffman_values() {
        // Decoded size is `name + value + 4` per field; the four pseudo-headers
        // contribute 63 bytes, so value length 65,468 reaches exactly 65,536
        // and 65,469 reaches 65,537. Both Huffman-compressed blocks are far
        // below the 64 KiB block cap, so only the decoded-size check decides.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        for (value_len, accepted) in [(65_468usize, true), (65_469, false)] {
            let block = h2_request_block_with_huffman_value(value_len);
            assert!(block.len() <= MAX_HTTP2_HEADER_BLOCK_BYTES);
            let mut request = HTTP2_PREFACE.to_vec();
            append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
            append_http2_header_frames(&mut request, 1, true, &block).unwrap();
            let mut handler = SecretsHandler::new(&config, "a.example", false);
            let result = handler.substitute(&request);
            if accepted {
                assert!(result.is_ok(), "decoded size at the limit must be accepted");
            } else {
                assert_eq!(result.unwrap_err(), SecretViolationAction::Block);
            }
        }
    }

    #[test]
    fn http2_block_under_the_cap_can_expand_past_the_decoded_limit() {
        // A block under the 64 KiB cap can still expand past 64 KiB decoded: a
        // ~62.5 KiB Huffman value decodes to 100,000 bytes, so only the
        // decoded-size check can reject it.
        let block = h2_request_block_with_huffman_value(100_000);
        assert!(block.len() <= MAX_HTTP2_HEADER_BLOCK_BYTES);
        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        append_http2_header_frames(&mut request, 1, true, &block).unwrap();
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let mut handler = SecretsHandler::new(&config, "a.example", false);
        assert_eq!(
            handler.substitute(&request).unwrap_err(),
            SecretViolationAction::Block
        );
    }

    #[test]
    fn http2_size_update_storm_is_bounded_and_terminates() {
        // Pre-existing behaviour, not introduced by the guard: `httlib-hpack`
        // drains the front of its buffer once per representation, so a 64 KiB
        // block that is almost all one-byte size updates moves on the order of
        // 2 GiB and costs time quadratic in the capped block size. The guard
        // itself is linear and allocation-free. This pins that the handler
        // still completes with bounded decoder state; in a debug build 64 KiB
        // takes about 40 ms.
        let config = make_config(vec![make_secret("$KEY", "real-secret", "a.example")]);
        let request_block = encode_h2_header_block(&[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"a.example"),
            (b":path", b"/"),
        ]);

        // Size-update-only trailers: `20` (size 0) and alternating 0/4096.
        for unit in [&[0x20u8][..], &[0x20, 0x3f, 0xe1, 0x1f][..]] {
            let trailer = h2_size_update_storm_block(unit);
            let mut handler = SecretsHandler::new(&config, "a.example", false);
            let mut request = HTTP2_PREFACE.to_vec();
            append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
            append_http2_header_frames(&mut request, 1, false, &request_block).unwrap();
            append_http2_header_frames(&mut request, 1, true, &trailer).unwrap();
            let output = handler.substitute(&request).unwrap();
            // A trailer of size updates decodes to no fields and is forwarded
            // as an empty header block.
            let mut empty_trailer = Vec::new();
            append_http2_header_frames(&mut empty_trailer, 1, true, &[]).unwrap();
            assert!(output.ends_with(&empty_trailer), "{unit:02x?}");
        }

        // Updates interspersed with indexed fields, as one request block: the
        // pseudo-headers plus indexed `cookie` fields (every 64 bytes) and `20`
        // updates filling the rest. The field count stays under the 1,024
        // limit and the decoded size under 64 KiB, so the whole block decodes.
        let mut interspersed = request_block;
        let mut fields = 4usize;
        while interspersed.len() < MAX_HTTP2_HEADER_BLOCK_BYTES {
            if fields < MAX_HTTP2_HEADER_FIELDS && interspersed.len().is_multiple_of(64) {
                // `a0` indexes static-table entry 32 (`cookie`).
                interspersed.push(0xa0);
                fields += 1;
            } else {
                interspersed.push(0x20);
            }
        }
        let mut handler = SecretsHandler::new(&config, "a.example", false);
        let mut request = HTTP2_PREFACE.to_vec();
        append_http2_frame(&mut request, 0x4, 0, 0, &[]).unwrap();
        append_http2_header_frames(&mut request, 1, true, &interspersed).unwrap();
        assert!(handler.substitute(&request).is_ok());
    }

    #[test]
    fn non_http_ascii_first_line_never_receives_secret_substitution() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);

        // Single write without \r\n\r\n.
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
        let payload = b"SSH-2.0-OpenSSH_9.0\r\nAuthorization: Bearer $KEY\r\n";
        assert_eq!(handler.substitute(payload).unwrap().as_ref(), payload);

        // Split writes: banner first, then placeholder line without \r\n\r\n.
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
        assert_eq!(
            handler
                .substitute(b"SSH-2.0-OpenSSH_9.0\r\n")
                .unwrap()
                .as_ref(),
            b"SSH-2.0-OpenSSH_9.0\r\n"
        );
        assert_eq!(
            handler
                .substitute(b"Authorization: Bearer $KEY\r\n")
                .unwrap()
                .as_ref(),
            b"Authorization: Bearer $KEY\r\n"
        );

        // Non-HTTP first line even with \r\n\r\n in the stream.
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
        let with_crlf_crlf = b"SSH-2.0-OpenSSH_9.0\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(with_crlf_crlf).unwrap().as_ref(),
            with_crlf_crlf
        );
    }

    #[test]
    fn non_http_three_token_first_line_is_not_buffered_as_http() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let payload = b"SSH-2.0-OpenSSH_9.0 foo bar\r\nAuthorization: Bearer $KEY\r\n";
        assert_eq!(handler.substitute(payload).unwrap().as_ref(), payload);
    }

    #[test]
    fn bare_cr_and_lf_http_heads_are_rejected_in_every_mode() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);
        let cases: &[&[u8]] = &[
            b"GET / HTTP/1.1\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
            b"GET / HTTP/1.1\rHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: api.openai.com\nAuthorization: Bearer $KEY\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: api.openai.com\rAuthorization: Bearer $KEY\r\n\r\n",
            b"GET /v1\rHTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
            b"GET /v1\nHTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        ];

        for require_http in [false, true] {
            for request in cases {
                let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
                if require_http {
                    handler = handler.with_require_http(true);
                }
                assert_eq!(
                    handler.substitute(request).unwrap_err(),
                    SecretViolationAction::Block,
                    "request {:?} must be rejected (require_http={require_http})",
                    String::from_utf8_lossy(request)
                );
                let response = handler
                    .http1_bad_request_response()
                    .expect("malformed HTTP head must retain a 400 response");
                let text = String::from_utf8_lossy(&response);
                assert!(text.starts_with("HTTP/1.1 400"), "{text}");
                assert!(!text.contains("real-secret"));
            }
        }
    }

    #[test]
    fn split_bare_lf_and_credentialed_smuggling_are_rejected() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);

        let mut split = SecretsHandler::new(&config, "api.openai.com", true);
        assert!(
            split
                .substitute(b"POST /v1 HTTP/1.1\r\nHost: api.openai.com\r\nX: ")
                .is_ok()
        );
        assert_eq!(
            split.substitute(b"a\nx-api-key: $KEY\r\n\r\n").unwrap_err(),
            SecretViolationAction::Block
        );
        let response = split.http1_bad_request_response().expect("400 response");
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 400"), "{text}");
        assert!(!text.contains("real-secret"));

        let mut trailing_cr = SecretsHandler::new(&config, "api.openai.com", true);
        assert!(
            trailing_cr
                .substitute(
                    b"GET / HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r"
                )
                .is_ok()
        );
        let output = trailing_cr.substitute(b"\n\r\n").unwrap();
        assert!(
            String::from_utf8_lossy(&output).contains("real-secret"),
            "valid trailing CR split must still substitute"
        );

        let mut credentialed = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let malformed = b"GET / HTTP/1.1\nHost: api.example.com\r\nx-api-key: sk-secret\r\n\r\n";
        assert_eq!(
            credentialed.substitute(malformed).unwrap_err(),
            SecretViolationAction::Block
        );
        let response = credentialed
            .http1_bad_request_response()
            .expect("credentialed malformed request must produce 400");
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 400"), "{text}");
        assert!(!text.contains("sk-secret"));
    }

    #[test]
    fn bare_cr_and_lf_in_request_body_are_substituted_not_rejected() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);
        let body = b"line1\nline2\rcarriage";
        let request = [
            b"POST /v1 HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\nContent-Length: 20\r\n\r\n".as_slice(),
            body,
        ]
        .concat();

        for require_http in [false, true] {
            let mut handler = if require_http {
                SecretsHandler::new_tls_intercepted_via_connect(&config, "api.openai.com")
                    .with_require_http(true)
            } else {
                SecretsHandler::new(&config, "api.openai.com", true)
            };
            let output = handler.substitute(&request).unwrap();
            let text = String::from_utf8_lossy(&output);
            assert!(text.contains("real-secret"), "credential must substitute");
            assert!(output.ends_with(body), "body bytes must be preserved");
            assert!(handler.http1_bad_request_response().is_none());
        }
    }

    #[test]
    fn whitespace_before_colon_in_header_names_is_rejected_in_every_mode() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);
        let cases: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length : 0\r\nAuthorization: Bearer $KEY\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding : chunked\r\nAuthorization: Bearer $KEY\r\n\r\n0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: api.openai.com\r\nX-Header : value\r\nAuthorization: Bearer $KEY\r\n\r\n",
        ];

        for require_http in [false, true] {
            for request in cases {
                let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
                if require_http {
                    handler = handler.with_require_http(true);
                }
                assert_eq!(
                    handler.substitute(request).unwrap_err(),
                    SecretViolationAction::Block,
                    "request {:?} must be rejected (require_http={require_http})",
                    String::from_utf8_lossy(request)
                );
                let response = handler
                    .http1_bad_request_response()
                    .expect("malformed header name must produce a first-request 400");
                let text = String::from_utf8_lossy(&response);
                assert!(text.starts_with("HTTP/1.1 400"), "{text}");
                assert!(!text.contains("real-secret"));
            }
        }
    }

    #[test]
    fn credentialed_smuggling_with_whitespace_before_colon_is_blocked() {
        let mut handler = creds_handler(vec![resolved_credential("sk-secret")], 443);
        let request = b"GET /first HTTP/1.1\r\nHost: api.example.com\r\nContent-Length : 0\r\n\r\nGET /second HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        assert_eq!(
            handler.substitute(request).unwrap_err(),
            SecretViolationAction::Block
        );
        let response = handler
            .http1_bad_request_response()
            .expect("malformed credentialed request must produce a first-request 400");
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 400"), "{text}");
        assert!(!text.contains("sk-secret"));
    }

    #[test]
    fn chunked_bare_cr_lf_in_metadata_is_rejected() {
        let cases: &[&[u8]] = &[
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\nfoo\r\nhello\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\rfoo\r\nhello\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\nb\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\rb\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer : a\r\n\r\n",
        ];

        for body_substitution in [false, true] {
            for request in cases {
                let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
                secret.substitution.body = body_substitution;
                let config = make_config(vec![secret]);
                let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
                assert_eq!(
                    handler.substitute(request).unwrap_err(),
                    SecretViolationAction::Block,
                    "request {:?} must be rejected (body_substitution={body_substitution})",
                    String::from_utf8_lossy(request)
                );
            }
        }
    }

    #[test]
    fn chunked_unterminated_bare_cr_lf_in_metadata_is_rejected() {
        let cases: &[&[u8]] = &[
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n5\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n5\rhello",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: a\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: a\rDELETE / HTTP/1.1\r\nHost: other.example\r\n\r\n",
        ];

        for body_substitution in [false, true] {
            for request in cases {
                let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
                secret.substitution.body = body_substitution;
                let config = make_config(vec![secret]);
                let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
                assert_eq!(
                    handler.substitute(request).unwrap_err(),
                    SecretViolationAction::Block,
                    "request {:?} must be rejected before forwarding (body_substitution={body_substitution})",
                    String::from_utf8_lossy(request)
                );
            }
        }
    }

    #[test]
    fn chunk_size_with_leading_plus_is_rejected() {
        let cases: &[&[u8]] = &[
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n+0\r\n\r\n",
        ];

        for body_substitution in [false, true] {
            for request in cases {
                let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
                secret.substitution.body = body_substitution;
                let config = make_config(vec![secret]);
                let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
                assert_eq!(
                    handler.substitute(request).unwrap_err(),
                    SecretViolationAction::Block,
                    "request {:?} must be rejected (body_substitution={body_substitution})",
                    String::from_utf8_lossy(request)
                );
            }
        }
    }

    #[test]
    fn http_header_value_bytes_and_folded_lines_pass_without_host_and_connect() {
        let mut secret = make_secret("$KEY", "real-secret", "api.example.com");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let cases: &[(&[u8], bool)] = &[
            (b"GET / HTTP/1.1\r\nUser-Agent: caf\xe9\r\n\r\n", false),
            (
                b"GET / HTTP/1.1\r\nX-Note: first\r\n second\r\n\tthird\r\n\r\n",
                false,
            ),
            (
                b"CONNECT api.example.com:443 HTTP/1.1\r\nUser-Agent: caf\xe9\r\n\r\n",
                true,
            ),
            (
                b"CONNECT api.example.com:443 HTTP/1.1\r\nX-Note: first\r\n second\r\n\r\n",
                true,
            ),
        ];

        for (request, connect) in cases {
            let mut handler = if *connect {
                SecretsHandler::new_plain_http_untrusted_metadata(&config)
            } else {
                SecretsHandler::new_plain_http_invalid_host(&config)
            };
            let output = handler.substitute(request).unwrap();
            assert_eq!(output.as_ref(), *request);
            assert!(handler.http1_bad_request_response().is_none());
        }
    }

    #[test]
    fn hostile_framing_is_still_rejected_for_plain_and_connect_handlers() {
        let mut secret = make_secret("$KEY", "real-secret", "api.example.com");
        secret.require_tls_identity = false;
        let config = make_config(vec![secret]);
        let cases: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nUser-Agent: caf\xe9\r\nX-Header : value\r\n\r\n",
            b"GET / HTTP/1.1\r\nUser-Agent: caf\xe9\nHost: api.example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\n continuation\r\n\r\n",
            b"GET / HTTP/1.1\r\nNoColon\r\n\r\n",
        ];

        for request in cases {
            for connect in [false, true] {
                let mut handler = if connect {
                    SecretsHandler::new_plain_http_untrusted_metadata(&config)
                } else {
                    SecretsHandler::new_plain_http_invalid_host(&config)
                };
                assert_eq!(
                    handler.substitute(request).unwrap_err(),
                    SecretViolationAction::Block,
                    "request {:?} must stay rejected (connect={connect})",
                    String::from_utf8_lossy(request)
                );
            }
        }
    }

    #[test]
    fn valid_chunked_extensions_and_trailers_still_pass() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.substitution.body = true;
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);

        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n4;foo=bar\r\n$KEY\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let output = handler.substitute(input).unwrap().into_owned();
        assert!(!output.windows(b"$KEY".len()).any(|w| w == b"$KEY"));
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("X-Trailer: ok\r\n\r\n"), "{text}");
        let (_, body) = split_http_body(&output);
        let (decoded, trailers, consumed) = decode_chunked_payload(body);
        assert_eq!(decoded, b"real-secret");
        assert_eq!(trailers, b"X-Trailer: ok\r\n\r\n");
        assert_eq!(consumed, body.len());

        let mut header_secret = make_secret("$KEY", "real-secret", "api.openai.com");
        header_secret.substitution.body = false;
        let header_config = make_config(vec![header_secret]);
        let mut passthrough = SecretsHandler::new(&header_config, "api.openai.com", true);
        let input = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let output = passthrough.substitute(input).unwrap();
        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("Authorization: Bearer real-secret\r\n"),
            "{text}"
        );
        assert!(
            text.contains("5;foo=bar\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n"),
            "{text}"
        );
    }

    #[test]
    fn valid_first_request_then_malformed_second_does_not_emit_400() {
        let mut secret = make_secret("$KEY", "real-secret", "api.openai.com");
        secret.passthrough_hosts = vec![HostPattern::Exact("api.openai.com".into())];
        let config = make_config(vec![secret]);
        let mut handler = SecretsHandler::new(&config, "api.openai.com", true);
        let input = b"GET /first HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\n\r\nGET /second HTTP/1.1\nHost: api.openai.com\r\nAuthorization: Bearer $KEY\r\n\r\n";
        assert_eq!(
            handler.substitute(input).unwrap_err(),
            SecretViolationAction::Block
        );
        assert!(
            handler.http1_bad_request_response().is_none(),
            "a malformed second request must not synthesize a 400 for the first request"
        );
    }

    #[test]
    fn empty_header_block_is_blocked_when_require_http_is_enabled() {
        let mut handler = SecretsHandler::new(&SecretsConfig::default(), "api.openai.com", true)
            .with_require_http(true);
        assert_eq!(
            handler.substitute(b"\r\n\r\n").unwrap_err(),
            SecretViolationAction::Block
        );
    }
}
