//! Per-connection interceptor state machine.
//!
//! The proxy feeds each decrypted, post-secret-substitution plaintext chunk
//! to [`Interceptor::process_chunk`]. A policed connection gets exactly one
//! framed, approved request:
//!
//! - **Pristine.** Haven't seen any data yet. On first chunk, either latch to
//!   `Forwarding` (unpoliced SNI / inactive config) or start evaluating the
//!   request head (policed SNI).
//! - **Forwarding.** Terminal fast path: no rule can ever match this SNI, or
//!   interception is inactive. Pass every chunk through unchanged forever.
//! - **AwaitingHead.** Policed SNI, waiting for the complete header block.
//!   Bytes are held, never forwarded, until `\r\n\r\n` arrives.
//! - **Buffering.** The head was parsed strictly and a rule matched. Accumulate
//!   until the hook can be dispatched (full body for non-streaming rules, or
//!   immediately for `dispatch_on_headers` rules).
//! - **SingleRequestBody.** An approved length-framed body is still streaming.
//! - **SingleRequestChunked.** An approved chunked body is still streaming;
//!   the incremental scanner tracks the exact terminating boundary.
//! - **SingleRequestComplete.** The one allowed request was fully forwarded.
//!   Any later guest plaintext is refused, never forwarded.
//! - **Refused.** Terminal: malformed framing, a hook refusal, a 413, or
//!   protocol failure. Later chunks error and never forward.
//!
//! The proxy refuses later guest plaintext before secret substitution once a
//! final verdict has been delivered; this state machine independently refuses
//! trailing bytes in the same chunk as the terminating boundary.

use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use super::config::{InterceptConfig, InterceptRule};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Wall-clock cap on one hook invocation. The hook runs on the host, so an
/// unbounded one lets the guest pin a host core per connection.
const HOOK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

/// Maximum hex digits accepted in one chunk-size line.
const MAX_CHUNK_SIZE_DIGITS: usize = 16;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// What the proxy should do with the chunk it just fed in.
#[derive(Debug)]
pub(crate) enum Verdict {
    /// Forward the current chunk and keep reading request bytes.
    Forward,
    /// Forward the current chunk as the last bytes of the allowed request.
    ForwardCurrentFinal,
    /// Forward previously held bytes plus the current chunk, and keep reading.
    ForwardBuffered(Vec<u8>),
    /// Forward previously held bytes plus the current chunk as the last bytes
    /// of the allowed request.
    ForwardBufferedFinal(Vec<u8>),
    /// Hold this chunk; the interceptor is still accumulating bytes and will
    /// decide what to do later. The caller must not forward this chunk.
    Hold,
    /// Send `response` back to the guest and close the connection.
    Intercept(Vec<u8>),
}

/// Per-connection interceptor state.
pub(crate) struct Interceptor {
    config: InterceptConfig,
    sni: String,
    state: State,
}

enum State {
    Pristine,
    Forwarding,
    AwaitingHead {
        accumulated: Vec<u8>,
    },
    Buffering {
        rule: InterceptRule,
        accumulated: Vec<u8>,
        parsed: ParsedHead,
        body_start: usize,
    },
    SingleRequestBody {
        remaining: usize,
    },
    SingleRequestChunked {
        scanner: ChunkedBodyScanner,
    },
    SingleRequestComplete,
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    /// No `Content-Length` and no `Transfer-Encoding` (an implicit empty body).
    Empty,
    /// Exactly one decimal `Content-Length` with this value.
    Length(usize),
    /// Exactly one `Transfer-Encoding: chunked` and no `Content-Length`.
    Chunked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHead {
    method: String,
    target: String,
    host: String,
    framing: BodyFraming,
}

#[derive(Debug)]
struct HeadError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkOutcome {
    Incomplete,
    Complete,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChunkScan {
    consumed: usize,
    outcome: ChunkOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChunkScanState {
    SizeLine {
        digits: usize,
        value: usize,
        saw_cr: bool,
    },
    Data {
        remaining: usize,
    },
    DataCrlf {
        saw_cr: bool,
    },
    LastCrlf {
        saw_cr: bool,
    },
    Complete,
    Invalid,
}

/// Incremental chunk-framing scanner. The grammar here must stay in lockstep
/// with agent-vm's `scan_chunk_prefix`
/// (`crates/agent-vm/src/intercept_hook/smart_http.rs`), which validates the
/// same framing on the buffered body prefix before the hook runs; the proxy
/// scanner owns completion beyond that prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChunkedBodyScanner {
    state: ChunkScanState,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Interceptor {
    pub(crate) fn new(config: InterceptConfig, sni: &str) -> Self {
        Self {
            config,
            sni: sni.to_ascii_lowercase(),
            state: State::Pristine,
        }
    }

    /// Drive the state machine forward with the next plaintext chunk.
    pub(crate) async fn process_chunk(&mut self, chunk: &[u8]) -> std::io::Result<Verdict> {
        let state = std::mem::replace(&mut self.state, State::Refused);
        match state {
            State::Pristine => {
                self.state = State::Pristine;
                self.process_first_chunk(chunk).await
            }
            State::Forwarding => {
                self.state = State::Forwarding;
                Ok(Verdict::Forward)
            }
            State::AwaitingHead { accumulated } => {
                let mut accumulated = accumulated;
                accumulated.extend_from_slice(chunk);
                self.evaluate_head(accumulated).await
            }
            State::Buffering {
                rule,
                accumulated,
                parsed,
                body_start,
            } => {
                self.state = State::Buffering {
                    rule,
                    accumulated,
                    parsed,
                    body_start,
                };
                self.process_buffer_chunk(chunk).await
            }
            State::SingleRequestBody { remaining } => {
                if chunk.len() > remaining {
                    return Ok(Verdict::Intercept(bad_request_response()));
                }
                let remaining = remaining - chunk.len();
                if remaining == 0 {
                    self.state = State::SingleRequestComplete;
                    Ok(Verdict::ForwardCurrentFinal)
                } else {
                    self.state = State::SingleRequestBody { remaining };
                    Ok(Verdict::Forward)
                }
            }
            State::SingleRequestChunked { mut scanner } => {
                let scan = scanner.consume(chunk);
                match scan.outcome {
                    ChunkOutcome::Invalid => Ok(Verdict::Intercept(bad_request_response())),
                    ChunkOutcome::Complete if scan.consumed != chunk.len() => {
                        Ok(Verdict::Intercept(bad_request_response()))
                    }
                    ChunkOutcome::Complete => {
                        self.state = State::SingleRequestComplete;
                        Ok(Verdict::ForwardCurrentFinal)
                    }
                    ChunkOutcome::Incomplete if scan.consumed != chunk.len() => {
                        Ok(Verdict::Intercept(bad_request_response()))
                    }
                    ChunkOutcome::Incomplete => {
                        self.state = State::SingleRequestChunked { scanner };
                        Ok(Verdict::Forward)
                    }
                }
            }
            State::SingleRequestComplete => Ok(Verdict::Intercept(bad_request_response())),
            State::Refused => Err(after_refusal_error()),
        }
    }

    /// Fail closed when the guest closes before a policed request is complete.
    ///
    /// An approved streaming body that has not reached its boundary left a
    /// partial request upstream; an incomplete head (`AwaitingHead`) or a
    /// still-buffering non-streaming body (`Buffering`) left nothing forwarded
    /// but is still a truncated request, so the relay must error and drop both
    /// halves rather than half-open into the response path. Complete, refused,
    /// pristine, and unpoliced-forwarding states return `Ok` so the
    /// already-started server response can still drain to the guest.
    pub(crate) fn finish_on_guest_eof(&mut self) -> std::io::Result<()> {
        if matches!(
            &self.state,
            State::AwaitingHead { .. }
                | State::Buffering { .. }
                | State::SingleRequestBody { .. }
                | State::SingleRequestChunked { .. }
        ) {
            self.state = State::Refused;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "guest closed during an incomplete intercepted request",
            ));
        }
        Ok(())
    }

    /// First chunk on a connection.
    ///
    /// The fast path — latch to `Forwarding` and stream everything unchanged
    /// — is only safe when no rule could ever match this SNI. On a policed SNI
    /// the connection is single-request: every request is parsed and either
    /// approved with an exact final boundary or refused.
    async fn process_first_chunk(&mut self, chunk: &[u8]) -> std::io::Result<Verdict> {
        if !self.config.is_active() {
            self.state = State::Forwarding;
            return Ok(Verdict::Forward);
        }

        if !self.sni_is_policed() {
            // No rule can ever match this host. Latching is safe and keeps
            // long-lived streaming connections (agent APIs) on the zero-copy path.
            self.state = State::Forwarding;
            return Ok(Verdict::Forward);
        }

        self.evaluate_head(chunk.to_vec()).await
    }

    /// True iff any rule targets this connection's SNI.
    fn sni_is_policed(&self) -> bool {
        self.config
            .rules
            .iter()
            .any(|r| r.host.eq_ignore_ascii_case(&self.sni))
    }

    /// Decide what to do with a request head on a policed SNI, given
    /// everything buffered so far. The head is parsed strictly before rule
    /// matching or any upstream write.
    async fn evaluate_head(&mut self, buf: Vec<u8>) -> std::io::Result<Verdict> {
        let Some(head_end) = find_subsequence(&buf, b"\r\n\r\n") else {
            if buf.len() > self.config.max_request_bytes {
                tracing::warn!(
                    sni = %self.sni,
                    "interceptor: request head exceeded max_request_bytes; refusing",
                );
                self.state = State::Refused;
                return Ok(Verdict::Intercept(too_large_response(
                    self.config.max_request_bytes,
                )));
            }
            self.state = State::AwaitingHead { accumulated: buf };
            return Ok(Verdict::Hold);
        };

        let parsed = match parse_request_head(&buf) {
            Ok(parsed) => parsed,
            Err(_) => {
                tracing::warn!(
                    sni = %self.sni,
                    "interceptor: malformed request head on a policed host; refusing",
                );
                self.state = State::Refused;
                return Ok(Verdict::Intercept(bad_request_response()));
            }
        };

        let body_start = head_end + 4;
        let target = normalize_request_target(&parsed.target).to_owned();
        let Some(rule) = self.find_matching_rule(&parsed.method, &target).cloned() else {
            tracing::warn!(
                sni = %self.sni,
                "interceptor: no rule matched on a policed host; refusing",
            );
            self.state = State::Refused;
            return Ok(Verdict::Intercept(unpoliced_request_response()));
        };

        if !rule.dispatch_on_headers && parsed.framing == BodyFraming::Chunked {
            tracing::warn!(
                sni = %self.sni,
                "interceptor: chunked body is not supported by a buffered rule; refusing",
            );
            self.state = State::Refused;
            return Ok(Verdict::Intercept(bad_request_response()));
        }
        if buf.len() > self.config.max_request_bytes {
            tracing::warn!(
                sni = %self.sni,
                "interceptor: request exceeded max_request_bytes; refusing",
            );
            self.state = State::Refused;
            return Ok(Verdict::Intercept(too_large_response(
                self.config.max_request_bytes,
            )));
        }

        self.state = State::Buffering {
            rule,
            accumulated: buf,
            parsed,
            body_start,
        };
        self.maybe_dispatch().await
    }

    async fn process_buffer_chunk(&mut self, chunk: &[u8]) -> std::io::Result<Verdict> {
        let state = std::mem::replace(&mut self.state, State::Refused);
        let State::Buffering {
            rule,
            mut accumulated,
            parsed,
            body_start,
        } = state
        else {
            self.state = state;
            return Ok(Verdict::Hold);
        };

        if accumulated.len() + chunk.len() > self.config.max_request_bytes {
            tracing::warn!(
                sni = %self.sni,
                "interceptor: request exceeded max_request_bytes; refusing",
            );
            return Ok(Verdict::Intercept(too_large_response(
                self.config.max_request_bytes,
            )));
        }
        accumulated.extend_from_slice(chunk);

        self.state = State::Buffering {
            rule,
            accumulated,
            parsed,
            body_start,
        };
        self.maybe_dispatch().await
    }

    async fn maybe_dispatch(&mut self) -> std::io::Result<Verdict> {
        let state = std::mem::replace(&mut self.state, State::Refused);
        let State::Buffering {
            rule,
            mut accumulated,
            parsed,
            body_start,
        } = state
        else {
            self.state = state;
            return Ok(Verdict::Hold);
        };

        let body_have = accumulated.len().saturating_sub(body_start);
        let streaming = rule.dispatch_on_headers;
        let mut chunk_scanner: Option<ChunkedBodyScanner> = None;
        let mut chunked_complete_at_prefix = false;

        match parsed.framing {
            BodyFraming::Empty => {
                if body_have > 0 {
                    tracing::warn!(
                        sni = %self.sni,
                        "interceptor: request body without framing; refusing",
                    );
                    return Ok(Verdict::Intercept(bad_request_response()));
                }
            }
            BodyFraming::Length(expected) => {
                if body_have > expected {
                    tracing::warn!(
                        sni = %self.sni,
                        "interceptor: request body exceeds Content-Length; refusing",
                    );
                    return Ok(Verdict::Intercept(bad_request_response()));
                }
                if !streaming && body_have < expected {
                    self.state = State::Buffering {
                        rule,
                        accumulated,
                        parsed,
                        body_start,
                    };
                    return Ok(Verdict::Hold);
                }
            }
            BodyFraming::Chunked => {
                if !streaming {
                    return Ok(Verdict::Intercept(bad_request_response()));
                }
                let prefix = &accumulated[body_start..];
                let mut scanner = ChunkedBodyScanner::new();
                let scan = scanner.consume(prefix);
                match scan.outcome {
                    ChunkOutcome::Invalid => {
                        tracing::warn!(
                            sni = %self.sni,
                            "interceptor: malformed chunked body prefix; refusing",
                        );
                        return Ok(Verdict::Intercept(bad_request_response()));
                    }
                    ChunkOutcome::Complete if scan.consumed != prefix.len() => {
                        tracing::warn!(
                            sni = %self.sni,
                            "interceptor: trailing bytes after chunked request prefix; refusing",
                        );
                        return Ok(Verdict::Intercept(bad_request_response()));
                    }
                    ChunkOutcome::Complete => chunked_complete_at_prefix = true,
                    ChunkOutcome::Incomplete if scan.consumed != prefix.len() => {
                        tracing::warn!(
                            sni = %self.sni,
                            "interceptor: chunked prefix scan stopped before its end; refusing",
                        );
                        return Ok(Verdict::Intercept(bad_request_response()));
                    }
                    ChunkOutcome::Incomplete => {}
                }
                chunk_scanner = Some(scanner);
            }
        }

        let request = std::mem::take(&mut accumulated);
        let response = run_hook(
            self.config
                .hook
                .as_ref()
                .expect("is_active() guarantees hook is Some"),
            &self.sni,
            &rule,
            &request,
        )
        .await?;

        let approved = if response.is_empty() {
            request
        } else if response.starts_with(b"HTTP/") {
            return Ok(Verdict::Intercept(response));
        } else {
            if !hook_modified_preserves_request(&response, &parsed, &request[body_start..]) {
                tracing::warn!(
                    sni = %self.sni,
                    "interceptor: hook-modified request changed framing or body; refusing",
                );
                return Ok(Verdict::Intercept(bad_request_response()));
            }
            response
        };

        match parsed.framing {
            BodyFraming::Empty => {
                self.state = State::SingleRequestComplete;
                Ok(Verdict::ForwardBufferedFinal(approved))
            }
            BodyFraming::Length(expected) => {
                let remaining = expected - body_have;
                if remaining == 0 {
                    self.state = State::SingleRequestComplete;
                    Ok(Verdict::ForwardBufferedFinal(approved))
                } else {
                    self.state = State::SingleRequestBody { remaining };
                    Ok(Verdict::ForwardBuffered(approved))
                }
            }
            BodyFraming::Chunked => {
                if chunked_complete_at_prefix {
                    self.state = State::SingleRequestComplete;
                    Ok(Verdict::ForwardBufferedFinal(approved))
                } else {
                    self.state = State::SingleRequestChunked {
                        scanner: chunk_scanner
                            .expect("chunked scanner is seeded for an incomplete prefix"),
                    };
                    Ok(Verdict::ForwardBuffered(approved))
                }
            }
        }
    }

    fn find_matching_rule(&self, method: &str, path: &str) -> Option<&InterceptRule> {
        // Strip query string from path for prefix match.
        let path_no_query = path.split_once('?').map(|(p, _)| p).unwrap_or(path);
        self.config.rules.iter().find(|r| {
            r.host.eq_ignore_ascii_case(&self.sni)
                && r.method == method
                && path_no_query.starts_with(&r.path_prefix)
        })
    }
}

impl ChunkedBodyScanner {
    fn new() -> Self {
        Self {
            state: ChunkScanState::SizeLine {
                digits: 0,
                value: 0,
                saw_cr: false,
            },
        }
    }

    /// Consume framing bytes without storing body bytes. Consumption stops
    /// exactly at `Complete`, so `consumed < chunk.len()` reports trailing data.
    fn consume(&mut self, chunk: &[u8]) -> ChunkScan {
        let mut state = std::mem::replace(&mut self.state, ChunkScanState::Invalid);
        let mut consumed = 0;

        while consumed < chunk.len() {
            match state {
                ChunkScanState::Complete | ChunkScanState::Invalid => break,
                ChunkScanState::SizeLine {
                    digits,
                    value,
                    saw_cr,
                } => {
                    let byte = chunk[consumed];
                    consumed += 1;
                    if saw_cr {
                        if byte == b'\n' {
                            if value == 0 {
                                state = ChunkScanState::LastCrlf { saw_cr: false };
                            } else {
                                state = ChunkScanState::Data { remaining: value };
                            }
                        } else {
                            state = ChunkScanState::Invalid;
                        }
                    } else if byte == b'\r' {
                        if digits == 0 {
                            state = ChunkScanState::Invalid;
                        } else {
                            state = ChunkScanState::SizeLine {
                                digits,
                                value,
                                saw_cr: true,
                            };
                        }
                    } else if let Some(nibble) = hex_nibble(byte) {
                        if digits >= MAX_CHUNK_SIZE_DIGITS {
                            state = ChunkScanState::Invalid;
                        } else if let Some(next) = value
                            .checked_mul(16)
                            .and_then(|current| current.checked_add(nibble as usize))
                        {
                            state = ChunkScanState::SizeLine {
                                digits: digits + 1,
                                value: next,
                                saw_cr: false,
                            };
                        } else {
                            state = ChunkScanState::Invalid;
                        }
                    } else {
                        state = ChunkScanState::Invalid;
                    }
                }
                ChunkScanState::Data { remaining } => {
                    let take = remaining.min(chunk.len() - consumed);
                    consumed += take;
                    let remaining = remaining - take;
                    state = if remaining == 0 {
                        ChunkScanState::DataCrlf { saw_cr: false }
                    } else {
                        ChunkScanState::Data { remaining }
                    };
                }
                ChunkScanState::DataCrlf { saw_cr } => {
                    let byte = chunk[consumed];
                    consumed += 1;
                    if saw_cr {
                        state = if byte == b'\n' {
                            ChunkScanState::SizeLine {
                                digits: 0,
                                value: 0,
                                saw_cr: false,
                            }
                        } else {
                            ChunkScanState::Invalid
                        };
                    } else if byte == b'\r' {
                        state = ChunkScanState::DataCrlf { saw_cr: true };
                    } else {
                        state = ChunkScanState::Invalid;
                    }
                }
                ChunkScanState::LastCrlf { saw_cr } => {
                    let byte = chunk[consumed];
                    consumed += 1;
                    if saw_cr {
                        state = if byte == b'\n' {
                            ChunkScanState::Complete
                        } else {
                            ChunkScanState::Invalid
                        };
                    } else if byte == b'\r' {
                        state = ChunkScanState::LastCrlf { saw_cr: true };
                    } else {
                        state = ChunkScanState::Invalid;
                    }
                }
            }
        }

        let outcome = match state {
            ChunkScanState::Complete => ChunkOutcome::Complete,
            ChunkScanState::Invalid => ChunkOutcome::Invalid,
            _ => ChunkOutcome::Incomplete,
        };
        self.state = state;
        ChunkScan { consumed, outcome }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Invoke the hook subprocess. Pass `request` bytes on stdin, return stdout
/// bytes. Hook environment carries `MSB_INTERCEPT_SNI`,
/// `MSB_INTERCEPT_HOST_RULE`, `MSB_INTERCEPT_METHOD`, and
/// `MSB_INTERCEPT_PATH_PREFIX` so the hook doesn't have to re-parse the
/// request line just to know which rule fired.
async fn run_hook(
    hook: &[String],
    sni: &str,
    rule: &InterceptRule,
    request: &[u8],
) -> std::io::Result<Vec<u8>> {
    let (cmd, args) = hook.split_first().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "intercept hook is empty")
    })?;
    let mut child = Command::new(cmd)
        .args(args)
        .env("MSB_INTERCEPT_SNI", sni)
        .env("MSB_INTERCEPT_HOST_RULE", &rule.host)
        .env("MSB_INTERCEPT_METHOD", &rule.method)
        .env("MSB_INTERCEPT_PATH_PREFIX", &rule.path_prefix)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(request).await?;
        stdin.shutdown().await.ok();
    }

    // Bound the hook. It runs on the HOST, outside the guest's CPU and
    // memory limits, so a request that makes the hook expensive is a
    // host-side DoS the sandbox does not otherwise contain.
    let output = match tokio::time::timeout(HOOK_TIMEOUT, child.wait_with_output()).await {
        Ok(res) => res?,
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("intercept hook exceeded {HOOK_TIMEOUT:?}"),
            ));
        }
    };
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "intercept hook exited with {}",
            output.status
        )));
    }
    Ok(output.stdout)
}

/// Parse a complete policed request head. The caller must have observed
/// `\r\n\r\n`; body bytes after the head are ignored.
fn parse_request_head(buf: &[u8]) -> Result<ParsedHead, HeadError> {
    let head_end = find_subsequence(buf, b"\r\n\r\n").ok_or(HeadError)?;
    let head = &buf[..head_end];

    let mut lines = Vec::new();
    let mut start = 0;
    loop {
        match find_subsequence(&head[start..], b"\r\n") {
            Some(relative) => {
                let end = start + relative;
                lines.push(&head[start..end]);
                start = end + 2;
            }
            None => {
                lines.push(&head[start..]);
                break;
            }
        }
    }

    let request_line = lines.first().ok_or(HeadError)?;
    if request_line.contains(&b'\r') || request_line.contains(&b'\n') {
        return Err(HeadError);
    }
    let (method, target) = parse_request_line(request_line)?;

    let mut host_count = 0usize;
    let mut host: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut transfer_encoding = false;

    for line in &lines[1..] {
        if line.is_empty() || line.contains(&b'\r') || line.contains(&b'\n') {
            return Err(HeadError);
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(HeadError);
        }
        let colon = line
            .iter()
            .position(|&byte| byte == b':')
            .ok_or(HeadError)?;
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&byte| is_token_byte(byte)) {
            return Err(HeadError);
        }
        let raw_value = &line[colon + 1..];
        if !raw_value
            .iter()
            .all(|&byte| is_valid_header_value_byte(byte))
        {
            return Err(HeadError);
        }
        let value = trim_ows(raw_value);

        if name.eq_ignore_ascii_case(b"host") {
            host_count += 1;
            if host_count > 1 || !is_valid_host(value) {
                return Err(HeadError);
            }
            // `is_valid_host` already restricted the value to ASCII, so the
            // UTF-8 conversion below cannot fail for an accepted host.
            host = Some(
                std::str::from_utf8(value)
                    .map_err(|_| HeadError)?
                    .to_owned(),
            );
        } else if name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() || value.is_empty() {
                return Err(HeadError);
            }
            let mut parsed = 0usize;
            for &byte in value {
                if !byte.is_ascii_digit() {
                    return Err(HeadError);
                }
                parsed = parsed
                    .checked_mul(10)
                    .and_then(|current| current.checked_add((byte - b'0') as usize))
                    .ok_or(HeadError)?;
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if transfer_encoding || !value.eq_ignore_ascii_case(b"chunked") {
                return Err(HeadError);
            }
            transfer_encoding = true;
        }
    }

    if host_count != 1 {
        return Err(HeadError);
    }
    if content_length.is_some() && transfer_encoding {
        return Err(HeadError);
    }
    let framing = if transfer_encoding {
        BodyFraming::Chunked
    } else {
        match content_length {
            Some(length) => BodyFraming::Length(length),
            None => BodyFraming::Empty,
        }
    };

    Ok(ParsedHead {
        method: method.to_owned(),
        target: target.to_owned(),
        host: host.ok_or(HeadError)?,
        framing,
    })
}

fn parse_request_line(line: &[u8]) -> Result<(&str, &str), HeadError> {
    let text = std::str::from_utf8(line).map_err(|_| HeadError)?;
    if text.contains('\r') || text.contains('\n') {
        return Err(HeadError);
    }

    let mut parts = text.split(' ');
    let method = parts.next().ok_or(HeadError)?;
    let target = parts.next().ok_or(HeadError)?;
    let version = parts.next().ok_or(HeadError)?;
    if parts.next().is_some() {
        return Err(HeadError);
    }
    if method.is_empty() || !method.bytes().all(is_token_byte) {
        return Err(HeadError);
    }
    if target.is_empty() || target.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err(HeadError);
    }
    if version != "HTTP/1.1" {
        return Err(HeadError);
    }
    Ok((method, target))
}

/// A hook may transform headers (for example strip `Authorization` or add
/// `Connection: close`), but it may not change what the request authorizes or
/// how it is framed: the request line, the `Host`, the exact framing headers
/// (`Content-Length` presence and value, `Transfer-Encoding: chunked`
/// presence), and the body prefix must all survive verbatim.
fn hook_modified_preserves_request(
    modified: &[u8],
    original: &ParsedHead,
    original_body_prefix: &[u8],
) -> bool {
    let Some(head_end) = find_subsequence(modified, b"\r\n\r\n") else {
        return false;
    };
    let Ok(parsed) = parse_request_head(modified) else {
        return false;
    };
    if parsed.method != original.method
        || parsed.target != original.target
        || parsed.framing != original.framing
        || !parsed.host.eq_ignore_ascii_case(&original.host)
    {
        return false;
    }
    &modified[head_end + 4..] == original_body_prefix
}

fn after_refusal_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "chunk after intercepted request refusal",
    )
}

/// Normalise a request target to origin-form for rule matching.
///
/// `GET https://api.github.com/repos/x HTTP/1.1` is legal HTTP/1.1 (RFC 7230
/// 5.3.2) and has a target that does not begin with `/` — so a prefix rule
/// against the path would otherwise match nothing and the request would
/// escape the policy entirely. Asterisk-form (`OPTIONS *`) and anything else
/// unrecognised is returned unchanged and will simply not match.
fn normalize_request_target(target: &str) -> &str {
    for scheme in ["http://", "https://"] {
        if let Some(rest) = target
            .get(..scheme.len())
            .filter(|p| p.eq_ignore_ascii_case(scheme))
            .and_then(|_| target.get(scheme.len()..))
        {
            // Strip the authority; the path starts at the next `/`.
            return match rest.find('/') {
                Some(slash) => &rest[slash..],
                // `https://host` with no path is the origin itself.
                None => "/",
            };
        }
    }
    target
}

/// Synthesized fixed `403` for a policed request no rule covers. The body
/// never echoes request bytes.
fn unpoliced_request_response() -> Vec<u8> {
    let body =
        b"{\"message\":\"microsandbox: request matches no intercept rule on this host; refused\"}";
    let head = format!(
        "HTTP/1.1 403 Forbidden\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}

/// Synthesized fixed `400` for malformed framing or a rewind-invalid request.
fn bad_request_response() -> Vec<u8> {
    let body =
        b"{\"message\":\"microsandbox: unparseable HTTP request on an intercepted host; refused\"}";
    let head = format!(
        "HTTP/1.1 400 Bad Request\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}

/// Synthesized `413` for a matched request that outgrew `max_request_bytes`.
fn too_large_response(max: usize) -> Vec<u8> {
    let body = format!(
        "{{\"message\":\"microsandbox: request exceeds max_request_bytes ({max}); \
         refused rather than forwarded unfiltered\"}}"
    );
    let head = format!(
        "HTTP/1.1 413 Content Too Large\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

fn is_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
            | b'!'
            | b'#'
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
    )
}

fn is_valid_header_value_byte(byte: u8) -> bool {
    !(byte < 0x20 && byte != b'\t') && byte != 0x7f
}

/// DNS-label hostname syntax, kept in lockstep with agent-vm's
/// `is_valid_host_syntax` (`intercept_hook/smart_http.rs`): `[A-Za-z0-9-]`
/// labels whose first and last bytes are alphanumeric, at most 63 bytes each
/// and 253 bytes total. `_`, empty labels, leading/trailing dots, and
/// overlong hosts are rejected.
fn is_valid_host(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    for label in value.split(|&byte| byte == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let first = label[0];
        let last = label[label.len() - 1];
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return false;
        }
        if !label
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
    }
    true
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = value.split_first() {
        if first == b' ' || first == b'\t' {
            value = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = value.split_last() {
        if last == b' ' || last == b'\t' {
            value = rest;
        } else {
            break;
        }
    }
    value
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(rules: Vec<InterceptRule>) -> InterceptConfig {
        cfg_with_hook(rules, vec!["/bin/cat".to_string()])
    }

    fn cfg_with_hook(rules: Vec<InterceptRule>, hook: Vec<String>) -> InterceptConfig {
        InterceptConfig {
            rules,
            hook: Some(hook),
            max_request_bytes: 64 * 1024,
        }
    }

    fn rule(
        host: &str,
        method: &str,
        path_prefix: &str,
        dispatch_on_headers: bool,
    ) -> InterceptRule {
        InterceptRule {
            host: host.into(),
            method: method.into(),
            path_prefix: path_prefix.into(),
            dispatch_on_headers,
        }
    }

    fn failing_hook() -> Vec<String> {
        vec!["/bin/sh".into(), "-c".into(), "exit 7".into()]
    }

    fn streaming_chunked_interceptor(max_request_bytes: usize) -> Interceptor {
        Interceptor::new(
            InterceptConfig {
                rules: vec![rule("example.com", "POST", "/", true)],
                hook: Some(vec!["/bin/cat".to_string()]),
                max_request_bytes,
            },
            "example.com",
        )
    }

    fn streaming_length_interceptor() -> Interceptor {
        Interceptor::new(
            cfg(vec![rule("example.com", "POST", "/", true)]),
            "example.com",
        )
    }

    fn assert_bad_request(verdict: Verdict) {
        match verdict {
            Verdict::Intercept(response) => {
                let text = String::from_utf8_lossy(&response);
                assert!(
                    text.starts_with("HTTP/1.1 400"),
                    "expected 400, got: {text}"
                );
            }
            Verdict::Forward | Verdict::ForwardCurrentFinal | Verdict::Hold => {
                panic!("expected a 400 refusal")
            }
            Verdict::ForwardBuffered(_) | Verdict::ForwardBufferedFinal(_) => {
                panic!("expected a 400 refusal, not a forward")
            }
        }
    }

    #[tokio::test]
    async fn forwards_when_no_rules() {
        let mut i = Interceptor::new(InterceptConfig::default(), "example.com");
        let v = i.process_chunk(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(matches!(v, Verdict::Forward));
    }

    #[tokio::test]
    async fn forwards_when_no_rule_matches() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "platform.claude.com".into(),
                method: "POST".into(),
                path_prefix: "/v1/oauth/token".into(),
                dispatch_on_headers: false,
            }]),
            "example.com",
        );
        let v = i
            .process_chunk(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        assert!(matches!(v, Verdict::Forward));
    }

    #[tokio::test]
    async fn dispatches_matching_request_with_no_body() {
        // /bin/cat echoes stdin, so the hook's stdout is the request itself.
        // Under the three-shape stdout contract that is the "modified
        // passthrough" verdict (stdout that doesn't start with `HTTP/` is a
        // rewritten *request*), not a synthesized response.
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "platform.claude.com".into(),
                method: "POST".into(),
                path_prefix: "/v1/oauth/token".into(),
                dispatch_on_headers: false,
            }]),
            "platform.claude.com",
        );
        let v = i
            .process_chunk(
                b"POST /v1/oauth/token HTTP/1.1\r\nHost: platform.claude.com\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        match v {
            Verdict::ForwardBufferedFinal(req) => {
                assert!(String::from_utf8_lossy(&req).contains("POST /v1/oauth/token"));
            }
            _ => panic!("expected ForwardBufferedFinal (hook echoed the request back)"),
        }
    }

    #[tokio::test]
    async fn oversized_matched_request_is_refused_not_forwarded() {
        let mut i = Interceptor::new(
            InterceptConfig {
                rules: vec![InterceptRule {
                    host: "api.github.com".into(),
                    method: "POST".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers: false,
                }],
                hook: Some(vec!["/bin/cat".to_string()]),
                max_request_bytes: 1024,
            },
            "api.github.com",
        );
        let head =
            b"POST /graphql HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 100000\r\n\r\n";
        assert!(matches!(
            i.process_chunk(head).await.unwrap(),
            Verdict::Hold
        ));

        let v = i.process_chunk(&vec![b'a'; 4096]).await.unwrap();
        match v {
            Verdict::Intercept(resp) => {
                let s = String::from_utf8_lossy(&resp);
                assert!(s.starts_with("HTTP/1.1 413"), "expected 413, got: {s}");
            }
            _ => panic!("oversized matched request was forwarded upstream unfiltered"),
        }
    }

    #[tokio::test]
    async fn hook_synthesized_response_is_returned_to_the_guest() {
        let mut i = Interceptor::new(
            cfg_with_hook(
                vec![InterceptRule {
                    host: "api.github.com".into(),
                    method: "GET".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers: false,
                }],
                vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "cat >/dev/null; printf 'HTTP/1.1 403 Forbidden\\r\\nContent-Length: 0\\r\\n\\r\\n'"
                        .to_string(),
                ],
            ),
            "api.github.com",
        );
        let v = i
            .process_chunk(b"GET /repos/victim/private HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        match v {
            Verdict::Intercept(resp) => {
                assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"));
            }
            _ => panic!("expected Intercept for a hook-synthesized response"),
        }
    }

    #[tokio::test]
    async fn hook_exiting_nonzero_fails_closed_without_forwarding() {
        let mut i = Interceptor::new(
            cfg_with_hook(
                vec![InterceptRule {
                    host: "api.github.com".into(),
                    method: "GET".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers: false,
                }],
                vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "cat >/dev/null; exit 7".to_string(),
                ],
            ),
            "api.github.com",
        );
        let result = i
            .process_chunk(b"GET /repos/victim/private HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await;
        assert!(
            result.is_err(),
            "a hook exiting non-zero must fail closed, not produce a Verdict"
        );
    }

    #[tokio::test]
    #[ignore = "waits out the real 90s HOOK_TIMEOUT; run explicitly with --ignored"]
    async fn hook_exceeding_timeout_fails_closed_without_forwarding() {
        let mut i = Interceptor::new(
            cfg_with_hook(
                vec![InterceptRule {
                    host: "api.github.com".into(),
                    method: "GET".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers: false,
                }],
                vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    format!(
                        "sleep {}",
                        (HOOK_TIMEOUT + std::time::Duration::from_secs(5)).as_secs()
                    ),
                ],
            ),
            "api.github.com",
        );
        let result = i
            .process_chunk(b"GET /repos/victim/private HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await;
        match result {
            Err(e) => assert_eq!(
                e.kind(),
                std::io::ErrorKind::TimedOut,
                "expected a TimedOut error, got: {e:?}"
            ),
            Ok(_) => panic!("a hook exceeding the timeout must fail closed, not produce a Verdict"),
        }
    }

    #[tokio::test]
    async fn streaming_rule_dispatches_on_headers_and_streams_body_past_the_cap() {
        let mut i = Interceptor::new(
            InterceptConfig {
                rules: vec![InterceptRule {
                    host: "github.com".into(),
                    method: "POST".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers: true,
                }],
                hook: Some(vec!["/bin/cat".to_string()]),
                max_request_bytes: 1024,
            },
            "github.com",
        );
        let head = b"POST /o/r.git/git-receive-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: 10000000\r\n\r\n";
        match i.process_chunk(head).await.unwrap() {
            Verdict::ForwardBuffered(req) => {
                assert!(String::from_utf8_lossy(&req).contains("git-receive-pack"));
            }
            _ => panic!("streaming rule should dispatch as soon as the headers are complete"),
        }
        for _ in 0..4 {
            assert!(
                matches!(
                    i.process_chunk(&vec![b'p'; 32 * 1024]).await.unwrap(),
                    Verdict::Forward
                ),
                "pack data must stream through, not hit the request cap"
            );
        }
    }

    #[tokio::test]
    async fn unlisted_method_cannot_disable_the_hook_for_the_connection() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        match i
            .process_chunk(b"HEAD / HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap()
        {
            Verdict::Intercept(resp) => {
                assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"));
            }
            _ => panic!("unmatched request latched the connection open / was forwarded"),
        }
    }

    #[tokio::test]
    async fn one_byte_first_write_cannot_disable_the_hook() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        assert!(
            matches!(i.process_chunk(b"G").await.unwrap(), Verdict::Hold),
            "a partial request line must be held, not forwarded"
        );
        let v = i
            .process_chunk(b"ET /repos/victim/private HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        assert!(
            matches!(v, Verdict::ForwardBufferedFinal(_) | Verdict::Intercept(_)),
            "the reassembled request must reach the hook"
        );
    }

    #[tokio::test]
    async fn absolute_form_request_target_is_still_policed() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        let v = i
            .process_chunk(
                b"GET https://api.github.com/repos/victim/private HTTP/1.1\r\nHost: api.github.com\r\n\r\n",
            )
            .await
            .unwrap();
        match v {
            Verdict::ForwardBufferedFinal(req) => {
                assert!(String::from_utf8_lossy(&req).contains("/repos/victim/private"));
            }
            _ => panic!("absolute-form request must reach the hook, not bypass it"),
        }
    }

    #[test]
    fn normalize_request_target_strips_scheme_and_authority() {
        assert_eq!(
            normalize_request_target("https://api.github.com/repos/a/b"),
            "/repos/a/b"
        );
        assert_eq!(
            normalize_request_target("HTTPS://api.github.com/x?y=1"),
            "/x?y=1"
        );
        assert_eq!(normalize_request_target("http://github.com"), "/");
        assert_eq!(normalize_request_target("/repos/a/b"), "/repos/a/b");
        assert_eq!(normalize_request_target("*"), "*");
    }

    #[tokio::test]
    async fn unmatched_method_on_a_policed_host_is_refused() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        match i
            .process_chunk(b"HEAD /repos/victim/private HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap()
        {
            Verdict::Intercept(resp) => {
                let text = String::from_utf8_lossy(&resp);
                assert!(text.starts_with("HTTP/1.1 403"));
                assert!(!text.contains("/repos/victim/private"));
                assert!(!text.contains("HEAD"));
            }
            _ => panic!("unmatched request on a policed host was forwarded with credentials"),
        }
    }

    #[tokio::test]
    async fn unpoliced_sni_keeps_the_zero_copy_fast_path() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.anthropic.com",
        );
        assert!(matches!(
            i.process_chunk(b"P").await.unwrap(),
            Verdict::Forward
        ));
        assert!(matches!(
            i.process_chunk(b"OST /v1/messages HTTP/1.1\r\n\r\n")
                .await
                .unwrap(),
            Verdict::Forward
        ));
    }

    #[tokio::test]
    async fn unpoliced_sni_still_forwards_multiple_requests() {
        let mut i = Interceptor::new(
            cfg(vec![rule("api.github.com", "GET", "/", false)]),
            "api.anthropic.com",
        );
        assert!(matches!(
            i.process_chunk(b"GET /one HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
                .await
                .unwrap(),
            Verdict::Forward
        ));
        assert!(matches!(
            i.process_chunk(b"GET /two HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
                .await
                .unwrap(),
            Verdict::Forward
        ));
    }

    #[tokio::test]
    async fn buffers_split_request_then_dispatches() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "platform.claude.com".into(),
                method: "POST".into(),
                path_prefix: "/v1/oauth/token".into(),
                dispatch_on_headers: false,
            }]),
            "platform.claude.com",
        );
        let chunk1 = b"POST /v1/oauth/token HTTP/1.1\r\nHost: platform.claude.com\r\n";
        let chunk2 = b"Content-Length: 10\r\n\r\n";
        let chunk3 = b"0123456789";
        assert!(matches!(
            i.process_chunk(chunk1).await.unwrap(),
            Verdict::Hold
        ));
        assert!(matches!(
            i.process_chunk(chunk2).await.unwrap(),
            Verdict::Hold
        ));
        match i.process_chunk(chunk3).await.unwrap() {
            Verdict::ForwardBufferedFinal(req) => {
                assert!(String::from_utf8_lossy(&req).ends_with("0123456789"));
            }
            _ => panic!("expected ForwardBufferedFinal (hook echoed the request back)"),
        }
    }

    #[tokio::test]
    async fn refused_state_errors_on_a_further_chunk() {
        let mut i = Interceptor::new(
            cfg(vec![rule("api.github.com", "GET", "/", false)]),
            "api.github.com",
        );
        let refusal = i
            .process_chunk(b"HEAD / HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        assert!(matches!(refusal, Verdict::Intercept(_)));

        let after = i.process_chunk(b"anything").await.unwrap_err();
        assert_eq!(after.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn strict_head_parser_rejects_bare_lf_bare_cr_obs_fold_and_ambiguous_framing() {
        let cases: &[(&str, &[u8])] = &[
            (
                "bare LF header hiding",
                b"GET /secret-path HTTP/1.1\r\nHost: api.github.com\nAuthorization: Bearer sentinel\r\n\r\n",
            ),
            (
                "bare CR in header",
                b"GET / HTTP/1.1\r\nHost: api.github.com\rX: sentinel\r\n\r\n",
            ),
            (
                "obs-fold space",
                b"GET / HTTP/1.1\r\nHost: api.github.com\r\n X-Sentinel: y\r\n\r\n",
            ),
            (
                "obs-fold tab",
                b"GET / HTTP/1.1\r\nHost: api.github.com\r\n\tX-Sentinel: y\r\n\r\n",
            ),
            (
                "duplicate host",
                b"GET / HTTP/1.1\r\nHost: api.github.com\r\nHost: sentinel.example\r\n\r\n",
            ),
            (
                "duplicate content-length",
                b"POST / HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "duplicate transfer-encoding",
                b"POST / HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            ),
            (
                "content-length and transfer-encoding",
                b"POST / HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            ),
            (
                "unsupported transfer-encoding",
                b"POST / HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: gzip\r\n\r\n",
            ),
            (
                "transfer-encoding list",
                b"POST / HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            ),
            (
                "invalid content-length plus",
                b"POST / HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: +1\r\n\r\n",
            ),
            (
                "invalid content-length non-decimal",
                b"POST / HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 1a\r\n\r\n",
            ),
            (
                "overflowing content-length",
                b"POST / HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 999999999999999999999999999999\r\n\r\n",
            ),
            (
                "invalid method token",
                b"G@T / HTTP/1.1\r\nHost: api.github.com\r\n\r\n",
            ),
            (
                "wrong version",
                b"GET / HTTP/1.0\r\nHost: api.github.com\r\n\r\n",
            ),
            (
                "missing version",
                b"GET /\r\nHost: api.github.com\r\n\r\n",
            ),
            (
                "extra request line field",
                b"GET / HTTP/1.1 extra\r\nHost: api.github.com\r\n\r\n",
            ),
            (
                "target control byte",
                b"GET /\x01 HTTP/1.1\r\nHost: api.github.com\r\n\r\n",
            ),
            (
                "invalid header name token",
                b"GET / HTTP/1.1\r\nHost: api.github.com\r\nBad Name: sentinel\r\n\r\n",
            ),
            (
                "header without colon",
                b"GET / HTTP/1.1\r\nHost: api.github.com\r\nNoColon\r\n\r\n",
            ),
            (
                "header value NUL",
                b"GET / HTTP/1.1\r\nHost: api.github.com\r\nX-Note: a\x00sentinel\r\n\r\n",
            ),
            (
                "header value DEL",
                b"GET / HTTP/1.1\r\nHost: api.github.com\r\nX-Note: a\x7fsentinel\r\n\r\n",
            ),
            (
                "missing host",
                b"GET / HTTP/1.1\r\nX-Note: sentinel\r\n\r\n",
            ),
            (
                "empty host",
                b"GET / HTTP/1.1\r\nHost: \r\n\r\n",
            ),
            (
                "host with port",
                b"GET / HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n",
            ),
            (
                "host with userinfo",
                b"GET / HTTP/1.1\r\nHost: user@api.github.com\r\n\r\n",
            ),
            (
                "host with whitespace",
                b"GET / HTTP/1.1\r\nHost: api.github.com sentinel\r\n\r\n",
            ),
            (
                "host with comma",
                b"GET / HTTP/1.1\r\nHost: api.github.com,sentinel.example\r\n\r\n",
            ),
            (
                "host with trailing dot",
                b"GET / HTTP/1.1\r\nHost: api.github.com.\r\n\r\n",
            ),
            (
                "host with double dot",
                b"GET / HTTP/1.1\r\nHost: api..github.com\r\n\r\n",
            ),
            (
                "host with underscore",
                b"GET / HTTP/1.1\r\nHost: api_github.com\r\n\r\n",
            ),
        ];

        for (name, request) in cases {
            let mut i = Interceptor::new(
                cfg_with_hook(
                    vec![
                        rule("api.github.com", "GET", "/", false),
                        rule("api.github.com", "POST", "/", false),
                    ],
                    failing_hook(),
                ),
                "api.github.com",
            );
            let verdict = i
                .process_chunk(request)
                .await
                .unwrap_or_else(|error| panic!("{name}: hook must not run: {error}"));
            assert_bad_request(verdict);
            assert_eq!(
                i.process_chunk(b"Z").await.unwrap_err().kind(),
                std::io::ErrorKind::InvalidData,
                "{name}: refused connection must reject later chunks",
            );
        }
    }

    #[tokio::test]
    async fn host_syntax_rejects_overlong_labels() {
        let overlong_label = format!("{}.github.com", "a".repeat(64));
        let overlong_host = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        for host in [overlong_label, overlong_host] {
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mut i = Interceptor::new(
                cfg_with_hook(
                    vec![rule("api.github.com", "GET", "/", false)],
                    failing_hook(),
                ),
                "api.github.com",
            );
            let verdict = i
                .process_chunk(request.as_bytes())
                .await
                .unwrap_or_else(|error| panic!("{host}: hook must not run: {error}"));
            assert_bad_request(verdict);
        }
    }

    #[tokio::test]
    async fn strict_head_parser_accepts_htab_and_duplicate_non_singular_headers() {
        let mut i = Interceptor::new(
            cfg(vec![rule("api.github.com", "GET", "/", false)]),
            "api.github.com",
        );
        let request = b"GET / HTTP/1.1\r\nHost: api.github.com\r\nX-Tag: one\r\nX-Tag: two\r\nX-Note: a\tb\r\n\r\n";
        match i.process_chunk(request).await.unwrap() {
            Verdict::ForwardBufferedFinal(bytes) => assert_eq!(bytes, request),
            _ => panic!("valid duplicate non-singular headers must be accepted"),
        }
    }

    #[tokio::test]
    async fn strict_head_parser_error_never_echoes_request_bytes() {
        let mut i = Interceptor::new(
            cfg_with_hook(
                vec![rule("api.github.com", "GET", "/", false)],
                failing_hook(),
            ),
            "api.github.com",
        );
        let request =
            b"GET /secret-path?token=sentinel HTTP/1.1\r\nHost: api.github.com\nX-Token: sentinel\r\n\r\n";
        match i.process_chunk(request).await.unwrap() {
            Verdict::Intercept(response) => {
                let text = String::from_utf8_lossy(&response);
                assert!(text.starts_with("HTTP/1.1 400"));
                assert!(!text.contains("secret-path"));
                assert!(!text.contains("sentinel"));
                assert!(!text.contains("X-Token"));
            }
            _ => panic!("expected 400 refusal"),
        }
    }

    #[tokio::test]
    async fn non_streaming_rule_rejects_chunked_with_400_before_hook() {
        let mut i = Interceptor::new(
            cfg_with_hook(
                vec![rule("api.github.com", "POST", "/", false)],
                failing_hook(),
            ),
            "api.github.com",
        );
        let request = b"POST /graphql HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n";
        let verdict = i
            .process_chunk(request)
            .await
            .expect("chunked buffered request must be refused before hook invocation");
        assert_bad_request(verdict);
    }

    #[tokio::test]
    async fn single_request_get_refuses_later_chunk_and_never_forwards() {
        let mut i = Interceptor::new(
            cfg(vec![rule("api.github.com", "GET", "/", false)]),
            "api.github.com",
        );
        let first = b"GET /one HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
        match i.process_chunk(first).await.unwrap() {
            Verdict::ForwardBufferedFinal(bytes) => assert_eq!(bytes, first),
            _ => panic!("expected a final verdict for a complete GET"),
        }
        assert_bad_request(
            i.process_chunk(b"GET /two HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
                .await
                .unwrap(),
        );
        let after = i
            .process_chunk(b"GET /three HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await;
        assert_eq!(after.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn pipelined_second_request_in_same_chunk_is_refused_before_upstream() {
        let pipelined = b"GET /one HTTP/1.1\r\nHost: api.github.com\r\n\r\nGET /two HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
        for dispatch_on_headers in [false, true] {
            let mut i = Interceptor::new(
                cfg_with_hook(
                    vec![rule("api.github.com", "GET", "/", dispatch_on_headers)],
                    failing_hook(),
                ),
                "api.github.com",
            );
            let verdict = i
                .process_chunk(pipelined)
                .await
                .expect("pipelined GET must be refused before hook invocation");
            assert_bad_request(verdict);
        }
    }

    #[tokio::test]
    async fn streaming_post_cl_forwards_exact_body_then_refuses_second_request() {
        let mut i = streaming_length_interceptor();
        let head = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
        match i.process_chunk(head).await.unwrap() {
            Verdict::ForwardBuffered(bytes) => assert_eq!(bytes, head),
            _ => panic!("expected the approved head to forward as a non-final prefix"),
        }
        assert!(matches!(
            i.process_chunk(b"ab").await.unwrap(),
            Verdict::Forward
        ));
        assert!(matches!(
            i.process_chunk(b"cde").await.unwrap(),
            Verdict::ForwardCurrentFinal
        ));
        assert_bad_request(
            i.process_chunk(b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap(),
        );
        assert_eq!(
            i.process_chunk(b"anything").await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn streaming_post_cl_prefix_and_oversized_chunk_are_framed_exactly() {
        let mut i = streaming_length_interceptor();
        let head_and_prefix =
            b"POST /pack HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nab";
        match i.process_chunk(head_and_prefix).await.unwrap() {
            Verdict::ForwardBuffered(bytes) => assert_eq!(bytes, head_and_prefix),
            _ => panic!("expected buffered header plus body prefix"),
        }
        assert!(matches!(
            i.process_chunk(b"cde").await.unwrap(),
            Verdict::ForwardCurrentFinal
        ));

        let mut crossing = streaming_length_interceptor();
        let head = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
        assert!(matches!(
            crossing.process_chunk(head).await.unwrap(),
            Verdict::ForwardBuffered(_)
        ));
        assert_bad_request(crossing.process_chunk(b"abcdef").await.unwrap());

        let mut over_prefix = streaming_length_interceptor();
        let bad = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nabcdef";
        let verdict = over_prefix
            .process_chunk(bad)
            .await
            .expect("body prefix longer than Content-Length must be refused before hook");
        assert_bad_request(verdict);
    }

    #[tokio::test]
    async fn streaming_post_chunked_supports_large_body_past_max_request_bytes() {
        let mut i = streaming_chunked_interceptor(1024);
        let head =
            b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        match i.process_chunk(head).await.unwrap() {
            Verdict::ForwardBuffered(bytes) => assert_eq!(bytes, head),
            _ => panic!("expected approved chunked head"),
        }

        let payload = vec![b'p'; 4096];
        for _ in 0..8 {
            let mut encoded = Vec::new();
            encoded.extend_from_slice(b"1000\r\n");
            encoded.extend_from_slice(&payload);
            encoded.extend_from_slice(b"\r\n");
            assert!(
                matches!(i.process_chunk(&encoded).await.unwrap(), Verdict::Forward),
                "chunked body data must stream without buffering past max_request_bytes"
            );
        }
        assert!(matches!(
            i.process_chunk(b"0\r\n\r\n").await.unwrap(),
            Verdict::ForwardCurrentFinal
        ));
        assert_bad_request(
            i.process_chunk(b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap(),
        );
    }

    #[tokio::test]
    async fn streaming_rule_oversized_first_chunk_is_refused_413() {
        let mut i = streaming_chunked_interceptor(64);
        let head = b"POST /p HTTP/1.1\r\nHost: e.com\r\nContent-Length: 100000\r\n\r\n";
        let mut chunk = head.to_vec();
        chunk.extend_from_slice(&[b'a'; 32]);
        match i.process_chunk(&chunk).await.unwrap() {
            Verdict::Intercept(response) => {
                let text = String::from_utf8_lossy(&response);
                assert!(text.starts_with("HTTP/1.1 413"), "expected 413, got {text}");
            }
            _ => panic!("oversized first chunk on a streaming rule must be refused 413"),
        }
    }

    #[tokio::test]
    async fn chunked_body_scanner_handles_split_boundaries_and_exact_terminator() {
        let encoded = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        for split in 1..encoded.len() {
            let mut scanner = ChunkedBodyScanner::new();
            let first = scanner.consume(&encoded[..split]);
            assert_eq!(first.outcome, ChunkOutcome::Incomplete, "split {split}");
            assert_eq!(first.consumed, split, "split {split}");
            let second = scanner.consume(&encoded[split..]);
            assert_eq!(second.outcome, ChunkOutcome::Complete, "split {split}");
            assert_eq!(second.consumed, encoded.len() - split, "split {split}");
        }

        let mut scanner = ChunkedBodyScanner::new();
        let with_trailing = b"0\r\n\r\nGET /second HTTP/1.1\r\n\r\n";
        let scan = scanner.consume(with_trailing);
        assert_eq!(scan.outcome, ChunkOutcome::Complete);
        assert_eq!(scan.consumed, 5);
    }

    #[tokio::test]
    async fn chunked_terminator_followed_by_second_request_in_same_chunk_is_not_forwarded() {
        let mut i = streaming_chunked_interceptor(64 * 1024);
        let head =
            b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            i.process_chunk(head).await.unwrap(),
            Verdict::ForwardBuffered(_)
        ));
        let tail = b"0\r\n\r\nGET /second HTTP/1.1\r\nHost: example.com\r\n\r\n";
        match i.process_chunk(tail).await.unwrap() {
            Verdict::Intercept(response) => {
                assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"));
            }
            _ => panic!("terminator plus trailing bytes must be refused without forwarding"),
        }
        assert_eq!(
            i.process_chunk(b"anything").await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn chunked_split_terminator_returns_final_on_exact_last_byte() {
        let mut i = streaming_chunked_interceptor(64 * 1024);
        let head =
            b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            i.process_chunk(head).await.unwrap(),
            Verdict::ForwardBuffered(_)
        ));
        assert!(matches!(
            i.process_chunk(b"4\r\n").await.unwrap(),
            Verdict::Forward
        ));
        assert!(matches!(
            i.process_chunk(b"pack\r\n").await.unwrap(),
            Verdict::Forward
        ));
        assert!(matches!(
            i.process_chunk(b"0\r\n").await.unwrap(),
            Verdict::Forward
        ));
        assert!(matches!(
            i.process_chunk(b"\r\n").await.unwrap(),
            Verdict::ForwardCurrentFinal
        ));
        assert_bad_request(i.process_chunk(b"x").await.unwrap());
    }

    #[tokio::test]
    async fn chunked_malformed_framing_fails_closed() {
        let cases: &[(&str, &[u8])] = &[
            ("non-hex size", b"zz\r\n"),
            ("leading plus", b"+4\r\n"),
            ("hex prefix", b"0x4\r\n"),
            ("whitespace before size", b" 4\r\n"),
            ("chunk extension", b"4;foo=bar\r\n"),
            ("too many hex digits", b"10000000000000000\r\n"),
            ("bare LF size line", b"4\n"),
            ("bare CR size line", b"4\rX"),
            ("missing data CRLF", b"4\r\nabcdXX"),
            ("trailer after zero chunk", b"0\r\nX-Trailer: y\r\n\r\n"),
            ("data terminator wrong byte", b"4\r\nabcd\rX"),
        ];
        for (name, bad) in cases {
            let mut i = streaming_chunked_interceptor(64 * 1024);
            let head =
                b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
            assert!(
                matches!(
                    i.process_chunk(head).await.unwrap(),
                    Verdict::ForwardBuffered(_)
                ),
                "{name}: head should dispatch"
            );
            let verdict = i.process_chunk(bad).await.unwrap_or_else(|error| {
                panic!("{name}: malformed chunk must refuse the chunk, not error: {error}")
            });
            assert_bad_request(verdict);
            assert_eq!(
                i.process_chunk(b"anything").await.unwrap_err().kind(),
                std::io::ErrorKind::InvalidData,
                "{name}: refused state must reject later chunks"
            );
        }
    }

    #[tokio::test]
    async fn chunked_prefix_buffered_before_hook_dispatch_seeds_scanner_and_preserves_bytes() {
        let complete = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npack\r\n0\r\n\r\n";
        let mut i = streaming_chunked_interceptor(64 * 1024);
        match i.process_chunk(complete).await.unwrap() {
            Verdict::ForwardBufferedFinal(bytes) => assert_eq!(bytes, complete),
            _ => panic!("complete chunked prefix must deliver a final verdict"),
        }
        assert_bad_request(
            i.process_chunk(b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap(),
        );

        let prefix = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npa";
        let mut i = streaming_chunked_interceptor(64 * 1024);
        match i.process_chunk(prefix).await.unwrap() {
            Verdict::ForwardBuffered(bytes) => assert_eq!(bytes, prefix),
            _ => panic!("incomplete chunked prefix must forward as buffered prefix"),
        }
        assert!(matches!(
            i.process_chunk(b"ck\r\n0\r\n\r\n").await.unwrap(),
            Verdict::ForwardCurrentFinal
        ));
    }

    #[tokio::test]
    async fn chunked_malformed_or_trailing_prefix_is_refused_before_hook() {
        let malformed =
            b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
        let mut i = Interceptor::new(
            cfg_with_hook(vec![rule("example.com", "POST", "/", true)], failing_hook()),
            "example.com",
        );
        let verdict = i
            .process_chunk(malformed)
            .await
            .expect("malformed chunked prefix must be refused before hook invocation");
        assert_bad_request(verdict);

        let trailing = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /second HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut i = Interceptor::new(
            cfg_with_hook(vec![rule("example.com", "POST", "/", true)], failing_hook()),
            "example.com",
        );
        let verdict = i
            .process_chunk(trailing)
            .await
            .expect("trailing chunked prefix must be refused before hook invocation");
        assert_bad_request(verdict);
    }

    #[tokio::test]
    async fn hook_modified_chunked_prefix_must_preserve_framing_and_body() {
        let original = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npack\r\n0\r\n\r\n";

        let good_script = "cat >/dev/null; printf 'POST /pack HTTP/1.1\\r\\nHost: example.com\\r\\nConnection: close\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n4\\r\\npack\\r\\n0\\r\\n\\r\\n'";
        let mut good = Interceptor::new(
            cfg_with_hook(
                vec![rule("example.com", "POST", "/", true)],
                vec!["/bin/sh".into(), "-c".into(), good_script.into()],
            ),
            "example.com",
        );
        let expected = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npack\r\n0\r\n\r\n";
        match good.process_chunk(original).await.unwrap() {
            Verdict::ForwardBufferedFinal(bytes) => assert_eq!(bytes, expected),
            _ => panic!("header-only rewrite preserving framing and body must pass"),
        }

        let bad_body_script = "cat >/dev/null; printf 'POST /pack HTTP/1.1\\r\\nHost: example.com\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n4\\r\\nPACK\\r\\n0\\r\\n\\r\\n'";
        let mut bad_body = Interceptor::new(
            cfg_with_hook(
                vec![rule("example.com", "POST", "/", true)],
                vec!["/bin/sh".into(), "-c".into(), bad_body_script.into()],
            ),
            "example.com",
        );
        let verdict = bad_body.process_chunk(original).await.unwrap();
        assert_bad_request(verdict);

        let bad_framing_script = "cat >/dev/null; printf 'POST /pack HTTP/1.1\\r\\nHost: example.com\\r\\nContent-Length: 4\\r\\n\\r\\npack'";
        let mut bad_framing = Interceptor::new(
            cfg_with_hook(
                vec![rule("example.com", "POST", "/", true)],
                vec!["/bin/sh".into(), "-c".into(), bad_framing_script.into()],
            ),
            "example.com",
        );
        let verdict = bad_framing.process_chunk(original).await.unwrap();
        assert_bad_request(verdict);
    }

    #[tokio::test]
    async fn hook_modified_request_must_preserve_host_and_exact_framing_headers() {
        let chunked = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npack\r\n0\r\n\r\n";

        // Host change: the hook must not be able to redirect the request.
        let change_host_script = "cat >/dev/null; printf 'POST /pack HTTP/1.1\\r\\nHost: evil.example\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n4\\r\\npack\\r\\n0\\r\\n\\r\\n'";
        let mut change_host = Interceptor::new(
            cfg_with_hook(
                vec![rule("example.com", "POST", "/", true)],
                vec!["/bin/sh".into(), "-c".into(), change_host_script.into()],
            ),
            "example.com",
        );
        assert_bad_request(change_host.process_chunk(chunked).await.unwrap());

        // Framing-header presence change: adding Content-Length: 0 to a
        // request with no framing headers must not collapse to Length(0).
        let add_cl_script = "cat >/dev/null; printf 'POST /pack HTTP/1.1\\r\\nHost: example.com\\r\\nContent-Length: 0\\r\\n\\r\\n'";
        let mut add_cl = Interceptor::new(
            cfg_with_hook(
                vec![rule("example.com", "POST", "/", true)],
                vec!["/bin/sh".into(), "-c".into(), add_cl_script.into()],
            ),
            "example.com",
        );
        let no_framing = b"POST /pack HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_bad_request(add_cl.process_chunk(no_framing).await.unwrap());
    }

    #[tokio::test]
    async fn guest_eof_during_incomplete_chunked_or_length_request_fails_closed() {
        let mut chunked = streaming_chunked_interceptor(64 * 1024);
        let chunked_head =
            b"POST /pack HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            chunked.process_chunk(chunked_head).await.unwrap(),
            Verdict::ForwardBuffered(_)
        ));
        assert!(matches!(
            chunked.process_chunk(b"4\r\npa").await.unwrap(),
            Verdict::Forward
        ));
        let error = chunked.finish_on_guest_eof().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(chunked.process_chunk(b"ck\r\n0\r\n\r\n").await.is_err());

        let mut length = streaming_length_interceptor();
        let length_head = b"POST /pack HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
        assert!(matches!(
            length.process_chunk(length_head).await.unwrap(),
            Verdict::ForwardBuffered(_)
        ));
        assert!(matches!(
            length.process_chunk(b"ab").await.unwrap(),
            Verdict::Forward
        ));
        let error = length.finish_on_guest_eof().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

        let mut complete = Interceptor::new(
            cfg(vec![rule("api.github.com", "GET", "/", false)]),
            "api.github.com",
        );
        assert!(matches!(
            complete
                .process_chunk(b"GET / HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
                .await
                .unwrap(),
            Verdict::ForwardBufferedFinal(_)
        ));
        complete.finish_on_guest_eof().unwrap();
    }

    #[tokio::test]
    async fn guest_eof_during_incomplete_head_or_buffered_body_fails_closed() {
        let mut head = Interceptor::new(
            cfg(vec![rule("api.github.com", "GET", "/", false)]),
            "api.github.com",
        );
        assert!(matches!(
            head.process_chunk(b"GET / HTTP/1.1\r\nHost: api.gith")
                .await
                .unwrap(),
            Verdict::Hold
        ));
        let error = head.finish_on_guest_eof().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

        let mut buffering = Interceptor::new(
            cfg(vec![rule("api.github.com", "POST", "/", false)]),
            "api.github.com",
        );
        assert!(matches!(
            buffering
                .process_chunk(
                    b"POST /graphql HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 10\r\n\r\nab"
                )
                .await
                .unwrap(),
            Verdict::Hold
        ));
        let error = buffering.finish_on_guest_eof().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
