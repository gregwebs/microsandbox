//! Per-connection interceptor state machine.
//!
//! The proxy feeds each decrypted, post-secret-substitution plaintext chunk
//! to [`Interceptor::process_chunk`]. The handler tracks one of six states:
//!
//! - **Pristine.** Haven't seen any data yet. On first chunk, either latch to
//!   `Forwarding` (unpoliced SNI / inactive config) or start evaluating the
//!   request head (policed SNI).
//! - **Forwarding.** Terminal fast path for an unpoliced SNI or inactive
//!   interception. Pass every chunk through unchanged forever. A policed SNI
//!   never enters this state.
//! - **AwaitingHead.** Policed SNI, request line not yet complete. Holds
//!   bytes rather than latching to `Forwarding` — see
//!   [`Interceptor::process_first_chunk`] for why that latch is a bypass.
//! - **Buffering.** A rule matched the request line. Accumulate until the
//!   hook can be dispatched (full body, or immediately for
//!   `dispatch_on_headers` rules).
//! - **StreamingBody.** A `dispatch_on_headers` request passed the hook and
//!   its head was sent upstream. Only bytes that belong to that request's
//!   framed body are forwarded; bytes after the body are held and dropped.
//! - **Done.** Terminal: the hook synthesized a response, the request was
//!   refused, a framed body completed, or a malformed hint arrived. Further
//!   guest bytes are held/dropped, never forwarded; the connection closes.
//!
//! A policed connection forwards only its first framed request (with
//! `Connection: close` and any bytes after that request's body dropped).
//! Subsequent requests on the same connection are not inspected or forwarded.

use std::process::Stdio;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use super::config::{InterceptConfig, InterceptRule};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Wall-clock cap on one hook invocation. The hook runs on the host, so an
/// unbounded one lets the guest pin a host core per connection.
const HOOK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// What the proxy should do with the chunk it just fed in.
pub(crate) enum Verdict {
    /// Forward the chunk the caller already has — zero-copy hot path.
    Forward,
    /// We had previously held bytes (in `Buffering`) and now must flush them
    /// as a single upstream write so the request reaches the server
    /// reassembled. Includes the held bytes plus the current chunk.
    ForwardBuffered(Vec<u8>),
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
    Buffering {
        rule: InterceptRule,
        accumulated: Vec<u8>,
        /// Position of the first byte of the body (= index just past the
        /// `\r\n\r\n` boundary). `None` until we've seen the headers in full.
        body_start: Option<usize>,
    },
    /// Policed SNI, request head not yet complete. We cannot latch to
    /// `Forwarding` here (that is the bypass described on
    /// [`Interceptor::process_first_chunk`]), so hold until there is enough
    /// of the head to decide.
    AwaitingHead {
        accumulated: Vec<u8>,
    },
    /// The allowed request head was already sent upstream; only the exact
    /// body bytes of that one message are still accepted. Anything after
    /// the body is dropped, and the forwarded request carries
    /// `Connection: close`.
    StreamingBody {
        body: StreamingBody,
    },
    /// Terminal for this request: the request was refused, the hook
    /// synthesized a response, or a single-request message completed.
    /// Further guest bytes are dropped instead of being forwarded.
    Done,
}

/// Strict request body framing parsed from the request head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    /// No `Transfer-Encoding` and no `Content-Length`: zero-length body.
    None,
    /// Exact `Content-Length` body size.
    ContentLength(usize),
    /// `Transfer-Encoding: chunked`, decoded with a strict bounded parser.
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramingError {
    Malformed,
    TooLarge,
}

enum DecodedChunked {
    NeedMore,
    Complete { decoded: Vec<u8> },
}

/// Incremental body framer for `dispatch_on_headers` rules. Bytes are
/// forwarded only while they belong to the first request's body; once that
/// body ends, any pipelined follow-up bytes are dropped.
enum StreamingBody {
    ContentLength { remaining: usize },
    Chunked(ChunkedStream),
}

enum ChunkedStream {
    SizeLine { line: Vec<u8> },
    Data { remaining: usize },
    DataCrlf { seen: u8 },
    Trailers { line: Vec<u8> },
    Done,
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
        match &mut self.state {
            State::Pristine => self.process_first_chunk(chunk).await,
            // `Forwarding` is only selected for an unpoliced SNI or an
            // inactive interceptor; a policed SNI never reaches this state.
            // The seam's `forward_plaintext` also terminates the relay once
            // it sees `RequestAction::RespondAndClose`, so refused and
            // synthesized-response paths never feed later chunks here. If a
            // future change let the relay keep reading after
            // `RespondAndClose`, it could reopen a per-connection credential
            // bypass: the secret layer runs upstream and would keep
            // substituting real credentials. Guarded by
            // `tls::proxy::tests::intercept_extension_refuses_unmatched_request_and_writes_nothing_upstream`
            // in `tls/proxy.rs`.
            State::Forwarding => Ok(Verdict::Forward),
            State::Done => Ok(Verdict::Hold),
            State::StreamingBody { body } => {
                let fed = body.feed(chunk);
                match fed {
                    Ok((bytes, done)) => {
                        if done {
                            self.state = State::Done;
                        }
                        if bytes.is_empty() {
                            Ok(Verdict::Hold)
                        } else if bytes.len() == chunk.len() && bytes == chunk {
                            Ok(Verdict::Forward)
                        } else {
                            Ok(Verdict::ForwardBuffered(bytes))
                        }
                    }
                    Err(error) => {
                        self.state = State::Done;
                        Err(framing_error_to_io(error))
                    }
                }
            }
            State::Buffering { .. } => self.process_buffer_chunk(chunk).await,
            State::AwaitingHead { accumulated } => {
                if accumulated.len() + chunk.len() > self.config.max_request_bytes {
                    self.state = State::Done;
                    return Ok(Verdict::Intercept(too_large_response(
                        self.config.max_request_bytes,
                    )));
                }
                accumulated.extend_from_slice(chunk);
                let buf = std::mem::take(accumulated);
                self.evaluate_head(buf).await
            }
        }
    }

    /// First chunk on a connection.
    ///
    /// The fast path — latch to `Forwarding` and stream everything unchanged
    /// — is only safe when no rule could ever match this SNI. On a
    /// **policed** SNI it is a complete bypass of whatever policy the hook
    /// enforces, because HTTP/1.1 carries many requests per connection and
    /// the latch is per connection: send one request the rules don't cover
    /// (an unlisted method such as `HEAD`, or a one-byte write that defers
    /// the request line to the next chunk) and every later request on that
    /// connection is forwarded without the hook ever running — while the
    /// secret layer still substitutes the real credential. Anything in the
    /// guest can do this deliberately.
    ///
    /// So: unpoliced SNI keeps the zero-copy fast path; policed SNI goes
    /// through [`Self::evaluate_head`], which never latches without either
    /// running the hook or forcing the connection closed after this one
    /// request.
    async fn process_first_chunk(&mut self, chunk: &[u8]) -> std::io::Result<Verdict> {
        if !self.config.is_active() {
            self.state = State::Forwarding;
            return Ok(Verdict::Forward);
        }

        if !self.sni_is_policed() {
            // No rule can ever match this host. Latching is safe and keeps
            // long-lived streaming connections (agent APIs) on the
            // zero-copy path.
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
    /// everything buffered so far. Holds until the head is complete enough
    /// to decide; never latches to plain forwarding without first making
    /// the connection single-request.
    async fn evaluate_head(&mut self, buf: Vec<u8>) -> std::io::Result<Verdict> {
        let header_end = find_subsequence(&buf, b"\r\n\r\n").map(|position| position + 4);
        let malformed = match header_end {
            Some(end) => has_malformed_http_line_endings(&buf[..end], false),
            None => has_malformed_http_line_endings(&buf, true),
        };
        if malformed {
            tracing::warn!(
                sni = %self.sni,
                "interceptor: malformed HTTP request head on a policed host; refusing",
            );
            self.state = State::Done;
            return Ok(Verdict::Intercept(bad_request_response()));
        }

        let Some(eol) = find_subsequence(&buf, b"\r\n") else {
            // Not even a request line yet. Hold — latching here is the
            // one-byte-first bypass.
            self.state = State::AwaitingHead { accumulated: buf };
            return Ok(Verdict::Hold);
        };
        let request_line = std::str::from_utf8(&buf[..eol]).unwrap_or("");

        let Some((method, path)) = parse_request_line(request_line) else {
            // Not HTTP/1.x we can parse, on a host we are supposed to
            // police. Refuse rather than stream it through blind.
            tracing::warn!(
                sni = %self.sni,
                "interceptor: unparseable request line on a policed host; refusing",
            );
            self.state = State::Done;
            return Ok(Verdict::Intercept(bad_request_response()));
        };

        // RFC 7230 5.3.2 absolute-form (`GET https://host/path`) is a legal
        // request target, and its path does not start with `/` — so a
        // prefix rule of `/` matched nothing and the request escaped the
        // policy entirely. Normalise to origin-form before matching.
        let target = normalize_request_target(path);
        if let Some(rule) = self.find_matching_rule(method, target) {
            let rule = rule.clone();
            tracing::debug!(
                sni = %self.sni,
                method,
                path = %sanitize(path),
                "interceptor: rule matched, buffering request",
            );
            let body_start = find_subsequence(&buf, b"\r\n\r\n").map(|p| p + 4);
            self.state = State::Buffering {
                rule,
                accumulated: buf,
                body_start,
            };
            return self.maybe_dispatch().await;
        }

        // No rule covers this request and the host is policed, so REFUSE it.
        // Forwarding is not an option: the secret layer runs before the
        // interceptor, so by this point the guest's placeholder has already
        // become the real credential. Letting an unpoliced request through
        // "just once per connection" is still one credentialed request the
        // hook never saw, and the guest can open a connection per request.
        //
        // What lands here after `normalize_request_target` has done its job
        // is a method no rule covers (callers register a fixed list) or a
        // request-target shape we don't recognise. A 403 is the honest
        // answer rather than a silent credentialed forward.
        tracing::warn!(
            sni = %self.sni,
            method,
            path = %sanitize(path),
            "interceptor: no rule matched on a policed host; refusing",
        );
        self.state = State::Done;
        Ok(Verdict::Intercept(unpoliced_request_response(method, path)))
    }

    async fn process_buffer_chunk(&mut self, chunk: &[u8]) -> std::io::Result<Verdict> {
        if let State::Buffering { accumulated, .. } = &mut self.state {
            if accumulated.len() + chunk.len() > self.config.max_request_bytes {
                tracing::warn!(
                    sni = %self.sni,
                    accumulated = accumulated.len(),
                    chunk = chunk.len(),
                    max = self.config.max_request_bytes,
                    "interceptor: request exceeded max_request_bytes; refusing",
                );
                self.state = State::Done;
                return Ok(Verdict::Intercept(too_large_response(
                    self.config.max_request_bytes,
                )));
            }
            accumulated.extend_from_slice(chunk);
        }
        self.maybe_dispatch().await
    }

    async fn maybe_dispatch(&mut self) -> std::io::Result<Verdict> {
        let (rule, framing, malformed) = {
            let State::Buffering {
                rule,
                accumulated,
                body_start,
            } = &mut self.state
            else {
                return Ok(Verdict::Hold);
            };

            // Lazy-parse headers once they arrive.
            let header_end = match *body_start {
                Some(value) => value,
                None => match find_subsequence(accumulated, b"\r\n\r\n") {
                    Some(position) => {
                        let value = position + 4;
                        *body_start = Some(value);
                        value
                    }
                    None => return Ok(Verdict::Hold),
                },
            };
            let malformed = has_malformed_http_line_endings(&accumulated[..header_end], false);
            let framing = if malformed {
                Err(FramingError::Malformed)
            } else {
                parse_body_framing(&accumulated[..header_end])
            };
            (rule.clone(), framing, malformed)
        };
        if malformed {
            tracing::warn!(
                sni = %self.sni,
                "interceptor: malformed HTTP request head on a policed host; refusing",
            );
            self.state = State::Done;
            return Ok(Verdict::Intercept(bad_request_response()));
        }
        let framing = match framing {
            Ok(framing) => framing,
            Err(error) => return Ok(self.refuse_framing(error)),
        };
        let body_start = match &self.state {
            State::Buffering { body_start, .. } => body_start.expect("parsed header boundary"),
            _ => return Ok(Verdict::Hold),
        };

        if rule.dispatch_on_headers {
            let (head, body_rest) = match &self.state {
                State::Buffering { accumulated, .. } => (
                    accumulated[..body_start].to_vec(),
                    accumulated[body_start..].to_vec(),
                ),
                _ => return Ok(Verdict::Hold),
            };

            let mut stream = StreamingBody::from_framing(framing);
            let (body_out, done) = match stream.feed(&body_rest) {
                Ok(fed) => fed,
                Err(error) => return Ok(self.refuse_framing(error)),
            };

            let response = run_hook(
                self.config
                    .hook
                    .as_ref()
                    .expect("is_active() guarantees hook is Some"),
                &self.sni,
                &rule,
                &head,
            )
            .await?;

            if response.starts_with(b"HTTP/") {
                self.state = State::Done;
                return Ok(Verdict::Intercept(response));
            }

            let forwarded_head = if response.is_empty() {
                force_connection_close(&head)
            } else {
                force_connection_close(&response)
            };
            let mut out = forwarded_head;
            out.extend_from_slice(&body_out);
            if done {
                self.state = State::Done;
            } else {
                self.state = State::StreamingBody { body: stream };
            }
            return Ok(Verdict::ForwardBuffered(out));
        }

        let request = {
            let State::Buffering { accumulated, .. } = &self.state else {
                return Ok(Verdict::Hold);
            };
            match framing {
                BodyFraming::None => accumulated[..body_start].to_vec(),
                BodyFraming::ContentLength(expected) => {
                    let have = accumulated.len().saturating_sub(body_start);
                    if have < expected {
                        return Ok(Verdict::Hold);
                    }
                    let mut request = accumulated[..body_start].to_vec();
                    request.extend_from_slice(&accumulated[body_start..body_start + expected]);
                    request
                }
                BodyFraming::Chunked => match decode_chunked_body(
                    &accumulated[body_start..],
                    self.config.max_request_bytes,
                ) {
                    Ok(DecodedChunked::NeedMore) => return Ok(Verdict::Hold),
                    Ok(DecodedChunked::Complete { decoded }) => {
                        let mut request = chunked_request_with_content_length(
                            &accumulated[..body_start],
                            decoded.len(),
                        );
                        request.extend_from_slice(&decoded);
                        request
                    }
                    Err(error) => return Ok(self.refuse_framing(error)),
                },
            }
        };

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

        self.state = State::Done;
        let verdict = if response.is_empty() {
            Verdict::ForwardBuffered(force_connection_close(&request))
        } else if response.starts_with(b"HTTP/") {
            Verdict::Intercept(response)
        } else {
            Verdict::ForwardBuffered(force_connection_close(&response))
        };
        Ok(verdict)
    }

    fn refuse_framing(&mut self, error: FramingError) -> Verdict {
        self.state = State::Done;
        match error {
            FramingError::Malformed => Verdict::Intercept(bad_request_response()),
            FramingError::TooLarge => {
                Verdict::Intercept(too_large_response(self.config.max_request_bytes))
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

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Invoke the hook subprocess with the production timeout.
async fn run_hook(
    hook: &[String],
    sni: &str,
    rule: &InterceptRule,
    request: &[u8],
) -> std::io::Result<Vec<u8>> {
    run_hook_with_timeout(hook, sni, rule, request, HOOK_TIMEOUT).await
}

/// Invoke the hook subprocess under one deadline covering stdin write,
/// output collection, and process exit. On timeout, error, or cancellation,
/// the whole process group is killed and the direct child is reaped.
async fn run_hook_with_timeout(
    hook: &[String],
    sni: &str,
    rule: &InterceptRule,
    request: &[u8],
    timeout: std::time::Duration,
) -> std::io::Result<Vec<u8>> {
    let (cmd, args) = hook.split_first().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "intercept hook is empty")
    })?;

    let mut command = Command::new(cmd);
    command
        .args(args)
        .env("MSB_INTERCEPT_SNI", sni)
        .env("MSB_INTERCEPT_HOST_RULE", &rule.host)
        .env("MSB_INTERCEPT_METHOD", &rule.method)
        .env("MSB_INTERCEPT_PATH_PREFIX", &rule.path_prefix)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);

    let mut child = command.spawn()?;
    let pid = child.id();
    let mut guard = ProcessGroupGuard::new(pid);
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();

    let run = async {
        let write = async move {
            if let Some(mut stdin) = stdin {
                match stdin.write_all(request).await {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
                    Err(error) => return Err(error),
                }
                if let Err(error) = stdin.shutdown().await
                    && error.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(error);
                }
            }
            Ok::<(), std::io::Error>(())
        };

        let read_stdout = async move {
            let mut output = Vec::new();
            if let Some(mut stdout) = stdout {
                stdout.read_to_end(&mut output).await?;
            }
            Ok::<Vec<u8>, std::io::Error>(output)
        };

        let (write_result, stdout_result, status_result) =
            tokio::join!(write, read_stdout, child.wait());
        write_result?;
        let output = stdout_result?;
        let status = status_result?;
        Ok::<(std::process::ExitStatus, Vec<u8>), std::io::Error>((status, output))
    };

    match tokio::time::timeout(timeout, run).await {
        Ok(Ok((status, output))) => {
            guard.disarm();
            if !status.success() {
                return Err(std::io::Error::other(format!(
                    "intercept hook exited with {}",
                    status
                )));
            }
            Ok(output)
        }
        Ok(Err(error)) => {
            guard.kill();
            let _ = child.kill().await;
            let _ = child.wait().await;
            guard.disarm();
            Err(error)
        }
        Err(_) => {
            guard.kill();
            let _ = child.kill().await;
            let _ = child.wait().await;
            guard.disarm();
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("intercept hook exceeded {timeout:?}"),
            ))
        }
    }
}

struct ProcessGroupGuard {
    pid: Option<u32>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        Self { pid }
    }

    fn kill(&self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            // SAFETY: kill(2) has no memory-safety preconditions. The child
            // was spawned as its own process-group leader, so a negative pid
            // addresses exactly its group (descendants included).
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
    }

    fn disarm(&mut self) {
        self.pid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill();
        // Direct child cleanup on cancellation/drop is handled by
        // `kill_on_drop(true)` on the Tokio command.
    }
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

/// Synthesized `403` for a request on a policed host that no rule covers.
/// See the call site: forwarding it would send the real credential upstream
/// with no policy applied.
fn unpoliced_request_response(method: &str, path: &str) -> Vec<u8> {
    let body = format!(
        "{{\"message\":\"microsandbox: {} {} matches no intercept rule on this host; \
         refused rather than forwarded with credentials\"}}",
        sanitize(method),
        sanitize(path)
    );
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
    out.extend_from_slice(body.as_bytes());
    out
}

/// Reject bare CR or bare LF in a request head. A trailing CR is allowed only
/// while the head is incomplete and may be completed by the next chunk.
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

/// Synthesized `400` for a request we cannot parse on a policed host.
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
/// Sent to the guest in place of forwarding an unvetted request upstream —
/// see the call site for why this fails closed.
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

fn parse_request_line(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let path = parts.next()?;
    // Sanity-check the HTTP version slot so we don't intercept e.g. a
    // CONNECT preamble accidentally.
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    Some((method, path))
}

fn parse_body_framing(headers: &[u8]) -> Result<BodyFraming, FramingError> {
    let text = std::str::from_utf8(headers).map_err(|_| FramingError::Malformed)?;
    let mut lines = text.split("\r\n");
    lines.next().ok_or(FramingError::Malformed)?;
    let mut content_length = None;
    let mut transfer_encodings = Vec::new();
    let mut saw_end = false;

    for line in lines {
        if line.is_empty() {
            saw_end = true;
            break;
        }
        let (name, value) = line.split_once(':').ok_or(FramingError::Malformed)?;
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(FramingError::Malformed);
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(FramingError::Malformed);
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| FramingError::Malformed)?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            for coding in value.split(',').map(str::trim) {
                if coding.is_empty() {
                    return Err(FramingError::Malformed);
                }
                transfer_encodings.push(coding.to_ascii_lowercase());
            }
        }
    }

    if !saw_end {
        return Err(FramingError::Malformed);
    }

    if !transfer_encodings.is_empty() {
        if content_length.is_some() {
            return Err(FramingError::Malformed);
        }
        if transfer_encodings.len() != 1 || transfer_encodings[0] != "chunked" {
            return Err(FramingError::Malformed);
        }
        return Ok(BodyFraming::Chunked);
    }

    Ok(match content_length {
        Some(length) => BodyFraming::ContentLength(length),
        None => BodyFraming::None,
    })
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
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
        )
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|window| window == b"\r\n")
}

fn decode_chunked_body(raw: &[u8], max_decoded: usize) -> Result<DecodedChunked, FramingError> {
    let mut position = 0usize;
    let mut decoded = Vec::new();

    loop {
        let Some(line_len) = find_crlf(&raw[position..]) else {
            if raw.len().saturating_sub(position) > 1024 {
                return Err(FramingError::Malformed);
            }
            return Ok(DecodedChunked::NeedMore);
        };
        if line_len > 1024 {
            return Err(FramingError::Malformed);
        }
        let line = std::str::from_utf8(&raw[position..position + line_len])
            .map_err(|_| FramingError::Malformed)?;
        if line.as_bytes().contains(&b'\r') || line.as_bytes().contains(&b'\n') {
            return Err(FramingError::Malformed);
        }
        let size_part = line.split(';').next().unwrap_or("").trim();
        if size_part.is_empty() || !size_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(FramingError::Malformed);
        }
        let size = usize::from_str_radix(size_part, 16).map_err(|_| FramingError::Malformed)?;
        position = position
            .checked_add(line_len + 2)
            .ok_or(FramingError::Malformed)?;

        if size == 0 {
            loop {
                let Some(trailer_len) = find_crlf(&raw[position..]) else {
                    if raw.len().saturating_sub(position) > 8192 {
                        return Err(FramingError::Malformed);
                    }
                    return Ok(DecodedChunked::NeedMore);
                };
                if trailer_len > 8192 {
                    return Err(FramingError::Malformed);
                }
                let trailer = &raw[position..position + trailer_len];
                position = position
                    .checked_add(trailer_len + 2)
                    .ok_or(FramingError::Malformed)?;
                if trailer.is_empty() {
                    return Ok(DecodedChunked::Complete { decoded });
                }
                if trailer.contains(&b'\r') || trailer.contains(&b'\n') {
                    return Err(FramingError::Malformed);
                }
                let trailer_text =
                    std::str::from_utf8(trailer).map_err(|_| FramingError::Malformed)?;
                let Some((name, _)) = trailer_text.split_once(':') else {
                    return Err(FramingError::Malformed);
                };
                if name.is_empty() || !name.bytes().all(is_http_token_byte) {
                    return Err(FramingError::Malformed);
                }
            }
        }

        let decoded_len = decoded
            .len()
            .checked_add(size)
            .ok_or(FramingError::TooLarge)?;
        if decoded_len > max_decoded {
            return Err(FramingError::TooLarge);
        }
        let data_end = position.checked_add(size).ok_or(FramingError::Malformed)?;
        let after_data = data_end.checked_add(2).ok_or(FramingError::Malformed)?;
        if raw.len() < after_data {
            return Ok(DecodedChunked::NeedMore);
        }
        if &raw[data_end..after_data] != b"\r\n" {
            return Err(FramingError::Malformed);
        }
        decoded.extend_from_slice(&raw[position..data_end]);
        position = after_data;
    }
}

fn chunked_request_with_content_length(headers: &[u8], decoded_len: usize) -> Vec<u8> {
    let Some(end) = find_subsequence(headers, b"\r\n\r\n") else {
        return headers.to_vec();
    };
    let Ok(text) = std::str::from_utf8(&headers[..end]) else {
        return headers.to_vec();
    };
    let mut out = Vec::new();
    for (index, line) in text.split("\r\n").enumerate() {
        if line.is_empty() {
            continue;
        }
        if index > 0
            && let Some((name, _)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Content-Length: {decoded_len}\r\n\r\n").as_bytes());
    out
}

fn force_connection_close(request: &[u8]) -> Vec<u8> {
    let Some(end) = find_subsequence(request, b"\r\n\r\n") else {
        return request.to_vec();
    };
    let Ok(text) = std::str::from_utf8(&request[..end]) else {
        return request.to_vec();
    };
    let mut out = Vec::with_capacity(request.len() + 19);
    for (index, line) in text.split("\r\n").enumerate() {
        if line.is_empty() {
            continue;
        }
        if index > 0
            && let Some((name, _)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("connection")
        {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&request[end + 4..]);
    out
}

impl StreamingBody {
    fn from_framing(framing: BodyFraming) -> Self {
        match framing {
            BodyFraming::None => Self::ContentLength { remaining: 0 },
            BodyFraming::ContentLength(remaining) => Self::ContentLength { remaining },
            BodyFraming::Chunked => Self::Chunked(ChunkedStream::SizeLine { line: Vec::new() }),
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<(Vec<u8>, bool), FramingError> {
        match self {
            Self::ContentLength { remaining } => {
                let take = (*remaining).min(chunk.len());
                let output = chunk[..take].to_vec();
                *remaining -= take;
                Ok((output, *remaining == 0))
            }
            Self::Chunked(stream) => stream.feed(chunk),
        }
    }
}

impl ChunkedStream {
    fn feed(&mut self, chunk: &[u8]) -> Result<(Vec<u8>, bool), FramingError> {
        let mut current = std::mem::replace(self, Self::Done);
        let mut output = Vec::new();
        let mut position = 0usize;

        while position < chunk.len() {
            match current {
                Self::Done => break,
                Self::SizeLine { mut line } => {
                    // Consume bytes until the accumulated line ends in CRLF.
                    let mut complete = None;
                    while position < chunk.len() {
                        let byte = chunk[position];
                        position += 1;
                        line.push(byte);
                        if line.len() > 1024 {
                            return Err(FramingError::Malformed);
                        }
                        if line.ends_with(b"\r\n") {
                            complete = Some(std::mem::take(&mut line));
                            break;
                        }
                    }
                    let Some(raw_line) = complete else {
                        current = Self::SizeLine { line };
                        break;
                    };
                    let content = &raw_line[..raw_line.len() - 2];
                    if content.contains(&b'\r') || content.contains(&b'\n') {
                        return Err(FramingError::Malformed);
                    }
                    let text = std::str::from_utf8(content).map_err(|_| FramingError::Malformed)?;
                    let size_part = text.split(';').next().unwrap_or("").trim();
                    if size_part.is_empty()
                        || !size_part.bytes().all(|byte| byte.is_ascii_hexdigit())
                    {
                        return Err(FramingError::Malformed);
                    }
                    let size = usize::from_str_radix(size_part, 16)
                        .map_err(|_| FramingError::Malformed)?;
                    output.extend_from_slice(&raw_line);
                    current = if size == 0 {
                        Self::Trailers { line: Vec::new() }
                    } else {
                        Self::Data { remaining: size }
                    };
                }
                Self::Trailers { mut line } => {
                    let mut complete = None;
                    while position < chunk.len() {
                        let byte = chunk[position];
                        position += 1;
                        line.push(byte);
                        if line.len() > 8192 {
                            return Err(FramingError::Malformed);
                        }
                        if line.ends_with(b"\r\n") {
                            complete = Some(std::mem::take(&mut line));
                            break;
                        }
                    }
                    let Some(raw_line) = complete else {
                        current = Self::Trailers { line };
                        break;
                    };
                    let content = &raw_line[..raw_line.len() - 2];
                    if !content.is_empty() {
                        if content.contains(&b'\r') || content.contains(&b'\n') {
                            return Err(FramingError::Malformed);
                        }
                        let text =
                            std::str::from_utf8(content).map_err(|_| FramingError::Malformed)?;
                        let Some((name, _)) = text.split_once(':') else {
                            return Err(FramingError::Malformed);
                        };
                        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
                            return Err(FramingError::Malformed);
                        }
                    }
                    output.extend_from_slice(&raw_line);
                    if content.is_empty() {
                        current = Self::Done;
                        break;
                    }
                    current = Self::Trailers { line: Vec::new() };
                }
                Self::Data { mut remaining } => {
                    let take = remaining.min(chunk.len() - position);
                    output.extend_from_slice(&chunk[position..position + take]);
                    position += take;
                    remaining -= take;
                    current = if remaining == 0 {
                        Self::DataCrlf { seen: 0 }
                    } else {
                        Self::Data { remaining }
                    };
                }
                Self::DataCrlf { mut seen } => {
                    let expected = if seen == 0 { b'\r' } else { b'\n' };
                    let byte = chunk[position];
                    if byte != expected {
                        return Err(FramingError::Malformed);
                    }
                    output.push(byte);
                    position += 1;
                    seen += 1;
                    current = if seen == 2 {
                        Self::SizeLine { line: Vec::new() }
                    } else {
                        Self::DataCrlf { seen }
                    };
                }
            }
        }

        let done = matches!(current, Self::Done);
        *self = current;
        Ok((output, done))
    }
}

fn framing_error_to_io(error: FramingError) -> std::io::Error {
    match error {
        FramingError::Malformed => std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed or unsupported HTTP request framing",
        ),
        FramingError::TooLarge => std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "intercepted request body exceeded max_request_bytes",
        ),
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn sanitize(s: &str) -> String {
    s.chars()
        .take(80)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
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
        // rewritten *request*), not a synthesized response — good enough to
        // prove the state machine buffered the request and ran the hook on
        // it.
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
            Verdict::ForwardBuffered(req) => {
                assert!(String::from_utf8_lossy(&req).contains("POST /v1/oauth/token"));
            }
            _ => panic!("expected ForwardBuffered (hook echoed the request back)"),
        }
    }

    /// A matched request that outgrows the buffer must NOT reach upstream.
    /// Forwarding it (the old behaviour) let anything in the guest opt out
    /// of the hook's policy on demand — pad a request past the cap and it
    /// goes upstream unfiltered, with the secret layer still substituting
    /// the real credential for the guest's placeholder.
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
            Verdict::ForwardBuffered(_) | Verdict::Forward => {
                panic!("oversized matched request was forwarded upstream unfiltered")
            }
            Verdict::Hold => panic!("expected a refusal, got Hold"),
        }
        // The proxy closes the connection on `Intercept`, so the rest of the
        // oversized body never reaches the interceptor (and the request
        // head was never forwarded upstream).
    }

    /// The deny path: a hook whose stdout starts with `HTTP/` has
    /// synthesized a response, which goes back to the guest and closes the
    /// connection. This is what a repo allow-list rejection rides on, so it
    /// needs its own coverage — every other test here uses a hook that
    /// echoes the request back instead.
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
                    // Drain stdin first: the interceptor writes the request into the hook's
                    // stdin, so a hook that exits before reading races that write into an
                    // `EPIPE` and fails closed instead of answering.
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

    /// A hook that exits non-zero must fail the connection closed, not
    /// forward the buffered request. This is the third leg of the hook
    /// stdout contract documented on `maybe_dispatch` (empty / `HTTP/`-
    /// prefixed / modified-passthrough all assume a *successful* hook run);
    /// prior to this test nothing exercised the `!output.status.success()`
    /// branch in `run_hook`, so a regression there (e.g. treating a crashed
    /// hook as an empty-stdout passthrough) would have gone unnoticed.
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
                    // Drain stdin (so the interceptor's write doesn't block
                    // on a full pipe) then exit non-zero.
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

    /// A hook that runs past [`HOOK_TIMEOUT`] must fail the connection
    /// closed rather than forward the buffered request or wait indefinitely.
    ///
    /// This genuinely waits out the real 90-second timeout (tokio's
    /// paused-clock + `time::advance` combination was tried and reliably
    /// hangs here, apparently because advancing virtual time does not
    /// unstick a `tokio::process::Child` future that is still waiting on a
    /// *real* OS process — the process driver does not appear to get
    /// re-polled by `advance()` the way plain timers do) so it is `#[ignore]`d
    /// like the repo's other real-time/real-process integration tests (see
    /// `#[msb_test]`'s auto-`#[ignore]` for real VM boots). Run explicitly
    /// with `cargo test -p microsandbox-network -- --ignored
    /// hook_exceeding_timeout_fails_closed_without_forwarding` when touching
    /// `run_hook`'s timeout handling.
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
                    // A few seconds past HOOK_TIMEOUT: long enough to prove
                    // the timeout (not the hook finishing first) is what
                    // triggers the failure, short enough to keep this test's
                    // real wall-clock cost bounded.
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

    /// `dispatch_on_headers` rules decide from the request line and must
    /// never buffer the body — that is what keeps multi-MB uploads off the
    /// `max_request_bytes` path, and what the fail-closed overflow refusal
    /// relies on to not break them. Assert both halves: the hook fires as
    /// soon as the headers land, and the body that follows streams through
    /// even though it dwarfs the cap.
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
        // Headers only, declaring a body far over the cap.
        let head = b"POST /o/r.git/git-receive-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: 10000000\r\n\r\n";
        match i.process_chunk(head).await.unwrap() {
            Verdict::ForwardBuffered(req) => {
                assert!(String::from_utf8_lossy(&req).contains("git-receive-pack"));
            }
            _ => panic!("streaming rule should dispatch as soon as the headers are complete"),
        }
        // Pack data now streams: never buffered, so never refused.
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

    /// The per-connection latch was a complete bypass of whatever the hook
    /// enforces: HTTP/1.1 carries many requests per connection, so one
    /// request the rules don't cover used to disable the hook for every
    /// request after it — with the secret layer still swapping in the real
    /// credential.
    #[tokio::test]
    async fn unlisted_method_cannot_disable_the_hook_for_the_connection() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                // Only GET is policed, as a caller might register a fixed
                // method list.
                method: "GET".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        // A method no rule covers must not latch the connection open.
        match i
            .process_chunk(b"HEAD / HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap()
        {
            Verdict::Intercept(resp) => {
                assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"));
            }
            Verdict::Forward | Verdict::ForwardBuffered(_) => {
                panic!("unmatched request latched the connection open / was forwarded")
            }
            Verdict::Hold => panic!("expected a refusal"),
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
        // The guest controls TLS record boundaries, so it can defer the
        // request line past the first chunk. That used to latch.
        assert!(
            matches!(i.process_chunk(b"G").await.unwrap(), Verdict::Hold),
            "a partial request line must be held, not forwarded"
        );
        // The rest of the request arrives and is policed normally.
        let v = i
            .process_chunk(b"ET /repos/victim/private HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        assert!(
            matches!(v, Verdict::ForwardBuffered(_) | Verdict::Intercept(_)),
            "the reassembled request must reach the hook"
        );
    }

    /// RFC 7230 absolute-form is legal HTTP/1.1 and its target does not
    /// start with `/` — so a `/` prefix rule matched nothing and the
    /// request escaped policy entirely. Worse, the old unmatched branch
    /// *forwarded* it, and secret substitution runs before the interceptor,
    /// so it went upstream carrying the real credential.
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
            // Normalised to origin-form, so the rule matches and the hook
            // (here /bin/cat) gets to rule on it.
            Verdict::ForwardBuffered(req) => {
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

    /// A method no rule covers must be refused, not forwarded. The
    /// credential is already substituted by the time the interceptor sees
    /// the bytes, so "forward it just once per connection" is one
    /// credentialed request the hook never saw — and the guest can open a
    /// connection per request.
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
                assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"));
            }
            Verdict::Forward | Verdict::ForwardBuffered(_) => {
                panic!("unmatched request on a policed host was forwarded with credentials")
            }
            Verdict::Hold => panic!("expected a refusal"),
        }
    }

    /// An unpoliced SNI keeps the zero-copy fast path — long-lived
    /// streaming connections to agent APIs must not start buffering.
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
        // Hook is /bin/cat, so stdout is the request → modified passthrough.
        // The body must have been reassembled across all three chunks
        // before the hook saw it.
        match i.process_chunk(chunk3).await.unwrap() {
            Verdict::ForwardBuffered(req) => {
                assert!(String::from_utf8_lossy(&req).ends_with("0123456789"));
            }
            _ => panic!("expected ForwardBuffered (hook echoed the request back)"),
        }
    }

    /// Once a request has been handled, further bytes on the same
    /// `Interceptor` must never be forwarded: the relay terminates the
    /// connection after forcing `Connection: close` on the request.
    #[tokio::test]
    async fn completed_message_holds_further_chunks_instead_of_forwarding() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        let refusal = i
            .process_chunk(b"HEAD / HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        assert!(matches!(refusal, Verdict::Intercept(_)));

        let after = i.process_chunk(b"anything").await.unwrap();
        assert!(matches!(after, Verdict::Hold));
    }

    #[tokio::test]
    async fn keep_alive_and_pipelined_followup_requests_are_not_forwarded() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "GET".into(),
                path_prefix: "/ok".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        let first = i
            .process_chunk(
                b"GET /ok HTTP/1.1\r\nHost: api.github.com\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let Verdict::ForwardBuffered(request) = first else {
            panic!("first allowed request should be forwarded buffered");
        };
        assert!(
            String::from_utf8_lossy(&request).contains("Connection: close\r\n"),
            "forwarded request must force one request per upstream connection"
        );
        assert!(
            !String::from_utf8_lossy(&request).contains("Connection: keep-alive"),
            "keep-alive must be stripped"
        );

        // A pipelined or later keep-alive request must never take the fast path.
        let second = i
            .process_chunk(b"DELETE /other HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
            .await
            .unwrap();
        assert!(matches!(second, Verdict::Hold));
    }

    #[tokio::test]
    async fn chunked_full_body_is_decoded_and_checked_by_hook() {
        let mut i = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "POST".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        let verdict = i
            .process_chunk(
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        let Verdict::ForwardBuffered(request) = verdict else {
            panic!("valid chunked request should be decoded and forwarded buffered");
        };
        let text = String::from_utf8_lossy(&request);
        assert!(text.contains("Content-Length: 11\r\n"));
        assert!(!text.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(text.ends_with("hello world"));
    }

    #[tokio::test]
    async fn malformed_or_ambiguous_framing_is_refused_not_forwarded() {
        let cases: &[(&[u8], u16)] = &[
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: nope\r\n\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: gzip\r\n\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nContent-Length : 5\r\n\r\nhello",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\nfoo\r\nhello\r\n0\r\n\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\rfoo\r\nhello\r\n0\r\n\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\nb\r\n\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\rb\r\n\r\n",
                400,
            ),
            (
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer : a\r\n\r\n",
                400,
            ),
        ];
        for (request, expected_status) in cases {
            let mut i = Interceptor::new(
                cfg(vec![InterceptRule {
                    host: "api.github.com".into(),
                    method: "POST".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers: false,
                }]),
                "api.github.com",
            );
            let verdict = i.process_chunk(request).await.unwrap();
            match verdict {
                Verdict::Intercept(response) => {
                    let text = String::from_utf8_lossy(&response);
                    assert!(
                        text.starts_with(&format!("HTTP/1.1 {expected_status}")),
                        "unexpected refusal: {text}"
                    );
                }
                _ => panic!("malformed framing must be refused, not forwarded"),
            }
        }
    }

    #[tokio::test]
    async fn malformed_chunk_framing_is_refused_on_streaming_path() {
        let cases: &[&[u8]] = &[
            b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\nfoo\r\nhello\r\n0\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\rfoo\r\nhello\r\n0\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\nb\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\rb\r\n\r\n",
        ];
        for request in cases {
            let mut i = Interceptor::new(
                cfg(vec![InterceptRule {
                    host: "api.github.com".into(),
                    method: "POST".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers: true,
                }]),
                "api.github.com",
            );
            let verdict = i.process_chunk(request).await.unwrap();
            match verdict {
                Verdict::Intercept(response) => assert!(
                    String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"),
                    "unexpected refusal for {:?}",
                    String::from_utf8_lossy(request)
                ),
                _ => panic!("malformed chunk framing must be refused on streaming path"),
            }
        }
    }

    #[tokio::test]
    async fn valid_chunk_extensions_and_trailers_are_forwarded() {
        let request = b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n";

        let mut buffered = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "POST".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: false,
            }]),
            "api.github.com",
        );
        let verdict = buffered.process_chunk(request).await.unwrap();
        let Verdict::ForwardBuffered(out) = verdict else {
            panic!("valid chunked request with extension and trailer must be forwarded");
        };
        assert!(String::from_utf8_lossy(&out).ends_with("hello"));

        let mut streaming = Interceptor::new(
            cfg(vec![InterceptRule {
                host: "api.github.com".into(),
                method: "POST".into(),
                path_prefix: "/".into(),
                dispatch_on_headers: true,
            }]),
            "api.github.com",
        );
        let verdict = streaming.process_chunk(request).await.unwrap();
        let Verdict::ForwardBuffered(out) = verdict else {
            panic!("valid streaming chunked request must be forwarded");
        };
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("5;foo=bar\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n"));
    }

    #[tokio::test]
    async fn oversized_decoded_chunked_body_is_refused() {
        let mut i = Interceptor::new(
            InterceptConfig {
                rules: vec![InterceptRule {
                    host: "api.github.com".into(),
                    method: "POST".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers: false,
                }],
                hook: Some(vec!["/bin/cat".to_string()]),
                max_request_bytes: 4,
            },
            "api.github.com",
        );
        let verdict = i
            .process_chunk(
                b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        match verdict {
            Verdict::Intercept(response) => {
                assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 413"));
            }
            _ => panic!("oversized decoded chunked body must be refused"),
        }
    }

    #[tokio::test]
    async fn bare_cr_and_lf_in_request_head_are_refused_before_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("hook-ran");
        let hook = format!(
            "echo ran > '{}'",
            marker.to_string_lossy().replace('\'', "'\\''")
        );
        let cases: &[&[u8]] = &[
            b"POST /x HTTP/1.1\nHost: api.github.com\r\nContent-Length: 0\r\n\r\n",
            b"POST /x HTTP/1.1\rHost: api.github.com\r\nContent-Length: 0\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: api.github.com\nContent-Length: 0\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: api.github.com\rContent-Length: 0\r\n\r\n",
        ];

        for dispatch_on_headers in [false, true] {
            for request in cases {
                let mut i = Interceptor::new(
                    cfg_with_hook(
                        vec![InterceptRule {
                            host: "api.github.com".into(),
                            method: "POST".into(),
                            path_prefix: "/".into(),
                            dispatch_on_headers,
                        }],
                        vec!["/bin/sh".into(), "-c".into(), hook.clone()],
                    ),
                    "api.github.com",
                );
                let verdict = i.process_chunk(request).await.unwrap();
                match verdict {
                    Verdict::Intercept(response) => assert!(
                        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"),
                        "unexpected refusal for {request:?}"
                    ),
                    _ => panic!("malformed head must be refused"),
                }
            }
        }
        assert!(!marker.exists(), "hook must not run for malformed heads");
    }

    #[tokio::test]
    async fn bare_cr_and_lf_in_request_body_are_forwarded() {
        let body = b"line1\nline2\rcarriage";
        let request = [
            b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 20\r\n\r\n".as_slice(),
            body,
        ]
        .concat();

        for dispatch_on_headers in [false, true] {
            let mut i = Interceptor::new(
                cfg(vec![InterceptRule {
                    host: "api.github.com".into(),
                    method: "POST".into(),
                    path_prefix: "/".into(),
                    dispatch_on_headers,
                }]),
                "api.github.com",
            );
            let verdict = i.process_chunk(&request).await.unwrap();
            match verdict {
                Verdict::ForwardBuffered(out) => {
                    assert!(out.ends_with(body), "request body must be preserved");
                }
                _ => panic!("body bytes do not make a request head malformed"),
            }
        }
    }

    #[tokio::test]
    async fn buffered_bare_lf_split_is_refused_but_trailing_cr_is_held() {
        let rule = InterceptRule {
            host: "api.github.com".into(),
            method: "POST".into(),
            path_prefix: "/".into(),
            dispatch_on_headers: false,
        };
        let mut rejected = Interceptor::new(cfg(vec![rule.clone()]), "api.github.com");
        assert!(matches!(
            rejected
                .process_chunk(b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nX: a")
                .await
                .unwrap(),
            Verdict::Hold
        ));
        let verdict = rejected
            .process_chunk(b"\nY: b\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert!(matches!(
            verdict,
            Verdict::Intercept(ref response)
                if String::from_utf8_lossy(response).starts_with("HTTP/1.1 400")
        ));

        let mut split_crlf = Interceptor::new(cfg(vec![rule]), "api.github.com");
        assert!(matches!(
            split_crlf
                .process_chunk(b"POST /x HTTP/1.1\r\nHost: api.github.com\r\nX: a\r")
                .await
                .unwrap(),
            Verdict::Hold
        ));
        let verdict = split_crlf
            .process_chunk(b"\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert!(!matches!(
            verdict,
            Verdict::Intercept(ref response)
                if String::from_utf8_lossy(response).starts_with("HTTP/1.1 400")
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hook_timeout_bounds_stdin_write_and_kills_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("hook.pid");
        let script = format!(
            "echo $$ > '{}'; sleep 30",
            pid_file.to_string_lossy().replace('\'', "'\\''")
        );
        let rule = InterceptRule {
            host: "api.github.com".into(),
            method: "POST".into(),
            path_prefix: "/".into(),
            dispatch_on_headers: false,
        };
        let request = vec![b'x'; 1024 * 1024];
        let started = std::time::Instant::now();
        let error = run_hook_with_timeout(
            &["/bin/sh".to_string(), "-c".to_string(), script],
            "api.github.com",
            &rule,
            &request,
            std::time::Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "timeout must bound stdin write, not just wait"
        );

        let pid: i32 = std::fs::read_to_string(&pid_file)
            .expect("hook should have recorded its pid")
            .trim()
            .parse()
            .expect("valid pid");
        let mut alive = true;
        for _ in 0..50 {
            // SAFETY: signal 0 only probes process existence.
            if unsafe { libc::kill(pid, 0) } != 0 {
                alive = false;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(!alive, "hook process group must be killed after timeout");
    }
}
