// Each string argument at the Vela ABI boundary is a
// borrowed, NUL-terminated Vela string or an ASCII constant from handlers.h.
// Only Vela runtime helpers allocate values returned to the caller.
use crate::{
    inbound::Inbound, next_id, BodyPart, Reply, State, BODY_LIMIT, HEADER_LIMIT, LISTENERS,
};
use bytes::Bytes;
use http::{
    header, request::Parts, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version,
};
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::os::fd::IntoRawFd;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::sync::{mpsc, oneshot};

#[repr(C)]
pub struct VxResult {
    value: *const c_char,
    error: *const c_char,
}
pub type Handler = unsafe extern "C" fn(*const c_char) -> VxResult;

extern "C" {
    fn vx_ok(text: *const c_char, n: usize) -> VxResult;
    fn vx_http_blob(text: *const u8, n: usize) -> VxResult;
    fn vx_error(message: *const c_char) -> VxResult;
    fn vx_release(value: *const c_char);
    pub(crate) fn vx_http_enter_handler();
    pub(crate) fn vx_http_leave_handler();
}

pub unsafe fn input<'a>(s: *const c_char) -> &'a str {
    // All callers pass valid strings under the Vela ABI.
    CStr::from_ptr(s).to_str().unwrap_or("")
}
fn ok(bytes: &[u8]) -> VxResult {
    unsafe { vx_ok(bytes.as_ptr().cast(), bytes.len()) }
}
fn error(msg: &str) -> VxResult {
    let c = CString::new(msg).unwrap_or_default();
    unsafe { vx_error(c.as_ptr()) }
}
pub fn result(r: Result<String, String>) -> VxResult {
    match r {
        Ok(s) => ok(s.as_bytes()),
        Err(e) => error(&e),
    }
}

struct Context {
    id: String,
    parts: Parts,
    body: Inbound,
    peer: crate::Peer,
    relay: Option<Arc<AtomicBool>>,
    response: Option<oneshot::Sender<Reply>>,
    chunks: Option<mpsc::Sender<BodyPart>>,
    state: Arc<State>,
}
thread_local! { static CURRENT:RefCell<Option<Context>>=const { RefCell::new(None) }; }
pub fn in_handler() -> bool {
    crate::handoff::in_callback_thread() || CURRENT.with(|c| c.borrow().is_some())
}

pub fn handle(
    state: &Arc<State>,
    parts: Parts,
    body: Inbound,
    peer: crate::Peer,
    response: oneshot::Sender<Reply>,
) {
    let id = next_id('r');
    let req = ok(id.as_bytes());
    CURRENT.with(|c| {
        c.replace(Some(Context {
            id,
            parts,
            body,
            peer,
            relay: None,
            response: Some(response),
            chunks: None,
            state: state.clone(),
        }))
    });
    // Reference-counted strings are created and released on the same thread.
    // Dropping an unanswered response signals the protocol driver to send 500.
    unsafe {
        vx_http_enter_handler();
        let reply = (state.handler)(req.value);
        vx_release(reply.value);
        vx_release(reply.error);
        vx_release(req.value);
        vx_release(req.error);
        vx_http_leave_handler();
    }
    if let Some(mut c) = CURRENT.with(|c| c.take()) {
        // A propagated input error still has an HTTP meaning. Avoid exposing a
        // handler's private error string when no explicit response was sent.
        if let Some(tx) = c.response.take() {
            let mut reply =
                Reply::error(c.body.failure.unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
            if !c.body.done() && matches!(c.parts.version, Version::HTTP_10 | Version::HTTP_11) {
                reply
                    .headers
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            let _ = tx.send(reply);
        }
    }
}

fn field_bytes(h: &HeaderMap) -> Vec<u8> {
    let mut buffer = Vec::new();
    for (name, value) in h {
        if !buffer.is_empty() {
            buffer.extend_from_slice(b"\r\n");
        }
        buffer.extend_from_slice(name.as_str().as_bytes());
        buffer.extend_from_slice(b": ");
        buffer.extend_from_slice(value.as_bytes());
    }
    buffer
}

// The output is a checked mutable loan from the calling handler. No
// addresses or Vela allocations cross from the executor to this worker.
#[no_mangle]
pub unsafe extern "C" fn vx_transport_metrics(
    key: *const c_char,
    out: *mut u64,
    count: usize,
) -> VxResult {
    let id = input(key);
    if id.starts_with("@l") {
        return LISTENERS.with(|v| {
            if v.borrow().contains_key(id) {
                error("expected an HTTP request")
            } else {
                error("unknown or closed HTTP listener")
            }
        });
    }
    CURRENT.with(|cell| {
        let request = cell.borrow();
        let Some(c) = request.as_ref().filter(|c| c.id == id) else {
            return error("expired HTTP request");
        };
        let counters = c.state.snapshot();
        if count != counters.len() {
            return error("expected seven HTTP counters");
        }
        std::slice::from_raw_parts_mut(out, count).copy_from_slice(&counters);
        ok(b"")
    })
}

#[no_mangle]
pub unsafe extern "C" fn vx_transport_read(
    key: *const c_char,
    op: *const c_char,
    arg: *const c_char,
) -> VxResult {
    let (id, op, arg) = (input(key), input(op), input(arg));
    if id.starts_with("@l") {
        return LISTENERS.with(|v| {
            let mut list = v.borrow_mut();
            let Some(server) = list.get_mut(id) else {
                return error("unknown or closed HTTP listener");
            };
            if let Some(key) = op.strip_prefix("set-") {
                return result(server.configure(key, arg));
            }
            match op {
                "port" => ok(server.port.to_string().as_bytes()),
                "shutdown" => {
                    list.remove(id);
                    ok(b"")
                }
                _ => error("expected an HTTP request"),
            }
        });
    }
    CURRENT.with(|cell| {
        let mut request = cell.borrow_mut();
        let Some(c) = request.as_mut().filter(|c| c.id == id) else {
            return error("expired HTTP request");
        };
        match op {
            "shutdown" => {
                c.state.stop.send_replace(true);
                return ok(b"");
            }
            "peer" => return ok(c.peer.ip.to_string().as_bytes()),
            "trace" => return ok(c.id.as_bytes()),
            "clientCertificate" => {
                return vx_http_blob(c.peer.certificate.as_ptr(), c.peer.certificate.len())
            }
            "set-reloadTLS" => {
                return match c.state.tls.get() {
                    Some(tls) if !*c.state.stop.borrow() => result(tls.reload(c.state.limits)),
                    _ => error("expected a running TLS listener"),
                }
            }
            _ => (),
        }
        if c.response.is_none() && c.chunks.is_none() {
            return error("HTTP request already answered");
        }
        match op {
            "method" => ok(c.parts.method.as_str().as_bytes()),
            "target" => ok(c
                .parts
                .uri
                .path_and_query()
                .map_or("/", |v| v.as_str())
                .as_bytes()),
            "protocol" => ok(match c.parts.version {
                Version::HTTP_10 => b"HTTP/1.0",
                Version::HTTP_11 => b"HTTP/1.1",
                Version::HTTP_2 => b"HTTP/2",
                Version::HTTP_3 => b"HTTP/3",
                _ => return error("unknown HTTP version"),
            }),
            "header" => match HeaderName::from_bytes(arg.as_bytes()) {
                Ok(name) => ok(c
                    .parts
                    .headers
                    .get(name)
                    .map_or(b"".as_slice(), HeaderValue::as_bytes)),
                Err(_) => error("invalid HTTP header name"),
            },
            "headers" => ok(&field_bytes(&c.parts.headers)),
            "rawHeaders" => {
                let bytes = field_bytes(&c.parts.headers);
                vx_http_blob(bytes.as_ptr(), bytes.len())
            }
            "trailers" if c.body.done() => ok(&field_bytes(&c.body.trailers)),
            "trailers" => error("read the HTTP body to EOF before accessing trailers"),
            "body" | "bodyChunk" | "bodyBytes" => {
                let prior = c.body.failure;
                match c.body.take(op == "bodyChunk") {
                    Ok(bytes) => match op {
                        "body" => ok(&bytes),
                        _ => vx_http_blob(bytes.as_ptr(), bytes.len()),
                    },
                    Err(e) => {
                        if let (None, Some(status)) = (prior, c.body.failure) {
                            c.state.metrics.reject(status);
                            // An interrupted duplex stream must never send a
                            // successful end marker or a second set of headers.
                            c.chunks = None;
                        }
                        error(e)
                    }
                }
            }
            _ => error("unsupported HTTP request operation"),
        }
    })
}

fn output_fields(raw: &str) -> Result<HeaderMap, &'static str> {
    if raw.len() > HEADER_LIMIT {
        return Err("HTTP response headers exceed 8192 bytes");
    }
    let mut fields = HeaderMap::new();
    let bad = "invalid HTTP response header";
    for line in raw.split_terminator("\r\n") {
        let (key, value) = line.split_once(':').ok_or(bad)?;
        let name = HeaderName::from_bytes(key.as_bytes()).map_err(|_| bad)?;
        let value =
            HeaderValue::from_bytes(value.trim_matches([' ', '\t']).as_bytes()).map_err(|_| bad)?;
        fields.append(name, value);
    }
    Ok(fields)
}

enum Output {
    Buffered(usize),
    HeadLength(usize),
    Stream,
}

impl Context {
    fn begin(&mut self, code: u64, raw: &str, output: Output) -> Result<(), &'static str> {
        let (len, stream, length_only) = match output {
            Output::Buffered(n) => (n, false, false),
            Output::HeadLength(n) => (n, false, true),
            Output::Stream => (0, true, false),
        };
        let mut state = [
            code,
            len as u64,
            stream as u64,
            (self.parts.method == Method::HEAD) as u64,
            (self.parts.version != Version::HTTP_10) as u64,
            length_only as u64,
            1,
            self.body.done() as u64,
            0,
        ];
        match self.state.policy.check(4, raw.as_bytes(), &[], &mut state) {
            0 => (),
            2 => return Err("expected final HTTP status in 200..599"),
            3 if raw.len() > HEADER_LIMIT => return Err("HTTP response headers exceed 8192 bytes"),
            3 => return Err("invalid or reserved HTTP response header"),
            6 => return Err("this status requires an empty body"),
            7 => return Err("cannot stream this response"),
            _ => return Err("invalid HTTP response"),
        }
        let status = StatusCode::from_u16(code as u16).map_err(|_| "invalid HTTP status")?;
        if self.body.failure.is_some() && code < 400 {
            return Err("cannot send a successful response after a body read error");
        }
        let mut headers = output_fields(raw)?;
        if state[6] == 0 && matches!(self.parts.version, Version::HTTP_10 | Version::HTTP_11) {
            headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        if state[0] == 1 {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        }
        let tx = self
            .response
            .take()
            .ok_or("HTTP response already started")?;
        // Publish empty replies with their terminator already present.
        let (send, body) = if !stream && (len == 0 || self.parts.method == Method::HEAD) {
            (None, crate::empty_body())
        } else {
            let (send, body) = mpsc::channel(2);
            (Some(send), body)
        };
        tx.send(Reply {
            status,
            headers,
            body,
            upgrade: None,
        })
        .map_err(|_| {
            self.state.metrics.errors.fetch_add(1, Ordering::Relaxed);
            "HTTP client disconnected"
        })?;
        self.chunks = send;
        Ok(())
    }

    fn enqueue(&mut self, part: BodyPart) -> Result<(), &'static str> {
        let out = self.chunks.as_ref().ok_or("HTTP stream is not active")?;
        let reason = match out.try_send(part) {
            Ok(()) => return Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => "HTTP client disconnected",
            Err(mpsc::error::TrySendError::Full(part)) => {
                // A stream can stop making progress even while other streams
                // keep its connection active. Bound the worker wait as well.
                match tokio::runtime::Handle::current().block_on(async {
                    tokio::time::timeout(self.state.limits.write, out.send(part)).await
                }) {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(_)) => "HTTP client disconnected",
                    Err(_) => {
                        self.state.metrics.timeouts.fetch_add(1, Ordering::Relaxed);
                        "HTTP response write timed out"
                    }
                }
            }
        };
        self.chunks = None;
        self.state.metrics.errors.fetch_add(1, Ordering::Relaxed);
        Err(reason)
    }

    fn send(&mut self, data: &[u8], complete: bool) -> Result<(), &'static str> {
        if self.chunks.is_none() {
            return Err("HTTP stream is not active");
        }
        let mut chunks = data.chunks(65536);
        while let Some(chunk) = chunks.next() {
            let bytes = Bytes::copy_from_slice(chunk);
            if complete && chunks.len() == 0 {
                self.enqueue(BodyPart::End(bytes))?;
                self.chunks = None;
            } else {
                self.enqueue(BodyPart::Data(bytes))?;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), &'static str> {
        self.enqueue(BodyPart::End(Bytes::new()))?;
        self.chunks = None;
        Ok(())
    }

    fn write(
        &mut self,
        op: &str,
        code: u64,
        headers: &str,
        data: &[u8],
    ) -> Result<(), &'static str> {
        match op {
            "respond" => {
                self.begin(code, headers, Output::Buffered(data.len()))?;
                if self.chunks.is_some() {
                    self.send(data, true)?;
                }
            }
            "headLength" => {
                if self.parts.method != Method::HEAD || !data.iter().all(u8::is_ascii_digit) {
                    return Err("expected HEAD and a decimal content length");
                }
                let length = std::str::from_utf8(data)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or("invalid HEAD content length")?;
                self.begin(code, headers, Output::HeadLength(length))?;
            }
            "start" => self.begin(code, headers, Output::Stream)?,
            "chunk" => self.send(data, false)?,
            "finish" => self.finish()?,
            _ => return Err("unknown HTTP response operation"),
        }
        Ok(())
    }
}

#[no_mangle]
pub unsafe extern "C" fn vx_transport_write(
    key: *const c_char,
    op: *const c_char,
    code: u64,
    headers: *const c_char,
    data: *const u8,
    n: usize,
) -> VxResult {
    if n > BODY_LIMIT {
        return error("HTTP body exceeds 16 MiB");
    }
    let data = if n == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, n)
    };
    CURRENT.with(|cell| {
        let mut request = cell.borrow_mut();
        let Some(c) = request.as_mut().filter(|c| c.id == input(key)) else {
            return error("expired HTTP request");
        };
        match c.write(input(op), code, input(headers), data) {
            Ok(()) => ok(b""),
            Err(e) => error(e),
        }
    })
}

fn upgrade(c: &mut Context, protocol: &str, deflate: u64, accept: &str) -> Option<i32> {
    if c.parts.version != Version::HTTP_11 || c.parts.method != Method::GET || !c.body.empty() {
        return None;
    }
    let headers = &c.parts.headers;
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return None;
    }
    // Vela validates the complete header list before computing the accept
    // value. Require one copy of each mandatory field here before takeover.
    for name in [
        header::UPGRADE,
        header::CONNECTION,
        header::SEC_WEBSOCKET_VERSION,
        header::SEC_WEBSOCKET_KEY,
    ] {
        if headers.get_all(name).iter().count() != 1 {
            return None;
        }
    }
    if accept.len() != 28 {
        return None;
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(
        header::SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_str(accept).ok()?,
    );
    if !protocol.is_empty() {
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_str(protocol).ok()?,
        );
    }
    if deflate == 1 {
        headers.insert(
            header::SEC_WEBSOCKET_EXTENSIONS,
            HeaderValue::from_static(
                "permessage-deflate; server_no_context_takeover; client_no_context_takeover",
            ),
        );
    }
    // Hyper owns all network and TLS state. Hand the existing frame codec
    // a local endpoint. Neither side can access the other's stream object.
    let (client, relay) = tokio::net::UnixStream::pair().ok()?;
    let local = client.into_std().ok()?;
    let detached = Arc::new(AtomicBool::new(false));
    c.response
        .take()?
        .send(Reply {
            status: StatusCode::SWITCHING_PROTOCOLS,
            headers,
            body: crate::empty_body(),
            upgrade: Some((relay, detached.clone())),
        })
        .ok()?;
    c.relay = Some(detached);
    Some(local.into_raw_fd())
}

#[no_mangle]
pub unsafe extern "C" fn vx_transport_upgrade(
    key: *const c_char,
    protocol: *const c_char,
    deflate: u64,
    accept: *const c_char,
) -> i32 {
    CURRENT.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .filter(|c| c.id == input(key))
            .and_then(|c| upgrade(c, input(protocol), deflate, input(accept)))
            .unwrap_or(-1)
    })
}

#[no_mangle]
pub unsafe extern "C" fn vx_transport_handoff(
    payload: *mut std::ffi::c_void,
    handler: Handler,
) -> i32 {
    CURRENT.with(|cell| {
        let request = cell.borrow();
        let Some(c) = request.as_ref() else { return 0 };
        let Some(relay) = &c.relay else { return 0 };
        if *c.state.stop.borrow() {
            return 0;
        }
        i32::from(c.state.hub.offer(payload, handler, relay))
    })
}
