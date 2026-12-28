// The only unsafe boundary in the transport. Every string argument is a
// borrowed, NUL-terminated Vela string or an ASCII constant from handlers.h.
// Only vx_ok/vx_error allocate values returned to Vela.
use crate::{
    dispatch::framing, next_id, BodyPart, Reply, State, BODY_LIMIT, HEADER_LIMIT, LISTENERS,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http::{
    header, request::Parts, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version,
};
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::os::fd::IntoRawFd;
use tokio::sync::{mpsc, oneshot, watch};

#[repr(C)]
pub struct VxResult {
    value: *const c_char,
    error: *const c_char,
}
pub type Handler = unsafe extern "C" fn(*const c_char) -> VxResult;

extern "C" {
    fn vx_ok(text: *const c_char, n: usize) -> VxResult;
    fn vx_error(message: *const c_char) -> VxResult;
    fn vx_release(value: *const c_char);
    fn vx_http_enter_handler();
    fn vx_http_leave_handler();
    fn vx_http_upgrade_key(
        upgrade: *const c_char,
        connection: *const c_char,
        version: *const c_char,
        key: *const c_char,
        output: *mut c_char,
    ) -> i32;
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
    body: Bytes,
    trailers: HeaderMap,
    response: Option<oneshot::Sender<Reply>>,
    chunks: Option<mpsc::Sender<BodyPart>>,
    stop: watch::Sender<bool>,
}
thread_local! { static CURRENT:RefCell<Option<Context>>=const { RefCell::new(None) }; }
pub fn in_handler() -> bool {
    CURRENT.with(|c| c.borrow().is_some())
}

pub fn handle(
    state: &State,
    parts: Parts,
    body: Bytes,
    trailers: HeaderMap,
    response: oneshot::Sender<Reply>,
) {
    let id = next_id('r');
    let req = ok(id.as_bytes());
    CURRENT.with(|c| {
        c.replace(Some(Context {
            id,
            parts,
            body,
            trailers,
            response: Some(response),
            chunks: None,
            stop: state.stop.clone(),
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
    CURRENT.with(|c| c.take());
}

fn fields(h: &HeaderMap) -> VxResult {
    let mut buffer = Vec::new();
    for (name, value) in h {
        if !buffer.is_empty() {
            buffer.extend_from_slice(b"\r\n");
        }
        buffer.extend_from_slice(name.as_str().as_bytes());
        buffer.extend_from_slice(b": ");
        buffer.extend_from_slice(value.as_bytes());
    }
    ok(&buffer)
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
            let Some(server) = list.get(id) else {
                return error("unknown or closed HTTP listener");
            };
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
        let request = cell.borrow();
        let Some(c) = request.as_ref().filter(|c| c.id == id) else {
            return error("expired HTTP request");
        };
        if op == "shutdown" {
            c.stop.send_replace(true);
            return ok(b"");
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
            "headers" => fields(&c.parts.headers),
            "trailers" => fields(&c.trailers),
            "body" => ok(&c.body),
            "body64" => ok(STANDARD.encode(&c.body).as_bytes()),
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
        if framing(name.as_str()) || fields.len() >= 100 {
            return Err("reserved or excessive HTTP response headers");
        }
        let value =
            HeaderValue::from_bytes(value.trim_matches([' ', '\t']).as_bytes()).map_err(|_| bad)?;
        fields.append(name, value);
    }
    Ok(fields)
}

impl Context {
    fn begin(
        &mut self,
        code: u64,
        raw: &str,
        stream: bool,
        len: usize,
    ) -> Result<(), &'static str> {
        if !(200..=599).contains(&code) {
            return Err("expected final HTTP status in 200..599");
        }
        let status = StatusCode::from_u16(code as u16).map_err(|_| "invalid HTTP status")?;
        if matches!(code, 204 | 205 | 304) && (len != 0 || stream) {
            return Err("this status requires an empty body");
        }
        if stream && (self.parts.method == Method::HEAD || self.parts.version == Version::HTTP_10) {
            return Err("cannot stream this response");
        }
        let mut headers = output_fields(raw)?;
        if !stream && !matches!(code, 204 | 304) {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        }
        let tx = self
            .response
            .take()
            .ok_or("HTTP response already started")?;
        let (send, body) = mpsc::channel(2);
        tx.send(Reply {
            status,
            headers,
            body,
            upgrade: None,
        })
        .map_err(|_| "HTTP client disconnected")?;
        self.chunks = Some(send);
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
                    tokio::time::timeout(std::time::Duration::from_secs(10), out.send(part)).await
                }) {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(_)) => "HTTP client disconnected",
                    Err(_) => "HTTP response write timed out",
                }
            }
        };
        self.chunks = None;
        Err(reason)
    }

    fn send(&mut self, data: &[u8]) -> Result<(), &'static str> {
        if self.chunks.is_none() {
            return Err("HTTP stream is not active");
        }
        for chunk in data.chunks(65536) {
            self.enqueue(BodyPart::Data(Bytes::copy_from_slice(chunk)))?;
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), &'static str> {
        self.enqueue(BodyPart::End)?;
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
                self.begin(code, headers, false, data.len())?;
                if self.parts.method == Method::HEAD || matches!(code, 204 | 205 | 304) {
                    self.chunks = None;
                } else {
                    self.send(data)?;
                    self.finish()?;
                }
            }
            "start" => self.begin(code, headers, true, 0)?,
            "chunk" => self.send(data)?,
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

fn upgrade(c: &mut Context) -> Option<i32> {
    if c.parts.version != Version::HTTP_11 || c.parts.method != Method::GET || !c.body.is_empty() {
        return None;
    }
    let headers = &c.parts.headers;
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return None;
    }
    let field = |name: &str| {
        let mut values = headers.get_all(name).iter();
        let val = CString::new(values.next()?.as_bytes()).ok()?;
        values.next().is_none().then_some(val)
    };
    let upgrade = field("upgrade")?;
    let conn = field("connection")?;
    let version = field("sec-websocket-version")?;
    let key = field("sec-websocket-key")?;
    let mut accept = [0u8; 29];
    if unsafe {
        vx_http_upgrade_key(
            upgrade.as_ptr(),
            conn.as_ptr(),
            version.as_ptr(),
            key.as_ptr(),
            accept.as_mut_ptr().cast(),
        )
    } == 0
    {
        return None;
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(
        header::SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_bytes(&accept[..28]).ok()?,
    );
    // Hyper owns all network and TLS state. Hand the existing frame codec
    // a local endpoint. Neither side can access the other's stream object.
    let (client, relay) = tokio::net::UnixStream::pair().ok()?;
    let local = client.into_std().ok()?;
    c.response
        .take()?
        .send(Reply {
            status: StatusCode::SWITCHING_PROTOCOLS,
            headers,
            body: crate::empty_body(),
            upgrade: Some(relay),
        })
        .ok()?;
    Some(local.into_raw_fd())
}

#[no_mangle]
pub unsafe extern "C" fn vx_transport_upgrade(key: *const c_char) -> i32 {
    CURRENT.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .filter(|c| c.id == input(key))
            .and_then(upgrade)
            .unwrap_or(-1)
    })
}
