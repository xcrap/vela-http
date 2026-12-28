// The async runtime owns protocol state. A worker only sees a request ID,
// ordinary Vela strings and the existing http.respond / chunk API.
mod bridge;
mod dispatch;
mod h3_server;
mod tcp;
#[cfg(target_os = "linux")]
mod tcp_linux;

use bridge::{input, result, Handler, VxResult};
use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::c_char;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::{mpsc, watch, Semaphore};

const BODY_LIMIT: usize = 16 * 1024 * 1024;
const HEADER_LIMIT: usize = 8192;
const GRACE: Duration = Duration::from_secs(10);

struct Listener {
    tcp: TcpListener,
    port: u16,
    tls: Option<ServerConfig>,
    quic: Option<(UdpSocket, ServerConfig)>,
}

struct State {
    connections: Arc<Semaphore>,
    slots: Arc<Semaphore>,
    workers: Arc<Semaphore>,
    stop: watch::Sender<bool>,
    remaining: Option<AtomicU64>,
    handler: Handler,
    advertised: Option<http::HeaderValue>,
}

// End is explicit. A closed channel alone indicates that a handler returned
// without finishing the stream. Never report a truncated reply as complete.
enum BodyPart {
    Data(Bytes),
    End,
}

fn empty_body() -> mpsc::Receiver<BodyPart> {
    let (tx, rx) = mpsc::channel(1);
    let _ = tx.try_send(BodyPart::End);
    rx
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: mpsc::Receiver<BodyPart>,
    upgrade: Option<tokio::net::UnixStream>,
}

thread_local! {
    static LISTENERS: RefCell<HashMap<String, Listener>> = RefCell::new(HashMap::new());
}

fn next_id(kind: char) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("@{kind}{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn credentials(cert: &str, key: &str) -> Result<(ServerConfig, ServerConfig), String> {
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("cannot open TLS certificate chain: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid TLS certificate: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("cannot read TLS private key: {e}"))?;
    // Use the same explicit provider on TCP and QUIC and disable 0-RTT.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = |versions: &[&'static rustls::SupportedProtocolVersion]| {
        ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(chain.clone(), key.clone_key())
            .map_err(|e| format!("invalid TLS certificate or mismatched private key: {e}"))
    };
    let mut tls = config(&[&rustls::version::TLS13, &rustls::version::TLS12])?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tls.max_early_data_size = 0;
    let quic = config(&[&rustls::version::TLS13])?;
    Ok((tls, quic))
}

fn listen(address: &str, port: u64, files: Option<(&str, &str)>) -> Result<String, String> {
    if bridge::in_handler() {
        return Err("cannot open a worker listener in a handler".into());
    }
    if LISTENERS.with(|v| v.borrow().len()) >= 8 {
        return Err("too many HTTP listeners".into());
    }
    let ip = match address {
        "" | "localhost" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        s => s.parse().map_err(|_| "expected a numeric listen address")?,
    };
    let port = u16::try_from(port).map_err(|_| "HTTP port must be in 0..65535")?;
    let pair = files
        .map(|(cert, key)| credentials(cert, key))
        .transpose()?;
    // Bind both sockets before returning. If UDP fails, drop TCP as well.
    // Retry an ephemeral selection when its UDP port is independently busy.
    let mut attempts = if port == 0 { 8 } else { 1 };
    let listener = loop {
        attempts -= 1;
        let tcp = TcpListener::bind(SocketAddr::new(ip, port))
            .map_err(|e| format!("HTTP TCP bind: {e}"))?;
        tcp.set_nonblocking(true).map_err(|e| e.to_string())?;
        let addr = tcp.local_addr().map_err(|e| e.to_string())?;
        let udp = if pair.is_some() {
            match UdpSocket::bind(addr) {
                Ok(socket) => Some(socket),
                Err(e) if attempts > 0 && e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => return Err(format!("HTTP/3 UDP bind: {e}")),
            }
        } else {
            None
        };
        let (tls, quic) = match pair {
            Some((t, q)) => (Some(t), udp.map(|s| (s, q))),
            None => (None, None),
        };
        break Listener {
            tcp,
            port: addr.port(),
            tls,
            quic,
        };
    };
    let id = next_id('l');
    LISTENERS.with(|v| v.borrow_mut().insert(id.clone(), listener));
    Ok(id)
}

impl State {
    async fn stopping(&self) {
        let mut stop = self.stop.subscribe();
        let _ = stop.wait_for(|done| *done).await;
    }

    async fn serve(self: Arc<Self>, listener: Listener) -> Result<(), String> {
        let tcp = tokio::net::TcpListener::from_std(listener.tcp).map_err(|e| e.to_string())?;
        let endpoint = listener
            .quic
            .map(|(s, tls)| h3_server::endpoint(s, tls))
            .transpose()?;
        let streams = tcp::serve(tcp, listener.tls, self.clone());
        let datagrams = async {
            if let Some(ep) = endpoint {
                h3_server::serve(ep, self.clone()).await?;
            }
            Ok::<_, String>(())
        };
        let drivers = async {
            tokio::try_join!(streams, datagrams)?;
            Ok(())
        };
        tokio::pin!(drivers);
        tokio::select! {
            result = &mut drivers => result,
            _ = self.stopping() => tokio::time::timeout(GRACE, drivers).await
                .map_err(|_| "HTTP shutdown deadline exceeded".to_string())?,
        }
    }
}

fn run(id: &str, workers: u64, limit: u64, handler: Handler) -> Result<String, String> {
    if !(1..=32).contains(&workers) {
        return Err("expected 1..32 HTTP handler workers".into());
    }
    let listener = LISTENERS
        .with(|v| v.borrow_mut().remove(id))
        .ok_or("http.run requires a live http.listenTls or http.listenConcurrent listener")?;
    let advertised = if listener.quic.is_some() {
        Some(
            http::HeaderValue::from_str(&format!("h3=\":{}\"; ma=300", listener.port))
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let n = workers as usize;
    let state = Arc::new(State {
        connections: Arc::new(Semaphore::new(64)),
        slots: Arc::new(Semaphore::new((2 * n).clamp(4, 32))),
        workers: Arc::new(Semaphore::new(n)),
        stop: watch::channel(false).0,
        remaining: (limit != 0).then(|| AtomicU64::new(limit)),
        handler,
        advertised,
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(n.min(4))
        .max_blocking_threads(n)
        .thread_stack_size(4 * 1024 * 1024)
        .enable_all()
        .build()
        .map_err(|e| format!("HTTP worker setup: {e}"))?;
    runtime.block_on(state.serve(listener))?;
    Ok(String::new())
}

#[no_mangle]
unsafe extern "C" fn vx_http_listen_tls(
    addr: *const c_char,
    port: u64,
    cert: *const c_char,
    key: *const c_char,
) -> VxResult {
    result(listen(input(addr), port, Some((input(cert), input(key)))))
}

#[no_mangle]
unsafe extern "C" fn vx_http_listen_concurrent(addr: *const c_char, port: u64) -> VxResult {
    result(listen(input(addr), port, None))
}

#[no_mangle]
unsafe extern "C" fn vx_http_run(
    id: *const c_char,
    workers: u64,
    limit: u64,
    handler: Handler,
) -> VxResult {
    result(run(input(id), workers, limit, handler))
}
