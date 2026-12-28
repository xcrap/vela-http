// The async runtime owns protocol state. A worker only sees a request ID,
// ordinary Vela strings and the existing http.respond / chunk API.
mod bridge;
mod config;
mod dispatch;
mod h2_server;
mod h3_server;
mod handoff;
mod inbound;
mod metrics;
mod signals;
mod tcp;
#[cfg(target_os = "linux")]
mod tcp_linux;
mod tls;

use bridge::{input, result, Handler, VxResult};
use bytes::Bytes;
use config::Limits;
use http::{HeaderMap, StatusCode};
use rustls::ServerConfig;
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::c_char;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::sync::{OnceLock, RwLock};

use tokio::sync::{mpsc, watch, Semaphore};

const BODY_LIMIT: usize = 16 * 1024 * 1024;
const HEADER_LIMIT: usize = 8192;

struct Listener {
    files: Option<tls::Files>,
    limits: Limits,
    tcp: TcpListener,
    port: u16,
    tls: Option<ServerConfig>,
    quic: Option<(UdpSocket, ServerConfig)>,
}

#[derive(Clone)]
struct Peer {
    ip: IpAddr,
    certificate: Bytes,
}

struct State {
    hub: handoff::Hub,
    tls: OnceLock<tls::Live>,
    metrics: metrics::Metrics,
    limits: Limits,
    worker_count: usize,
    connections: Arc<Semaphore>,
    slots: Arc<Semaphore>,
    workers: Arc<Semaphore>,
    stop: watch::Sender<bool>,
    remaining: Option<AtomicU64>,
    handler: Handler,
    policy: dispatch::Policy,
    advertised: Option<http::HeaderValue>,
}

// End is explicit. A closed channel alone indicates that a handler returned
// without finishing the stream. Never report a truncated reply as complete.
enum BodyPart {
    Data(Bytes),
    // A fixed response must mark its final bytes in the same queue item.
    // HTTP/1 can discard the receiver once Content-Length is satisfied.
    End(Bytes),
}

fn empty_body() -> mpsc::Receiver<BodyPart> {
    let (tx, rx) = mpsc::channel(1);
    let _ = tx.try_send(BodyPart::End(Bytes::new()));
    rx
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: mpsc::Receiver<BodyPart>,
    upgrade: Option<(tokio::net::UnixStream, Arc<AtomicBool>)>,
}

thread_local! {
    static LISTENERS: RefCell<HashMap<String, Listener>> = RefCell::new(HashMap::new());
}

fn next_id(kind: char) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("@{kind}{}", NEXT.fetch_add(1, Ordering::Relaxed))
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
    let files = files.map(|(cert, key)| tls::Files {
        cert: cert.to_owned(),
        key: key.to_owned(),
        ca: None,
    });
    let pair = files.as_ref().map(tls::Files::load).transpose()?;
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
            files,
            limits: Limits::default(),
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
        let endpoint = if let (Some((udp, config)), Some(tcp), Some(files)) =
            (listener.quic, listener.tls, listener.files)
        {
            let quic = h3_server::endpoint(udp, config, self.limits)?;
            let live = tls::Live {
                files,
                tcp: RwLock::new(tokio_rustls::TlsAcceptor::from(Arc::new(tcp))),
                quic: quic.clone(),
            };
            self.tls.set(live).map_err(|_| "duplicate TLS setup")?;
            Some(quic)
        } else {
            None
        };
        let streams = tcp::serve(tcp, self.clone());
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
        let signals = if self.limits.signals {
            Some(signals::Signals::install()?)
        } else {
            None
        };
        let termination = async {
            if let Some(signals) = &signals {
                signals.wait().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            result = &mut drivers => return result,
            _ = self.stopping() => (),
            _ = termination => { self.stop.send_replace(true); }
        }
        self.hub.close();
        tokio::time::timeout(self.limits.grace, drivers)
            .await
            .map_err(|_| "HTTP shutdown deadline exceeded".to_string())?
    }
}

fn run(
    id: &str,
    workers: u64,
    limit: u64,
    handler: Handler,
    policy: dispatch::Policy,
) -> Result<String, String> {
    let mut budget = [0; 9];
    budget[0] = workers;
    if policy.check(6, &[], &[], &mut budget) != 0 {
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
        hub: handoff::Hub::new(),
        tls: OnceLock::new(),
        metrics: metrics::Metrics::default(),
        limits: listener.limits,
        worker_count: n,
        connections: Arc::new(Semaphore::new(listener.limits.connections)),
        slots: Arc::new(Semaphore::new(budget[1] as usize)),
        workers: Arc::new(Semaphore::new(n)),
        stop: watch::channel(false).0,
        remaining: (limit != 0).then(|| AtomicU64::new(limit)),
        handler,
        policy,
        advertised,
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(budget[2] as usize)
        .max_blocking_threads(n)
        .thread_stack_size(4 * 1024 * 1024)
        .enable_all()
        .build()
        .map_err(|e| format!("HTTP worker setup: {e}"))?;
    let result = runtime.block_on(state.clone().serve(listener));
    state.hub.join()?;
    result?;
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
unsafe extern "C" fn vx_http_run_policy_v2(
    id: *const c_char,
    workers: u64,
    limit: u64,
    handler: Handler,
    policy: dispatch::Policy,
) -> VxResult {
    result(run(input(id), workers, limit, handler, policy))
}
