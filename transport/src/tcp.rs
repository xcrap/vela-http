// Hyper owns HTTP/1 framing and HTTP/2 streams. The application and HTTP/3
// transport share admission, header policy and the request/reply channel.
use crate::{inbound::Source, BodyPart, Limits, State};
use bytes::Bytes;
use http::{header, Method, Request, Response, StatusCode, Version};
use hyper::{
    body::{Body, Frame, Incoming},
    server::conn::{http1, http2},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{copy, split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UnixStream},
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout, Instant, Sleep},
};
use tokio_rustls::TlsAcceptor;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
type Relay = (OnUpgrade, (UnixStream, Arc<AtomicBool>));

pub async fn serve(listener: TcpListener, state: Arc<State>) -> Result<(), String> {
    let mut tasks = JoinSet::new();
    let stopping = state.stopping();
    tokio::pin!(stopping);
    loop {
        tokio::select! {
            biased;
            _ = &mut stopping => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                result.map_err(|e| e.to_string())?;
            }
            accepted = listener.accept() => {
                let (socket, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionAborted |
                        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => continue,
                    Err(e) => return Err(e.to_string()),
                };
                let Ok(permit) = state.connections.clone().try_acquire_owned() else {
                    state.metrics.reject(StatusCode::SERVICE_UNAVAILABLE);
                    continue
                };
                state.metrics.accepted.fetch_add(1,Ordering::Relaxed);
                let state = state.clone();
                let tls = match state.tls.get() {
                    Some(live) => Some(live.tcp.read().map_err(|_| "TLS configuration unavailable")?.clone()),
                    None => None,
                };
                tasks.spawn(async move {
                    let _permit = permit;
                    let _ = socket.set_nodelay(true);
                    connection(socket, tls, state, peer.ip()).await;
                });
            }
        }
    }
    drop(listener);
    while let Some(done) = tasks.join_next().await {
        done.map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn connection(socket: TcpStream, tls: Option<TlsAcceptor>, state: Arc<State>, peer: IpAddr) {
    if let Some(acceptor) = tls {
        #[cfg(target_os = "linux")]
        let socket = crate::tcp_linux::TlsSocket(socket);
        let stream = tokio::select! {
            _ = state.stopping() => return,
            result = timeout(state.limits.read, acceptor.accept(socket)) => match result {
                Ok(Ok(stream)) => stream,
                failure => { state.metrics.handshake_failure(failure.is_err()); return; },
            }
        };
        // With TLS, use exactly the negotiated protocol. Never reinterpret
        // bytes sent on a negotiated HTTP/1.1 connection as HTTP/2.
        let h2 = match stream.get_ref().1.alpn_protocol() {
            Some(b"h2") => true,
            Some(b"http/1.1") | None => false,
            _ => return,
        };
        let certificate = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|cert| Bytes::copy_from_slice(cert.as_ref()))
            .unwrap_or_default();
        run(
            stream,
            Some(h2),
            state,
            crate::Peer {
                ip: peer,
                certificate,
            },
        )
        .await;
    } else {
        run(
            socket,
            None,
            state,
            crate::Peer {
                ip: peer,
                certificate: Bytes::new(),
            },
        )
        .await;
    }
}

async fn run<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: T,
    negotiated: Option<bool>,
    state: Arc<State>,
    peer: crate::Peer,
) {
    let (io, h2) = tokio::select! {
        _ = state.stopping() => return,
        result = timeout(state.limits.read, Socket::open(stream, negotiated, state.limits)) => match result {
            Ok(Ok(io)) => io,
            failure => { state.metrics.handshake_failure(failure.is_err()); return; },
        }
    };
    let io = TokioIo::new(io);
    let shared = state.clone();
    if h2 {
        let service =
            service_fn(move |request| handle(request, shared.clone(), peer.clone(), None));
        let connection = http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .max_concurrent_streams(state.limits.streams.unwrap_or(32))
            .max_header_list_size(state.limits.headers as u32)
            .max_send_buf_size(64 * 1024)
            .max_pending_accept_reset_streams(32)
            .max_local_error_reset_streams(64)
            .serve_connection(io, service);
        tokio::pin!(connection);
        let outcome = tokio::select! {
            outcome = &mut connection => outcome,
            _ = state.stopping() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        };
        if let Err(e) = outcome {
            record_error(&state, &e);
        }
    } else {
        let (sender, mut relay) = mpsc::channel(1);
        let service = service_fn(move |request| {
            handle(request, shared.clone(), peer.clone(), Some(sender.clone()))
        });
        let connection = http1::Builder::new()
            .timer(TokioTimer::new())
            .max_header_size(state.limits.headers)
            .max_buf_size((state.limits.headers * 2).max(8192))
            .header_read_timeout(state.limits.read)
            .serve_connection(io, service)
            .with_upgrades();
        tokio::pin!(connection);
        let result = tokio::select! {
            result = &mut connection => result,
            _ = state.stopping() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        };
        // Hyper completes the upgrade only after flushing the 101 response.
        // Keep the connection permit through the relay, including TLS.
        if let Err(e) = result {
            record_error(&state, &e);
        } else {
            if let Ok((upgrade, (local, detached))) = relay.try_recv() {
                if let Ok(Ok(upgraded)) = timeout(state.limits.read, upgrade).await {
                    let transfer = relay_websocket(upgraded, local);
                    tokio::pin!(transfer);
                    tokio::select! {
                        _ = &mut transfer => (),
                        _ = state.hub.ended() => {
                            // A detached peer need not acknowledge our close
                            // frame. Flush queued data, then release the relay.
                            if detached.load(Ordering::Acquire) {
                                let _ = timeout(Duration::from_millis(250),transfer).await;
                            } else {
                                let _ = transfer.await;
                            }
                        }
                    }
                }
            }
        }
    }
}

// The worker owns the socket lifetime. On local EOF, flush its final frames
// and release the connection permit without waiting for the peer's FIN.
// In the other direction, a peer can stop sending and still read its reply.
async fn relay_websocket(upgraded: hyper::upgrade::Upgraded, local: UnixStream) -> io::Result<()> {
    let (mut peer_in, mut peer_out) = split(TokioIo::new(upgraded));
    let (mut worker_in, mut worker_out) = local.into_split();
    let outbound = async {
        copy(&mut worker_in, &mut peer_out).await?;
        peer_out.shutdown().await
    };
    tokio::pin!(outbound);
    tokio::select! {
        result = &mut outbound => result,
        result = copy(&mut peer_in, &mut worker_out) => {
            result?;
            worker_out.shutdown().await?;
            outbound.await
        }
    }
}

struct Outgoing(Option<mpsc::Receiver<BodyPart>>);

impl Body for Outgoing {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let Some(body) = &mut self.0 else {
            return Poll::Ready(None);
        };
        match std::task::ready!(body.poll_recv(cx)) {
            Some(BodyPart::Data(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Some(BodyPart::End(bytes)) => {
                self.0 = None;
                Poll::Ready((!bytes.is_empty()).then(|| Ok(Frame::data(bytes))))
            }
            None => Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into()))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }
}

fn record_error(state: &State, error: &hyper::Error) {
    use std::error::Error;
    let mut cause = error.source();
    let mut timed_out = error.is_timeout();
    while let Some(e) = cause {
        timed_out |= e
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut);
        cause = e.source();
    }
    if timed_out || error.is_parse() {
        state.metrics.handshake_failure(timed_out);
    }
}

async fn handle(
    mut request: Request<Incoming>,
    state: Arc<State>,
    peer: crate::Peer,
    relay: Option<mpsc::Sender<Relay>>,
) -> Result<Response<Outgoing>, Infallible> {
    let version = request.version();
    let reject = |status| {
        state.metrics.reject(status);
        let mut response = Response::new(Outgoing(None));
        response.headers_mut().insert(
            header::CONTENT_LENGTH,
            header::HeaderValue::from_static("0"),
        );
        *response.status_mut() = status;
        if version != Version::HTTP_2 {
            response.headers_mut().insert(
                header::CONNECTION,
                header::HeaderValue::from_static("close"),
            );
        }
        Ok(response)
    };
    if request.method() == Method::CONNECT {
        return reject(StatusCode::NOT_IMPLEMENTED);
    }
    if version == Version::HTTP_11 && !request.headers().contains_key(header::HOST) {
        return reject(StatusCode::BAD_REQUEST);
    }
    let mut encodings = request.headers().get_all(header::TRANSFER_ENCODING).iter();
    if let Some(value) = encodings.next() {
        if !value.as_bytes().eq_ignore_ascii_case(b"chunked") || encodings.next().is_some() {
            return reject(StatusCode::BAD_REQUEST);
        }
    }
    let mut expects = request.headers().get_all(header::EXPECT).iter();
    if let Some(value) = expects.next() {
        if version == Version::HTTP_10
            || !value.as_bytes().eq_ignore_ascii_case(b"100-continue")
            || expects.next().is_some()
        {
            return reject(StatusCode::EXPECTATION_FAILED);
        }
    }
    let Ok(permit) = state.slots.clone().try_acquire_owned() else {
        return reject(StatusCode::SERVICE_UNAVAILABLE);
    };
    let upgrade = (version == Version::HTTP_11 && request.headers().contains_key(header::UPGRADE))
        .then(|| hyper::upgrade::on(&mut request));
    let (parts, input) = request.into_parts();
    let head = parts.method == Method::HEAD;
    let reply = state
        .dispatch(parts, Source::Tcp(input), permit, peer)
        .await;
    if reply.status == StatusCode::SWITCHING_PROTOCOLS {
        let (Some(tx), Some(upgrade), Some(local)) = (relay, upgrade, reply.upgrade) else {
            return reject(StatusCode::BAD_REQUEST);
        };
        if tx.try_send((upgrade, local)).is_err() {
            return reject(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    let empty = head
        || reply.status.is_informational()
        || matches!(
            reply.status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        );
    let mut response = Response::new(Outgoing((!empty).then_some(reply.body)));
    *response.status_mut() = reply.status;
    *response.headers_mut() = reply.headers;
    Ok(response)
}

// Detect prior-knowledge HTTP/2 even if the TCP preface arrives in pieces.
// Replay every byte to Hyper, which still validates the complete preface.
struct Socket<T> {
    limits: Limits,
    inner: T,
    prefix: Bytes,
    idle: Option<Pin<Box<Sleep>>>,
    write: Option<Pin<Box<Sleep>>>,
}

impl<T: AsyncRead + Unpin> Socket<T> {
    async fn open(
        mut inner: T,
        negotiated: Option<bool>,
        limits: Limits,
    ) -> io::Result<(Self, bool)> {
        let mut prefix = [0; PREFACE.len()];
        let mut n = 0;
        if negotiated != Some(false) {
            while n < PREFACE.len() && PREFACE.starts_with(&prefix[..n]) {
                let read = inner.read(&mut prefix[n..]).await?;
                if read == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                n += read;
            }
        }
        let h2 = prefix[..n] == *PREFACE;
        if negotiated == Some(true) && !h2 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let socket = Self {
            limits,
            inner,
            prefix: Bytes::copy_from_slice(&prefix[..n]),
            idle: None,
            write: None,
        };
        Ok((socket, h2))
    }
}

// Reuse the same timer through spurious wakeups. A successful write also
// counts as activity for a one-way stream.
fn bounded<T>(
    result: Poll<io::Result<T>>,
    timer: &mut Option<Pin<Box<Sleep>>>,
    duration: Duration,
    cx: &mut Context<'_>,
) -> Poll<io::Result<T>> {
    if result.is_ready() {
        *timer = None;
    } else if timer
        .get_or_insert_with(|| Box::pin(sleep(duration)))
        .as_mut()
        .poll(cx)
        .is_ready()
    {
        return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
    }
    result
}

impl<T: AsyncRead + Unpin> AsyncRead for Socket<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let count = buf.remaining().min(this.prefix.len());
            buf.put_slice(&this.prefix.split_to(count));
            return Poll::Ready(Ok(()));
        }
        bounded(
            Pin::new(&mut this.inner).poll_read(cx, buf),
            &mut this.idle,
            this.limits.idle,
            cx,
        )
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Socket<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            if let Some(timer) = &mut this.idle {
                timer.as_mut().reset(Instant::now() + this.limits.idle);
            }
        }
        bounded(result, &mut this.write, this.limits.write, cx)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        bounded(
            Pin::new(&mut this.inner).poll_flush(cx),
            &mut this.write,
            this.limits.write,
            cx,
        )
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        bounded(
            Pin::new(&mut this.inner).poll_shutdown(cx),
            &mut this.write,
            this.limits.write,
            cx,
        )
    }
}
