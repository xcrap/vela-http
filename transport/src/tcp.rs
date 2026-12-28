// Hyper owns HTTP/1 framing and HTTP/2 streams. The application and HTTP/3
// transport share admission, header policy and the request/reply channel.
use crate::{BodyPart, State, BODY_LIMIT, HEADER_LIMIT};
use bytes::{Bytes, BytesMut};
use http::{header, HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, LengthLimitError, Limited};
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
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream, UnixStream},
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout, Instant, Sleep},
};
use tokio_rustls::TlsAcceptor;

const READ: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);
const WRITE: Duration = Duration::from_secs(10);
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
type Relay = (OnUpgrade, UnixStream);

pub async fn serve(
    listener: TcpListener,
    tls: Option<rustls::ServerConfig>,
    state: Arc<State>,
) -> Result<(), String> {
    let tls = tls.map(|config| TlsAcceptor::from(Arc::new(config)));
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
                let socket = match accepted {
                    Ok((socket, _)) => socket,
                    Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionAborted |
                        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => continue,
                    Err(e) => return Err(e.to_string()),
                };
                let Ok(permit) = state.connections.clone().try_acquire_owned() else { continue };
                let state = state.clone();
                let tls = tls.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let _ = socket.set_nodelay(true);
                    connection(socket, tls, state).await;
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

async fn connection(socket: TcpStream, tls: Option<TlsAcceptor>, state: Arc<State>) {
    if let Some(acceptor) = tls {
        #[cfg(target_os = "linux")]
        let socket = crate::tcp_linux::TlsSocket(socket);
        let stream = tokio::select! {
            _ = state.stopping() => return,
            result = timeout(READ, acceptor.accept(socket)) => match result {
                Ok(Ok(stream)) => stream,
                _ => return,
            }
        };
        // With TLS, use exactly the negotiated protocol. Never reinterpret
        // bytes sent on a negotiated HTTP/1.1 connection as HTTP/2.
        let h2 = match stream.get_ref().1.alpn_protocol() {
            Some(b"h2") => true,
            Some(b"http/1.1") | None => false,
            _ => return,
        };
        run(stream, Some(h2), state).await;
    } else {
        run(socket, None, state).await;
    }
}

async fn run<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: T,
    negotiated: Option<bool>,
    state: Arc<State>,
) {
    let (io, h2) = tokio::select! {
        _ = state.stopping() => return,
        result = timeout(READ, Socket::open(stream, negotiated)) => match result {
            Ok(Ok(io)) => io,
            _ => return,
        }
    };
    let io = TokioIo::new(io);
    let shared = state.clone();
    if h2 {
        let service = service_fn(move |request| handle(request, shared.clone(), None));
        let connection = http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .max_concurrent_streams(32)
            .max_header_list_size(HEADER_LIMIT as u32)
            .max_send_buf_size(64 * 1024)
            .max_pending_accept_reset_streams(32)
            .max_local_error_reset_streams(64)
            .serve_connection(io, service);
        tokio::pin!(connection);
        tokio::select! {
            _ = &mut connection => {}
            _ = state.stopping() => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    } else {
        let (sender, mut relay) = mpsc::channel(1);
        let service =
            service_fn(move |request| handle(request, shared.clone(), Some(sender.clone())));
        let connection = http1::Builder::new()
            .timer(TokioTimer::new())
            .max_header_size(HEADER_LIMIT)
            .max_buf_size(HEADER_LIMIT * 2)
            .header_read_timeout(READ)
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
        if result.is_ok() {
            if let Ok((upgrade, mut local)) = relay.try_recv() {
                if let Ok(Ok(upgraded)) = timeout(READ, upgrade).await {
                    let _ = copy_bidirectional(&mut TokioIo::new(upgraded), &mut local).await;
                }
            }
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
            Some(BodyPart::End) => {
                self.0 = None;
                Poll::Ready(None)
            }
            None => Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into()))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }
}

async fn collect(body: Incoming) -> Result<(Bytes, HeaderMap), StatusCode> {
    if body.size_hint().lower() > BODY_LIMIT as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut input = Limited::new(body, BODY_LIMIT);
    let mut bytes = BytesMut::new();
    let mut trailers = None;
    // Copy incrementally so a client sending one byte per frame cannot
    // accumulate millions of retained frame allocations.
    while let Some(frame) = input.frame().await {
        let frame = frame.map_err(|e| {
            if e.is::<LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
        })?;
        match frame.into_data() {
            Ok(data) if trailers.is_none() => bytes.extend_from_slice(&data),
            Err(frame) if trailers.is_none() => {
                trailers = Some(frame.into_trailers().map_err(|_| StatusCode::BAD_REQUEST)?);
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    Ok((bytes.freeze(), trailers.unwrap_or_default()))
}

async fn handle(
    mut request: Request<Incoming>,
    state: Arc<State>,
    relay: Option<mpsc::Sender<Relay>>,
) -> Result<Response<Outgoing>, Infallible> {
    let version = request.version();
    let reject = |status| {
        let mut response = Response::new(Outgoing(None));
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
    let (body, trailers) = match timeout(READ, collect(input)).await {
        Ok(Ok(data)) => data,
        Ok(Err(status)) => return reject(status),
        Err(_) => return reject(StatusCode::REQUEST_TIMEOUT),
    };
    let head = parts.method == Method::HEAD;
    let reply = state.dispatch(parts, body, trailers, permit).await;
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
    inner: T,
    prefix: Bytes,
    idle: Option<Pin<Box<Sleep>>>,
    write: Option<Pin<Box<Sleep>>>,
}

impl<T: AsyncRead + Unpin> Socket<T> {
    async fn open(mut inner: T, negotiated: Option<bool>) -> io::Result<(Self, bool)> {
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
            IDLE,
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
                timer.as_mut().reset(Instant::now() + IDLE);
            }
        }
        bounded(result, &mut this.write, WRITE, cx)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        bounded(
            Pin::new(&mut this.inner).poll_flush(cx),
            &mut this.write,
            WRITE,
            cx,
        )
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        bounded(
            Pin::new(&mut this.inner).poll_shutdown(cx),
            &mut this.write,
            WRITE,
            cx,
        )
    }
}
