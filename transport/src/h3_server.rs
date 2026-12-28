// HTTP/3 has its own QUIC connection and stream drivers. The application
// queue, validation, body budget and shutdown signal are shared with HTTP/2.
use std::{net::UdpSocket, sync::Arc, time::Duration};

use bytes::Bytes;
use h3::{
    error::Code,
    server::{RequestResolver, RequestStream},
};
use http::{header, Method, Response, StatusCode};
use quinn::{crypto::rustls::QuicServerConfig, Endpoint, Incoming, ServerConfig, TransportConfig};
use tokio::{
    task::JoinSet,
    time::{timeout, timeout_at, Instant},
};

use crate::{inbound::Source, BodyPart, Limits, Reply, State};
use std::sync::atomic::Ordering;

const DRAIN: Duration = Duration::from_secs(3);
type Stream = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type Resolver = RequestResolver<h3_quinn::Connection, Bytes>;

pub fn config(mut tls: rustls::ServerConfig, limits: Limits) -> Result<ServerConfig, String> {
    // The caller supplies the same certificate and provider as the
    // TCP listener. QUIC negotiates TLS 1.3 only. Never replay early requests.
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    let crypto = QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(limits.streams.unwrap_or(16).into())
        .max_concurrent_uni_streams(8u32.into())
        .stream_receive_window((256u32 * 1024).into())
        .receive_window((1024u32 * 1024).into())
        .send_window(1024 * 1024)
        .datagram_receive_buffer_size(None)
        .max_idle_timeout(Some(
            quinn::VarInt::from_u32(limits.idle.as_millis() as u32).into(),
        ));
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config
        .transport_config(Arc::new(transport))
        .max_incoming(limits.connections)
        .incoming_buffer_size_total(1024 * 1024);
    Ok(config)
}

pub fn endpoint(
    socket: UdpSocket,
    tls: rustls::ServerConfig,
    limits: Limits,
) -> Result<Endpoint, String> {
    let config = config(tls, limits)?;
    socket.set_nonblocking(true).map_err(|e| e.to_string())?;
    Endpoint::new(
        Default::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| format!("HTTP/3 endpoint: {e}"))
}

pub async fn serve(endpoint: Endpoint, state: Arc<State>) -> Result<(), String> {
    let mut peers = JoinSet::new();
    let stopping = state.stopping();
    tokio::pin!(stopping);
    loop {
        tokio::select! {
            biased;
            _ = &mut stopping => break,
            Some(done) = peers.join_next() => done.map_err(|e| e.to_string())?,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(permit) = state.connections.clone().try_acquire_owned() else {
                    state.metrics.reject(StatusCode::SERVICE_UNAVAILABLE);
                    incoming.refuse();
                    continue;
                };
                state.metrics.accepted.fetch_add(1,Ordering::Relaxed);
                let peer = state.clone();
                peers.spawn(async move {
                    let _permit = permit;
                    connection(incoming, peer).await;
                });
            }
        }
    }

    // Stop creating sessions without closing sockets underneath final writes.
    endpoint.set_server_config(None);
    while let Some(done) = peers.join_next().await {
        done.map_err(|e| e.to_string())?;
    }
    let _ = timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    Ok(())
}

async fn connection(incoming: Incoming, state: Arc<State>) {
    let stopping = state.stopping();
    tokio::pin!(stopping);
    let handshake = async {
        let conn = incoming.await.ok()?;
        let mut builder = h3::server::builder();
        builder
            .max_field_section_size(state.limits.headers as u64)
            .max_buffered_extension_streams(0);
        let driver = builder
            .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .ok()?;
        Some((conn, driver))
    };
    let (conn, mut driver) = tokio::select! {
        _ = &mut stopping => return,
        outcome = timeout(state.limits.read, handshake) => match outcome {
            Ok(Some(pair)) => pair,
            failure => { state.metrics.handshake_failure(failure.is_err()); return; },
        },
    };
    let certificate = conn
        .peer_identity()
        .and_then(|identity| {
            identity
                .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .ok()
        })
        .and_then(|chain| {
            chain
                .first()
                .map(|cert| Bytes::copy_from_slice(cert.as_ref()))
        })
        .unwrap_or_default();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stopping => {
                // GOAWAY identifies the first stream we won't serve. A zero
                // offset here would include the last already accepted id.
                let _ = timeout(state.limits.read, driver.shutdown(1)).await;
                break;
            }
            Some(_) = tasks.join_next() => {}
            next = driver.accept() => match next {
                Ok(Some(resolver)) => {
                    // Resolve headers within the child so one partial request
                    // cannot block unrelated streams on the same connection.
                    let peer = crate::Peer { ip: conn.remote_address().ip(), certificate: certificate.clone() };
                    tasks.spawn(request(resolver, state.clone(),peer));
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
    while tasks.join_next().await.is_some() {}
    // finish() queues the FIN. Dropping h3's connection closes QUIC immediately,
    // so keep the driver alive for the peer to receive and acknowledge the tail.
    let _ = timeout(DRAIN, conn.closed()).await;
}

async fn request(resolver: Resolver, state: Arc<State>, peer: crate::Peer) {
    let deadline = Instant::now() + state.limits.read;
    let (request, stream) = match timeout_at(deadline, resolver.resolve_request()).await {
        Ok(Ok(pair)) => pair,
        failure => {
            state.metrics.handshake_failure(failure.is_err());
            return;
        }
    };
    let (mut stream, input) = stream.split();
    let (parts, _) = request.into_parts();
    if parts.method == Method::CONNECT {
        return reject(&state, &mut stream, StatusCode::NOT_IMPLEMENTED).await;
    }
    let Ok(permit) = state.slots.clone().try_acquire_owned() else {
        return reject(&state, &mut stream, StatusCode::SERVICE_UNAVAILABLE).await;
    };
    if parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|n| n > state.limits.body as u64)
    {
        return reject(&state, &mut stream, StatusCode::PAYLOAD_TOO_LARGE).await;
    }
    let mut expects = parts.headers.get_all(header::EXPECT).iter();
    if let Some(expect) = expects.next() {
        if !expect.as_bytes().eq_ignore_ascii_case(b"100-continue") || expects.next().is_some() {
            return reject(&state, &mut stream, StatusCode::EXPECTATION_FAILED).await;
        }
        let mut interim = Response::new(());
        *interim.status_mut() = StatusCode::CONTINUE;
        if !matches!(
            timeout_at(deadline, stream.send_response(interim)).await,
            Ok(Ok(()))
        ) {
            return;
        }
    }
    let head = parts.method == Method::HEAD;
    let reply = state
        .dispatch(parts, Source::Quic(Box::new(input)), permit, peer)
        .await;
    if reply.upgrade.is_some() || reply.status == StatusCode::SWITCHING_PROTOCOLS {
        return reject(&state, &mut stream, StatusCode::NOT_IMPLEMENTED).await;
    }
    if let Err(e) = respond(&mut stream, reply, head, state.limits.write).await {
        state.metrics.errors.fetch_add(1, Ordering::Relaxed);
        if e.is::<tokio::time::error::Elapsed>() {
            state.metrics.timeouts.fetch_add(1, Ordering::Relaxed);
        }
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);
    }
}

async fn reject(state: &State, stream: &mut Stream, status: StatusCode) {
    state.metrics.reject(status);
    let mut response = Response::new(());
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        header::HeaderValue::from_static("0"),
    );
    *response.status_mut() = status;
    let _ = timeout(state.limits.write, async {
        stream.send_response(response).await?;
        stream.finish().await
    })
    .await;
}

async fn respond(
    stream: &mut Stream,
    mut reply: Reply,
    head: bool,
    write: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut response = Response::new(());
    *response.status_mut() = reply.status;
    *response.headers_mut() = reply.headers;
    timeout(write, stream.send_response(response)).await??;
    if !head
        && !matches!(
            reply.status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        loop {
            match reply.body.recv().await {
                Some(BodyPart::Data(data)) => timeout(write, stream.send_data(data)).await??,
                Some(BodyPart::End(data)) => {
                    if !data.is_empty() {
                        timeout(write, stream.send_data(data)).await??;
                    }
                    break;
                }
                None => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()),
            }
        }
    }
    timeout(write, stream.finish()).await??;
    Ok(())
}
