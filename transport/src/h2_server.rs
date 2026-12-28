// The h2 stream handle can send an informational HEADERS frame while
// keeping the final response open. Vela decides whether to invite a body.
use crate::{inbound::Source, BodyPart, Peer, Reply, State};
use bytes::Bytes;
use h2::{
    server::{Builder, SendResponse},
    Reason, RecvStream, SendStream,
};
use http::{header, HeaderValue, Method, Request, Response, StatusCode, Version};
use std::{
    future::poll_fn,
    io,
    sync::{atomic::Ordering::Relaxed, Arc},
    time::SystemTime,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
    time::timeout,
};

pub async fn serve<T: AsyncRead + AsyncWrite + Unpin>(io: T, state: Arc<State>, peer: Peer) {
    let mut builder = Builder::new();
    builder
        .max_concurrent_streams(state.limits.streams.unwrap_or(32))
        .max_header_list_size(state.limits.headers as u32)
        .initial_connection_window_size(1 << 20)
        .initial_window_size(1 << 20)
        .max_send_buffer_size(64 * 1024)
        .max_pending_accept_reset_streams(32)
        .max_local_error_reset_streams(Some(64));
    let mut conn = tokio::select! {
        _ = state.stopping() => return,
        result = timeout(state.limits.read, builder.handshake(io)) => match result {
            Ok(Ok(conn)) => conn,
            failure => { state.metrics.handshake_failure(failure.is_err()); return; }
        },
    };
    let mut streams = JoinSet::new();
    let stopping = state.stopping();
    tokio::pin!(stopping);
    let mut draining = false;
    loop {
        // Keep polling the connection during drain. Pending stream tasks
        // need the driver to flush replies and deliver WINDOW_UPDATEs.
        tokio::select! {
            biased;
            _ = &mut stopping, if !draining => {
                draining = true;
                conn.graceful_shutdown();
            }
            Some(_) = streams.join_next(), if !streams.is_empty() => (),
            request = conn.accept() => match request {
                Some(Ok((request, respond))) => {
                    streams.spawn(handle(request, respond, state.clone(), peer.clone()));
                }
                Some(Err(e)) => {
                    if e.get_io().is_some_and(|io| io.kind() == io::ErrorKind::TimedOut) {
                        state.metrics.handshake_failure(true);
                    }
                    return;
                }
                None => return,
            }
        }
    }
}

async fn handle(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    state: Arc<State>,
    peer: Peer,
) {
    let (mut parts, input) = request.into_parts();
    let head = parts.method == Method::HEAD;
    let reply = match state.prepare(&mut parts) {
        Err(status) => {
            state.metrics.reject(status);
            Reply::error(status)
        }
        Ok(prepared) => {
            if prepared.expect_continue && !input.is_end_stream() {
                let mut interim = Response::new(());
                *interim.status_mut() = StatusCode::CONTINUE;
                *interim.version_mut() = Version::HTTP_2;
                if respond.send_informational(interim).is_err() {
                    return;
                }
            }
            tokio::select! {
                biased;
                _ = poll_fn(|cx| respond.poll_reset(cx)) => return,
                reply = state.dispatch(parts, Source::H2(input), prepared, peer) => reply,
            }
        }
    };
    let mut response = Response::new(());
    *response.status_mut() = reply.status;
    *response.version_mut() = Version::HTTP_2;
    *response.headers_mut() = reply.headers;
    if !response.headers().contains_key(header::DATE) {
        if let Ok(date) = HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now())) {
            response.headers_mut().insert(header::DATE, date);
        }
    }
    let send_body = state.policy.has_body(reply.status, head);
    let Ok(mut stream) = respond.send_response(response, !send_body) else {
        return;
    };
    if !send_body {
        return;
    }
    let mut body = reply.body;
    loop {
        let part = tokio::select! {
            biased;
            _ = poll_fn(|cx| stream.poll_reset(cx)) => return,
            part = body.recv() => part,
        };
        let (data, end) = match part {
            Some(BodyPart::Data(data)) => (data, false),
            Some(BodyPart::End(data)) => (data, true),
            None => {
                // A failed handler must not turn a partial body into EOF.
                stream.send_reset(Reason::INTERNAL_ERROR);
                return;
            }
        };
        match timeout(state.limits.write, send(&mut stream, data, end)).await {
            Ok(Ok(())) if !end => continue,
            Ok(_) => return,
            Err(_) => {
                state.metrics.timeouts.fetch_add(1, Relaxed);
                stream.send_reset(Reason::CANCEL);
                return;
            }
        }
    }
}

// Never queue more than the peer's stream and connection windows allow.
// The final empty DATA frame does not consume any flow-control credit.
async fn send(stream: &mut SendStream<Bytes>, mut data: Bytes, end: bool) -> Result<(), ()> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        while stream.capacity() == 0 {
            poll_fn(|cx| stream.poll_capacity(cx))
                .await
                .ok_or(())?
                .map_err(|_| ())?;
        }
        let n = stream.capacity().min(data.len());
        if n == data.len() {
            break;
        }
        stream.send_data(data.split_to(n), false).map_err(|_| ())?;
    }
    stream.send_data(data, end).map_err(|_| ())
}
