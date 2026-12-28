// Apply the same application-visible rules to each protocol. Never forward a
// trailer as an ordinary header or infer a body length from untrusted input.
use crate::{
    bridge,
    inbound::{Inbound, Source},
    Reply, State,
};
use http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode, Version};
use hyper::body::Body;
use std::sync::{atomic::Ordering, Arc};
use tokio::sync::{oneshot, OwnedSemaphorePermit};

impl Reply {
    pub fn error(status: StatusCode) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        Self {
            status,
            headers,
            body: crate::empty_body(),
            upgrade: None,
        }
    }
}

pub(super) fn framing(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "content-length"
            | "transfer-encoding"
            | "trailer"
            | "te"
            | "upgrade"
            | "proxy-connection"
    )
}

fn fields_size(fields: &HeaderMap) -> usize {
    fields
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
        .sum()
}

fn validate(parts: &mut Parts, limits: crate::Limits) -> Result<Option<usize>, StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    let mut expected = None;
    let h = &mut parts.headers;
    let authority = parts.uri.authority().map(|a| a.as_str());
    if let Some(authority) = authority {
        if authority.contains('@') {
            return Err(bad);
        }
        if let Some(value) = h.get(header::HOST) {
            if !value.as_bytes().eq_ignore_ascii_case(authority.as_bytes()) {
                return Err(bad);
            }
        } else {
            h.insert(
                header::HOST,
                HeaderValue::from_str(authority).map_err(|_| bad)?,
            );
        }
    }
    if h.get_all(header::HOST).iter().count() > 1
        || h.get_all(header::CONTENT_LENGTH).iter().count() > 1
        || h.get_all(header::EXPECT).iter().count() > 1
    {
        return Err(bad);
    }
    if let Some(host) = h.get(header::HOST) {
        let text = host.to_str().map_err(|_| bad)?;
        let host = text.parse::<http::uri::Authority>().map_err(|_| bad)?;
        if text.contains('@')
            || host.host().is_empty()
            || text.ends_with(':')
            || (text[host.host().len()..].starts_with(':') && host.port_u16().is_none())
        {
            return Err(bad);
        }
    } else if parts.version != Version::HTTP_10 {
        return Err(bad);
    }
    if let Some(length) = h.get(header::CONTENT_LENGTH) {
        let text = length.to_str().map_err(|_| bad)?;
        if h.contains_key(header::TRANSFER_ENCODING) || !text.bytes().all(|c| c.is_ascii_digit()) {
            return Err(bad);
        }
        let len = text.parse::<usize>().map_err(|_| bad)?;
        if len > limits.body {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        expected = Some(len);
    }
    if matches!(parts.version, Version::HTTP_2 | Version::HTTP_3) {
        for name in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
        ] {
            if h.contains_key(name) {
                return Err(bad);
            }
        }
        if h.get_all(header::TE)
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"trailers"))
        {
            return Err(bad);
        }
    }
    let target = parts.uri.path_and_query().map_or("/", |v| v.as_str());
    if !(target.starts_with('/') || (target == "*" && parts.method == Method::OPTIONS)) {
        return Err(bad);
    }
    if h.len() > 100 || fields_size(h) + target.len() + parts.method.as_str().len() > limits.headers
    {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    Ok(expected)
}

pub fn validate_trailers(
    trailers: &HeaderMap,
    fields: usize,
    limit: usize,
) -> Result<(), StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if trailers.keys().any(|name| {
        framing(name.as_str())
            || name.as_str().starts_with("content-")
            || matches!(
                name.as_str(),
                "host" | "expect" | "authorization" | "proxy-authorization" | "cookie"
            )
    }) {
        return Err(bad);
    }
    if fields + trailers.len() > 100 || fields_size(trailers) > limit {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    Ok(())
}

impl State {
    fn reject(&self, status: StatusCode, version: Version) -> Reply {
        self.metrics.reject(status);
        let mut reply = Reply::error(status);
        if matches!(version, Version::HTTP_10 | Version::HTTP_11) {
            reply
                .headers
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        reply
    }

    pub(super) async fn dispatch(
        self: &Arc<Self>,
        mut parts: Parts,
        source: Source,
        permit: OwnedSemaphorePermit,
        peer: crate::Peer,
    ) -> Reply {
        let version = parts.version;
        let expected = match validate(&mut parts, self.limits) {
            Ok(n) => n,
            Err(status) => return self.reject(status, version),
        };
        // Preserve HTTP/1 keep-alive and bodyless upgrades even when a
        // streaming handler replies without explicitly reading an empty body.
        let empty = matches!(&source, Source::Tcp(body) if body.is_end_stream());
        let mut body = Inbound::new(source, self.limits, expected, parts.headers.len());
        if !self.limits.streaming || empty {
            match tokio::time::timeout_at(body.deadline, body.collect()).await {
                Ok(Ok(())) => (),
                Ok(Err(code)) => return self.reject(code, version),
                Err(_) => return self.reject(StatusCode::REQUEST_TIMEOUT, version),
            }
        }
        let acquire = self.workers.clone().acquire_owned();
        let admission = if body.done() {
            acquire.await
        } else {
            match tokio::time::timeout_at(body.deadline, acquire).await {
                Ok(value) => value,
                Err(_) => return self.reject(StatusCode::REQUEST_TIMEOUT, version),
            }
        };
        let Ok(worker) = admission else {
            return self.reject(StatusCode::SERVICE_UNAVAILABLE, version);
        };
        // Claim the final request once across all connections and both ports.
        if *self.stop.borrow() {
            return self.reject(StatusCode::SERVICE_UNAVAILABLE, version);
        }
        let last = if let Some(count) = &self.remaining {
            match count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)) {
                Ok(n) => n == 1,
                Err(_) => return self.reject(StatusCode::SERVICE_UNAVAILABLE, version),
            }
        } else {
            false
        };
        let (tx, rx) = oneshot::channel();
        let state = self.clone();
        let advertise = parts.version != Version::HTTP_3;
        // The worker never borrows from the event loop. Both permits stay on
        // the worker until the handler returns, even if its client disconnects.
        tokio::task::spawn_blocking(move || {
            let _tokens = (permit, worker);
            state.metrics.requests.fetch_add(1, Ordering::Relaxed);
            bridge::handle(&state, parts, body, peer, tx);
            if last {
                state.stop.send_replace(true);
            }
        });
        let mut reply = rx
            .await
            .unwrap_or_else(|_| Reply::error(StatusCode::INTERNAL_SERVER_ERROR));
        if reply.status.is_server_error() {
            self.metrics.errors.fetch_add(1, Ordering::Relaxed);
        }
        if advertise {
            if let Some(value) = &self.advertised {
                reply
                    .headers
                    .entry(header::ALT_SVC)
                    .or_insert(value.clone());
            }
        }
        reply
    }
}
