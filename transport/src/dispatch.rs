// Apply the same application-visible rules to each protocol. Never forward a
// trailer as an ordinary header or infer a body length from untrusted input.
use crate::{
    bridge,
    inbound::{Inbound, Source},
    Reply, State,
};
use http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode, Version};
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

// A static, compiler-checked Vela callback. The three borrows stay on this
// stack for one synchronous call. No Vela object crosses executor threads.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Policy(
    pub extern "C" fn(*const u8, usize, *const u8, usize, *mut u64, usize, u64) -> u64,
);

impl Policy {
    pub fn check(self, op: u64, first: &[u8], second: &[u8], state: &mut [u64; 9]) -> u64 {
        (self.0)(
            first.as_ptr(),
            first.len(),
            second.as_ptr(),
            second.len(),
            state.as_mut_ptr(),
            state.len(),
            op,
        )
    }

    fn incoming(
        self,
        op: u64,
        first: &[u8],
        second: &[u8],
        state: &mut [u64; 9],
    ) -> Result<(), StatusCode> {
        match self.check(op, first, second, state) {
            0 => Ok(()),
            413 => Err(StatusCode::PAYLOAD_TOO_LARGE),
            417 => Err(StatusCode::EXPECTATION_FAILED),
            501 => Err(StatusCode::NOT_IMPLEMENTED),
            503 => Err(StatusCode::SERVICE_UNAVAILABLE),
            431 => Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
            _ => Err(StatusCode::BAD_REQUEST),
        }
    }

    pub fn progress(
        self,
        limit: usize,
        received: usize,
        expected: Option<usize>,
        chunk: Option<usize>,
    ) -> Result<usize, StatusCode> {
        let mut state = [
            limit as u64,
            received as u64,
            chunk.unwrap_or(0) as u64,
            expected.is_some() as u64,
            expected.unwrap_or(0) as u64,
            chunk.is_none() as u64,
            0,
            0,
            0,
        ];
        self.incoming(7, &[], &[], &mut state)?;
        Ok(state[1] as usize)
    }

    pub fn has_body(self, status: StatusCode, head: bool) -> bool {
        let mut state = [0; 9];
        state[0] = status.as_u16() as u64;
        state[1] = head as u64;
        self.check(8, &[], &[], &mut state) == 1
    }

    pub fn trailers(
        self,
        trailers: &HeaderMap,
        version: u64,
        count: usize,
        limit: usize,
    ) -> Result<(), StatusCode> {
        let mut state = [0; 9];
        state[0] = version;
        state[2] = limit as u64;
        state[3] = count as u64;
        for (name, value) in trailers {
            self.incoming(3, name.as_str().as_bytes(), value.as_bytes(), &mut state)?;
        }
        Ok(())
    }
}

pub(super) struct Prepared {
    pub expect_continue: bool,
    version: u64,
    expected: Option<usize>,
    permit: OwnedSemaphorePermit,
}

impl State {
    // All versions pass the same checks before accepting a request body or
    // sending an interim response. Hold one slot through handler completion.
    pub(super) fn prepare(&self, parts: &mut Parts) -> Result<Prepared, StatusCode> {
        let bad = StatusCode::BAD_REQUEST;
        let h = &mut parts.headers;
        let policy = self.policy;
        let limits = self.limits;
        let version = match parts.version {
            Version::HTTP_10 => 10,
            Version::HTTP_11 => 11,
            Version::HTTP_2 => 20,
            Version::HTTP_3 => 30,
            _ => return Err(bad),
        };
        let target = parts.uri.path_and_query().map_or("", |v| v.as_str());
        let mut state = [
            version,
            limits.body as u64,
            limits.headers as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        policy.incoming(
            0,
            parts.method.as_str().as_bytes(),
            target.as_bytes(),
            &mut state,
        )?;
        let authority = parts.uri.authority().map(|a| a.as_str());
        policy.incoming(
            5,
            h.get(header::HOST).map_or(&[], |v| v.as_bytes()),
            authority.unwrap_or_default().as_bytes(),
            &mut state,
        )?;
        if let Some(authority) = authority {
            if !h.contains_key(header::HOST) {
                h.insert(
                    header::HOST,
                    HeaderValue::from_str(authority).map_err(|_| bad)?,
                );
            }
        }
        // Leave URI syntax and bracketed address parsing to the HTTP library.
        if let Some(value) = h.get(header::HOST) {
            let text = value.to_str().map_err(|_| bad)?;
            let host = text.parse::<http::uri::Authority>().map_err(|_| bad)?;
            if host.host().is_empty()
                || text.ends_with(':')
                || (text[host.host().len()..].starts_with(':') && host.port_u16().is_none())
            {
                return Err(bad);
            }
        }
        for (name, value) in h.iter() {
            policy.incoming(1, name.as_str().as_bytes(), value.as_bytes(), &mut state)?;
        }
        // No interim response for a request that cannot be admitted.
        // This snapshot never replaces the atomic claim after body reads.
        state[2] = *self.stop.borrow() as u64;
        state[3] = self
            .remaining
            .as_ref()
            .map_or(u64::MAX, |n| n.load(Ordering::Acquire));
        policy.incoming(2, &[], &[], &mut state)?;
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(Prepared {
            version,
            expected: (state[5] != 0).then_some(state[6] as usize),
            expect_continue: state[7] != 0,
            permit,
        })
    }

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
        parts: Parts,
        source: Source,
        prepared: Prepared,
        peer: crate::Peer,
    ) -> Reply {
        let version = parts.version;
        let Prepared {
            expected, permit, ..
        } = prepared;
        // Preserve HTTP/1 keep-alive and bodyless upgrades even when a
        // streaming handler replies without explicitly reading an empty body.
        let empty = match &source {
            Source::Tcp(body) => body.is_end_stream(),
            Source::H2(body) => body.is_end_stream(),
            _ => false,
        };
        let mut body = Inbound::new(
            source,
            self.limits,
            prepared.version,
            expected,
            parts.headers.len(),
            self.policy,
        );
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
