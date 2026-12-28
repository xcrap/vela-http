// The worker owns the receive half of a stream. Polling only when Vela asks
// for more bytes keeps transport flow control coupled to the reader. A request
// can instead take the buffered path, which validates EOF before dispatch.
use crate::{config::Limits, dispatch::Policy, BODY_LIMIT};
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::time::Instant;

pub type H3 = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

pub enum Source {
    Tcp(Incoming),
    H2(h2::RecvStream),
    Quic(Box<H3>),
    End,
}

pub struct Inbound {
    source: Source,
    limit: Limits,
    pub deadline: Instant,
    version: u64,
    expected: Option<usize>,
    fields: usize,
    policy: Policy,
    received: usize,
    pending: Bytes,
    pub trailers: HeaderMap,
    pub buffered: Option<Bytes>,
    pub failure: Option<StatusCode>,
    position: usize,
}

impl Inbound {
    pub fn new(
        source: Source,
        limit: Limits,
        version: u64,
        expected: Option<usize>,
        fields: usize,
        policy: Policy,
    ) -> Self {
        Self {
            source,
            deadline: Instant::now() + limit.read,
            version,
            limit,
            expected,
            fields,
            policy,
            received: 0,
            pending: Bytes::new(),
            trailers: HeaderMap::new(),
            buffered: None,
            failure: None,
            position: 0,
        }
    }

    pub fn done(&self) -> bool {
        matches!(self.source, Source::End) && self.failure.is_none()
    }

    pub fn empty(&self) -> bool {
        self.done() && self.received == 0
    }

    async fn read(&mut self) -> Result<Option<Bytes>, StatusCode> {
        let bad = StatusCode::BAD_REQUEST;
        loop {
            if !self.pending.is_empty() {
                let n = self.pending.len().min(65536);
                return Ok(Some(self.pending.split_to(n)));
            }
            let bytes = match &mut self.source {
                Source::End => return Ok(None),
                Source::Tcp(body) => match body.frame().await {
                    None => None,
                    Some(Err(_)) => return Err(bad),
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => {
                            self.received = self.policy.progress(
                                self.limit.body,
                                self.received,
                                self.expected,
                                Some(data.len()),
                            )?;
                            Some(data)
                        }
                        Err(frame) => {
                            self.trailers = frame.into_trailers().map_err(|_| bad)?;
                            if body.frame().await.is_some() {
                                return Err(bad);
                            }
                            None
                        }
                    },
                },
                Source::H2(stream) => match stream.data().await {
                    Some(data) => {
                        let data = data.map_err(|_| bad)?;
                        self.received = self.policy.progress(
                            self.limit.body,
                            self.received,
                            self.expected,
                            Some(data.len()),
                        )?;
                        // Return credit only when the application consumes a frame.
                        stream
                            .flow_control()
                            .release_capacity(data.len())
                            .map_err(|_| bad)?;
                        Some(data)
                    }
                    None => {
                        self.trailers = stream
                            .trailers()
                            .await
                            .map_err(|_| bad)?
                            .unwrap_or_default();
                        None
                    }
                },
                Source::Quic(stream) => match stream.recv_data().await.map_err(|_| bad)? {
                    Some(mut chunk) => {
                        let n = chunk.remaining();
                        self.received = self.policy.progress(
                            self.limit.body,
                            self.received,
                            self.expected,
                            Some(n),
                        )?;
                        Some(chunk.copy_to_bytes(n))
                    }
                    None => {
                        self.trailers = stream
                            .recv_trailers()
                            .await
                            .map_err(|_| bad)?
                            .unwrap_or_default();
                        None
                    }
                },
            };
            let Some(data) = bytes else {
                self.policy
                    .progress(self.limit.body, self.received, self.expected, None)?;
                self.policy.trailers(
                    &self.trailers,
                    self.version,
                    self.fields,
                    self.limit.headers,
                )?;
                self.source = Source::End;
                return Ok(None);
            };
            self.pending = data;
        }
    }

    pub async fn collect(&mut self) -> Result<(), StatusCode> {
        if self.expected.is_some_and(|n| n > BODY_LIMIT) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let mut bytes = BytesMut::new();
        while let Some(data) = self.read().await? {
            if data.len() > BODY_LIMIT - bytes.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(&data);
        }
        self.buffered = Some(bytes.freeze());
        Ok(())
    }

    // Only called on a spawn_blocking handler thread. A timeout ends this
    // input permanently: no retry may consume a prefix of an invalid body.
    pub fn take(&mut self, one: bool) -> Result<Bytes, &'static str> {
        if one != self.limit.streaming {
            return Err(if one {
                "enable http.streaming before reading chunks"
            } else {
                "use http.bodyChunk on a streaming listener"
            });
        }
        if self.failure.is_some() {
            return Err("HTTP request body already failed");
        }
        if let Some(data) = &self.buffered {
            if !one {
                return Ok(data.clone());
            }
            let end = (self.position + 65536).min(data.len());
            let next = data.slice(self.position..end);
            self.position = end;
            return Ok(next);
        }
        let result = tokio::runtime::Handle::current().block_on(async {
            // The same deadline covers all reads. A sender cannot keep a
            // worker indefinitely by sending a byte just before each timeout.
            if !self.done() && Instant::now() >= self.deadline {
                return Err(StatusCode::REQUEST_TIMEOUT);
            }
            tokio::time::timeout_at(self.deadline, self.read())
                .await
                .unwrap_or(Err(StatusCode::REQUEST_TIMEOUT))
                .map(Option::unwrap_or_default)
        });
        result.map_err(|code| {
            self.failure = Some(code);
            match code {
                StatusCode::REQUEST_TIMEOUT => "HTTP request body timed out",
                StatusCode::PAYLOAD_TOO_LARGE => "HTTP request body exceeds limit",
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE => "HTTP request trailers exceed limit",
                _ => "invalid HTTP request body or trailers",
            }
        })
    }
}
