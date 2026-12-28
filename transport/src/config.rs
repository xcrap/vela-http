// Listener policy is immutable during service. Hard caps still apply when
// accepting a larger request would require a single allocation.
use super::{Listener, BODY_LIMIT, HEADER_LIMIT};
use std::time::Duration;

#[derive(Clone, Copy)]
pub struct Limits {
    pub streaming: bool,
    pub signals: bool,
    pub connections: usize,
    pub streams: Option<u32>,
    pub headers: usize,
    pub body: usize,
    pub read: Duration,
    pub write: Duration,
    pub idle: Duration,
    pub grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            streaming: false,
            signals: false,
            connections: 64,
            streams: None,
            headers: HEADER_LIMIT,
            body: BODY_LIMIT,
            read: Duration::from_secs(5),
            write: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            grace: Duration::from_secs(10),
        }
    }
}

impl Listener {
    pub fn configure(&mut self, key: &str, value: &str) -> Result<String, String> {
        let l = &mut self.limits;
        // concurrent.vel supplies canonical, range-checked decimal values.
        // Check only constraints that depend on the listener's current mode.
        let number = || value.parse::<usize>().map_err(|_| "invalid HTTP setting");
        let duration = || number().map(|ms| Duration::from_millis(ms as u64));
        match key {
            "streaming" => {
                let enabled = number()? != 0;
                if !enabled && l.body > BODY_LIMIT {
                    return Err("buffered HTTP requests cannot exceed 16 MiB".into());
                }
                l.streaming = enabled;
            }
            "maxBody" => {
                let size = number()?;
                if !l.streaming && size > BODY_LIMIT {
                    return Err(format!("HTTP maxBody must be in 1..{BODY_LIMIT}"));
                }
                l.body = size;
            }
            "maxHeaders" => l.headers = number()?,
            "maxConnections" => l.connections = number()?,
            "maxStreams" => l.streams = Some(number()? as u32),
            "readTimeout" => l.read = duration()?,
            "writeTimeout" => l.write = duration()?,
            "idleTimeout" => l.idle = duration()?,
            "drainTimeout" => l.grace = duration()?,
            "drainOnSignal" => l.signals = number()? != 0,
            "clientCA" => {
                let files = self.files.as_mut().ok_or("clientCA needs a TLS listener")?;
                let mut candidate = files.clone();
                candidate.ca = Some(value.to_owned());
                let (tcp, quic) = candidate.load()?;
                self.tls = Some(tcp);
                self.quic.as_mut().ok_or("missing QUIC listener")?.1 = quic;
                *files = candidate;
            }
            _ => return Err(format!("unknown HTTP listener setting: {key}")),
        }
        Ok(String::new())
    }
}
