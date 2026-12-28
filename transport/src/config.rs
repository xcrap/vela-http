// Listener policy is immutable during service. Hard caps still apply when
// accepting a larger request would require a single allocation.
use super::{Listener, BODY_LIMIT, HEADER_LIMIT};
use std::time::Duration;

#[derive(Clone, Copy)]
pub struct Limits {
    pub streaming: bool,
    pub signals: bool,
    pub connections: usize,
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
        let number = |min, max| {
            value
                .parse::<usize>()
                .ok()
                .filter(|n| (min..=max).contains(n) && value.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| format!("HTTP {key} must be in {min}..{max}"))
        };
        let duration = || number(1, i32::MAX as usize).map(|ms| Duration::from_millis(ms as u64));
        match key {
            "streaming" => {
                let enabled = number(0, 1)? == 1;
                if !enabled && l.body > BODY_LIMIT {
                    return Err("buffered HTTP requests cannot exceed 16 MiB".into());
                }
                l.streaming = enabled;
            }
            "maxBody" => {
                l.body = number(
                    1,
                    if l.streaming {
                        1usize << 40
                    } else {
                        BODY_LIMIT
                    },
                )?
            }
            "maxHeaders" => l.headers = number(512, 65536)?,
            "maxConnections" => l.connections = number(1, 4096)?,
            "readTimeout" => l.read = duration()?,
            "writeTimeout" => l.write = duration()?,
            "idleTimeout" => l.idle = duration()?,
            "drainTimeout" => l.grace = duration()?,
            "drainOnSignal" => l.signals = number(0, 1)? == 1,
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
