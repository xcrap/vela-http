// Opt-in for the lifetime of a single run. Only the atomic store happens
// in signal context. Restore both previous dispositions, even on failure.
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Release);
}

pub struct Signals(Vec<(libc::c_int, libc::sigaction)>);

impl Signals {
    pub fn install() -> Result<Self, String> {
        if ACTIVE.swap(true, Ordering::AcqRel) {
            return Err("another server handles termination signals".into());
        }
        STOP.store(false, Ordering::Release);
        let mut guard = Signals(Vec::new());
        for sig in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: initialise a standard one-argument signal action, pass
            // live pointers to sigaction, and retain the prior action on success.
            unsafe {
                let mut next: libc::sigaction = std::mem::zeroed();
                next.sa_sigaction = stop as *const () as libc::sighandler_t;
                next.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut next.sa_mask);
                let mut prev = std::mem::zeroed();
                if libc::sigaction(sig, &next, &mut prev) < 0 {
                    return Err(format!(
                        "HTTP signal handler: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                guard.0.push((sig, prev));
            }
        }
        Ok(guard)
    }

    pub async fn wait(&self) {
        while !STOP.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for (sig, prev) in self.0.drain(..) {
            // SAFETY: prev was populated by sigaction for this signal.
            unsafe {
                libc::sigaction(sig, &prev, std::ptr::null_mut());
            }
        }
        ACTIVE.store(false, Ordering::Release);
    }
}
