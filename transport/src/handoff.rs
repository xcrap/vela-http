// A run creates at most one WebSocket callback thread. No Tokio worker ever
// owns a C socket or invokes its callback. The sole producer interface is a
// nonblocking ownership transfer out of a live request handler.
use crate::bridge::{vx_http_enter_handler, vx_http_leave_handler, Handler};
use std::cell::Cell;
use std::ffi::c_void;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc::{sync_channel, Receiver, SyncSender, TryRecvError},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use tokio::sync::watch;

const CAPACITY: usize = 1024;
thread_local! { static ACTIVE: Cell<bool> = const { Cell::new(false) }; }
pub fn in_callback_thread() -> bool {
    ACTIVE.get()
}

extern "C" {
    fn vx_http_ws_adopt(payload: *mut c_void, handler: Handler);
    fn vx_http_ws_tick(ms: u64);
    fn vx_http_ws_count() -> u64;
    fn vx_http_ws_stop();
}

struct Transfer {
    payload: *mut c_void,
    handler: Handler,
}

// SAFETY: C detaches the socket before calling us. A successful send passes
// sole ownership to the receiving thread, which always calls adopt exactly
// once. A failed send leaves the untouched payload with the C caller.
unsafe impl Send for Transfer {}

struct Queue {
    sender: Option<SyncSender<Transfer>>,
    thread: Option<JoinHandle<()>>,
    closed: bool,
}

pub struct Hub {
    queue: Mutex<Queue>,
    occupied: Arc<AtomicUsize>,
    ended: watch::Sender<bool>,
}

impl Hub {
    pub fn new() -> Self {
        Self {
            queue: Mutex::new(Queue {
                sender: None,
                thread: None,
                closed: false,
            }),
            occupied: Arc::new(AtomicUsize::new(0)),
            ended: watch::channel(false).0,
        }
    }

    pub fn offer(&self, payload: *mut c_void, handler: Handler, relay: &AtomicBool) -> bool {
        if payload.is_null() || relay.load(Ordering::Acquire) {
            return false;
        }
        let Ok(mut queue) = self.queue.lock() else {
            return false;
        };
        if queue.closed {
            return false;
        }
        if queue.sender.is_none() {
            let (tx, rx) = sync_channel(CAPACITY);
            let occupied = self.occupied.clone();
            let ended = self.ended.clone();
            let Ok(thread) = thread::Builder::new()
                .name("vela-http-ws".into())
                .stack_size(4 * 1024 * 1024)
                .spawn(move || drive(rx, occupied, ended))
            else {
                return false;
            };
            queue.thread = Some(thread);
            queue.sender = Some(tx);
        }
        let Some(sender) = &queue.sender else {
            return false;
        };
        // Include both pending transfers and sockets already in the C table.
        if self
            .occupied
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < CAPACITY).then_some(n + 1)
            })
            .is_err()
        {
            return false;
        }
        if sender.try_send(Transfer { payload, handler }).is_err() {
            self.occupied.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        relay.store(true, Ordering::Release);
        true
    }

    pub fn close(&self) {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.closed = true;
        queue.sender.take();
        if queue.thread.is_none() {
            self.ended.send_replace(true);
        }
    }

    pub fn join(&self) -> Result<(), String> {
        self.close();
        let thread = self
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .thread
            .take();
        if let Some(thread) = thread {
            thread
                .join()
                .map_err(|_| "WebSocket callback thread failed")?;
        }
        Ok(())
    }

    pub async fn ended(&self) {
        let mut ended = self.ended.subscribe();
        let _ = ended.wait_for(|done| *done).await;
    }
}

fn drive(rx: Receiver<Transfer>, occupied: Arc<AtomicUsize>, ended: watch::Sender<bool>) {
    // SAFETY: all of these functions operate on this thread's own C runtime
    // and socket table. Disconnect drains every pending transfer before stop.
    ACTIVE.set(true);
    unsafe {
        vx_http_enter_handler();
        let mut admitted = 0;
        'poll: loop {
            for _ in 0..64 {
                match rx.try_recv() {
                    Ok(t) => {
                        vx_http_ws_adopt(t.payload, t.handler);
                        admitted += 1;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => break 'poll,
                }
            }
            vx_http_ws_tick(10);
            let live = vx_http_ws_count() as usize;
            if live < admitted {
                occupied.fetch_sub(admitted - live, Ordering::AcqRel);
                admitted = live;
            }
        }
        vx_http_ws_stop();
        vx_http_leave_handler();
    }
    ACTIVE.set(false);
    ended.send_replace(true);
}
