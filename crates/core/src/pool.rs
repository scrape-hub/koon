use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::OwnedMutexGuard;

use crate::client::BoxedIo;

const MAX_IDLE_H1_PER_ORIGIN: usize = 6;

const MAX_ORIGINS: usize = 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct IdleTimeouts {
    pub h1: Duration,
    pub mux: Option<Duration>,
}

impl IdleTimeouts {
    fn h1_fresh(&self, last_used: Instant, now: Instant) -> bool {
        now.duration_since(last_used) < self.h1
    }

    fn mux_fresh(&self, last_used: Instant, now: Instant) -> bool {
        self.mux
            .is_none_or(|timeout| now.duration_since(last_used) < timeout)
    }
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
pub(crate) struct PoolKey {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    pub proxy: Option<String>,
    pub for_websockets: bool,
    pub partition: crate::client::partition::Partition,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ConnInfo {
    pub peer_addr: Option<String>,
    pub tls_resumed: bool,
    pub absolute_form: bool,
    pub alt_used: Option<String>,
    pub accept_ch: Option<std::sync::Arc<[(String, String)]>>,
}

impl ConnInfo {
    pub(crate) fn accept_ch_for(&self, origin: &str) -> Option<&str> {
        self.accept_ch
            .as_deref()?
            .iter()
            .find(|(o, _)| o == origin)
            .map(|(_, value)| value.as_str())
    }
}

pub(crate) type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

#[derive(Clone)]
pub(crate) enum Mux {
    H2(crate::client::H2Conn),
    H3(crate::client::H3Conn),
}

pub(crate) struct PooledMux {
    pub mux: Mux,
    pub info: ConnInfo,
    pub id: u64,
}

struct Entry<T> {
    conn: T,
    info: ConnInfo,
    last_used: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Unknown,
    Http1,
    Multiplexed,
}

struct Origin {
    mux: Option<Entry<(Mux, u64)>>,
    idle: Vec<Entry<BoxedIo>>,
    protocol: Protocol,
    gate: Option<Arc<tokio::sync::Mutex<()>>>,
    h1_slots: Option<Arc<tokio::sync::Semaphore>>,
    touched: u64,
}

impl Origin {
    fn new() -> Self {
        Self {
            mux: None,
            idle: Vec::new(),
            protocol: Protocol::Unknown,
            gate: None,
            h1_slots: None,
            touched: 0,
        }
    }

    fn connections(&self) -> usize {
        usize::from(self.mux.is_some()) + self.idle.len()
    }

    fn is_unused(&self) -> bool {
        self.connections() == 0
            && self.gate.as_ref().is_none_or(|g| Arc::strong_count(g) == 1)
            && self
                .h1_slots
                .as_ref()
                .is_none_or(|s| Arc::strong_count(s) == 1)
    }
}

#[derive(Default)]
struct Origins {
    map: HashMap<Arc<PoolKey>, Origin>,
    clock: u64,
}

impl Origins {
    fn origin(&mut self, key: &PoolKey) -> &mut Origin {
        self.clock += 1;
        let clock = self.clock;
        if !self.map.contains_key(key) {
            if self.map.len() >= MAX_ORIGINS {
                let oldest = self
                    .map
                    .iter()
                    .filter(|(_, origin)| origin.is_unused())
                    .min_by_key(|(_, origin)| origin.touched)
                    .map(|(key, _)| key.clone());
                if let Some(oldest) = oldest {
                    self.map.remove(&oldest);
                }
            }
            self.map.insert(Arc::new(key.clone()), Origin::new());
        }
        let origin = self.map.get_mut(key).expect("just inserted");
        origin.touched = clock;
        origin
    }
}

pub(crate) struct ConnectionPool {
    origins: Mutex<Origins>,
    max_size: usize,
    timeouts: IdleTimeouts,
    next_id: AtomicU64,
}

impl ConnectionPool {
    pub fn new(max_size: usize, timeouts: IdleTimeouts) -> Self {
        Self {
            origins: Mutex::default(),
            max_size,
            timeouts,
            next_id: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Origins> {
        crate::util::lock_recover(&self.origins)
    }

    fn prune(&self, origins: &mut Origins) {
        let now = Instant::now();
        let mut total = 0;
        for origin in origins.map.values_mut() {
            origin
                .idle
                .retain(|e| self.timeouts.h1_fresh(e.last_used, now));
            if origin
                .mux
                .as_ref()
                .is_some_and(|e| !self.timeouts.mux_fresh(e.last_used, now))
            {
                origin.mux = None;
            }
            total += origin.connections();
        }
        if total < self.max_size {
            return;
        }
        for _ in 0..total + 1 - self.max_size {
            let oldest = origins
                .map
                .iter()
                .flat_map(|(k, origin)| {
                    let mux = origin.mux.as_ref().map(|e| e.last_used);
                    let idle = origin.idle.iter().map(|e| e.last_used);
                    mux.into_iter().chain(idle).map(move |t| (t, k))
                })
                .min_by_key(|(t, _)| *t)
                .map(|(t, k)| (t, k.clone()));
            let Some((t, key)) = oldest else {
                break;
            };
            let Some(origin) = origins.map.get_mut(&key) else {
                continue;
            };
            if origin.mux.as_ref().is_some_and(|e| e.last_used == t) {
                origin.mux = None;
            } else if let Some(pos) = origin.idle.iter().position(|e| e.last_used == t) {
                origin.idle.remove(pos);
            }
        }
    }

    pub fn take_h1(&self, key: &PoolKey) -> Option<(BoxedIo, ConnInfo)> {
        let mut origins = self.lock();
        let origin = origins.map.get_mut(key)?;
        let now = Instant::now();
        while let Some(entry) = origin.idle.pop() {
            if self.timeouts.h1_fresh(entry.last_used, now) {
                return Some((entry.conn, entry.info));
            }
        }
        None
    }

    pub fn put_h1(&self, key: &PoolKey, conn: BoxedIo, info: ConnInfo) {
        let mut origins = self.lock();
        self.prune(&mut origins);
        let origin = origins.origin(key);
        if origin.idle.len() >= MAX_IDLE_H1_PER_ORIGIN {
            return;
        }
        origin.idle.push(Entry {
            conn,
            info,
            last_used: Instant::now(),
        });
    }

    pub fn get_mux(&self, key: &PoolKey) -> Option<PooledMux> {
        let mut origins = self.lock();
        let origin = origins.map.get_mut(key)?;
        let entry = origin.mux.as_mut()?;
        if !self.timeouts.mux_fresh(entry.last_used, Instant::now()) {
            origin.mux = None;
            return None;
        }
        entry.last_used = Instant::now();
        let (mux, id) = &entry.conn;
        Some(PooledMux {
            mux: mux.clone(),
            info: entry.info.clone(),
            id: *id,
        })
    }

    pub fn put_mux(&self, key: &PoolKey, mux: Mux, info: ConnInfo) -> Option<u64> {
        let mut origins = self.lock();
        self.prune(&mut origins);
        let origin = origins.origin(key);
        origin.protocol = Protocol::Multiplexed;
        let current_is_h3 = origin
            .mux
            .as_ref()
            .is_some_and(|e| matches!(e.conn.0, Mux::H3(_)));
        if matches!(mux, Mux::H3(_)) && current_is_h3 {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        origin.mux = Some(Entry {
            conn: (mux, id),
            info,
            last_used: Instant::now(),
        });
        Some(id)
    }

    pub fn remove_mux(&self, key: &PoolKey, id: u64) {
        if let Some(origin) = self.lock().map.get_mut(key)
            && origin.mux.as_ref().is_some_and(|e| e.conn.1 == id)
        {
            origin.mux = None;
        }
    }

    pub fn has_h3(&self, key: &PoolKey) -> bool {
        self.lock()
            .map
            .get(key)
            .and_then(|origin| origin.mux.as_ref())
            .is_some_and(|entry| matches!(entry.conn.0, Mux::H3(_)))
    }

    pub fn set_multiplexed(&self, key: &PoolKey, multiplexed: bool) {
        self.lock().origin(key).protocol = if multiplexed {
            Protocol::Multiplexed
        } else {
            Protocol::Http1
        };
    }

    pub fn is_multiplexed(&self, key: &PoolKey) -> bool {
        self.lock()
            .map
            .get(key)
            .is_some_and(|origin| origin.protocol == Protocol::Multiplexed)
    }

    pub async fn h1_slot(
        &self,
        key: &PoolKey,
        limit: usize,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let semaphore = self
            .lock()
            .origin(key)
            .h1_slots
            .get_or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(limit)))
            .clone();
        semaphore.acquire_owned().await.ok()
    }

    pub async fn connect_gate(
        &self,
        key: &PoolKey,
        may_multiplex: bool,
    ) -> Option<OwnedMutexGuard<()>> {
        let gate = {
            let mut origins = self.lock();
            let origin = origins.origin(key);
            match origin.protocol {
                Protocol::Http1 => return None,
                Protocol::Unknown if !may_multiplex => return None,
                _ => origin.gate.get_or_insert_with(Arc::default).clone(),
            }
        };
        let turn = gate.lock_owned().await;
        let http1 = self
            .lock()
            .map
            .get(key)
            .is_some_and(|origin| origin.protocol == Protocol::Http1);
        (!http1).then_some(turn)
    }

    pub fn clear(&self) {
        drop(self.take_all());
    }

    pub fn take_all(&self) -> Taken {
        let mut taken = Taken::default();
        for origin in self.lock().map.values_mut() {
            taken.mux.extend(origin.mux.take());
            taken.idle.append(&mut origin.idle);
        }
        taken
    }
}

#[derive(Default)]
pub(crate) struct Taken {
    mux: Vec<Entry<(Mux, u64)>>,
    idle: Vec<Entry<BoxedIo>>,
}
