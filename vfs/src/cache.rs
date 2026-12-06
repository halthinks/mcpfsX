use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use tokio::sync::{OnceCell, watch};

use crate::mcp::{self, Client};
use crate::tree::Resource;

pub(crate) const TTL: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_MAX_WATCHED: usize = 8;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 256;
#[cfg(test)]
const MAX_WATCHED: usize = DEFAULT_MAX_WATCHED;

pub(crate) type ReadInterests = watch::Receiver<VecDeque<Arc<str>>>;

#[derive(Clone, Debug)]
pub(crate) struct Data {
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) mime: Option<String>,
    pub(crate) ttl: Duration,
    pub(crate) digest: [u8; 32],
    pub(crate) fetched: FetchTime,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FetchTime {
    pub(crate) started: Instant,
    pub(crate) timestamp: SystemTime,
}

impl FetchTime {
    pub(crate) fn now() -> Self {
        Self {
            started: Instant::now(),
            timestamp: SystemTime::now(),
        }
    }
}

impl Data {
    fn retained_bytes(&self) -> usize {
        self.bytes.len() + self.mime.as_ref().map_or(0, String::capacity)
    }
}

#[derive(Debug)]
struct Entry {
    resource: Resource,
    data: Data,
    expires: Instant,
}

#[derive(Debug, Default)]
struct State {
    // Most recently used at the back. The queue is capped at MAX_ENTRIES.
    ready: VecDeque<Entry>,
    ready_bytes: usize,
    pending: HashMap<Resource, Arc<OnceCell<Data>>>,
}

impl State {
    fn cached(&mut self, resource: &Resource, now: Instant) -> Option<Data> {
        let index = self
            .ready
            .iter()
            .rposition(|entry| &entry.resource == resource)?;
        let entry = self.ready.remove(index)?;
        if now >= entry.expires {
            self.ready_bytes -= entry.data.retained_bytes();
            return None;
        }
        let data = entry.data.clone();
        self.ready.push_back(entry);
        Some(data)
    }

    fn insert(&mut self, resource: Resource, data: &Data, now: Instant) {
        let size = data.retained_bytes();
        if data.ttl.is_zero() || size > MAX_BYTES {
            return;
        }
        let entry = Entry {
            resource,
            data: data.clone(),
            expires: now + data.ttl.min(TTL),
        };
        let size = entry.data.retained_bytes();
        while self.ready.len() >= MAX_ENTRIES || self.ready_bytes + size > MAX_BYTES {
            self.ready_bytes -= self.ready.pop_front().unwrap().data.retained_bytes();
        }
        self.ready_bytes += size;
        self.ready.push_back(entry);
    }
}

/// Private to a server session. Aliases with the same integrity requirements share reads.
#[derive(Clone, Debug)]
pub(crate) struct Cache {
    state: Arc<Mutex<State>>,
    interests: Arc<OnceLock<watch::Sender<VecDeque<Arc<str>>>>>,
    max_watched: usize,
}

impl Default for Cache {
    fn default() -> Self {
        Self::with_max_watched(DEFAULT_MAX_WATCHED)
    }
}

struct PendingRead<'a> {
    cache: &'a Cache,
    resource: &'a Resource,
    slot: Option<Arc<OnceCell<Data>>>,
}

impl Drop for PendingRead<'_> {
    fn drop(&mut self) {
        let Some(slot) = self.slot.take() else {
            return;
        };
        let mut state = self.cache.state.lock().unwrap();
        if slot.get().is_none()
            && state
                .pending
                .get(self.resource)
                .is_some_and(|pending| Arc::ptr_eq(pending, &slot))
            && Arc::strong_count(&slot) == 2
        {
            state.pending.remove(self.resource);
        }
    }
}

impl Cache {
    pub(crate) fn with_max_watched(max_watched: usize) -> Self {
        Self {
            state: Arc::default(),
            interests: Arc::default(),
            max_watched: max_watched.max(1),
        }
    }

    pub(crate) fn clear(&self) {
        let stale = std::mem::take(&mut *self.state.lock().unwrap());
        drop(stale);
    }

    pub(crate) fn invalidate(&self, uri: &str) {
        let mut state = self.state.lock().unwrap();
        state.pending.retain(|resource, _| resource.uri != uri);
        let mut removed = 0;
        state.ready.retain(|entry| {
            if entry.resource.uri == uri {
                removed += entry.data.retained_bytes();
                false
            } else {
                true
            }
        });
        state.ready_bytes -= removed;
    }

    pub(crate) fn track_reads(&self) -> ReadInterests {
        self.interests
            .get_or_init(|| watch::Sender::new(VecDeque::new()))
            .subscribe()
    }

    fn record_read(&self, uri: &str, data: &Data) {
        let Some(interests) = self.interests.get() else {
            return;
        };
        if data.ttl.is_zero() || data.retained_bytes() > MAX_BYTES || interests.is_closed() {
            return;
        };
        let max_watched = self.max_watched;
        interests.send_if_modified(|recent| {
            if let Some(index) = recent.iter().position(|key| key.as_ref() == uri) {
                let key = recent.remove(index).unwrap();
                recent.push_back(key);
                return false;
            }
            while recent.len() >= max_watched {
                recent.pop_front();
            }
            recent.push_back(Arc::from(uri));
            true
        });
    }

    pub(crate) async fn read_with_timeout(
        &self,
        client: &Client,
        resource: &Resource,
        deadline: Duration,
    ) -> Result<Data> {
        let data = self
            .get(resource, mcp::read_with_timeout(client, resource, deadline))
            .await?;
        self.record_read(&resource.uri, &data);
        Ok(data)
    }

    async fn get(
        &self,
        resource: &Resource,
        load: impl Future<Output = Result<Data>>,
    ) -> Result<Data> {
        let slot = {
            let mut state = self.state.lock().unwrap();
            if let Some(data) = state.cached(resource, Instant::now()) {
                return Ok(data);
            }
            if let Some(slot) = state.pending.get(resource) {
                slot.clone()
            } else {
                let slot = Arc::new(OnceCell::new());
                state.pending.insert(resource.clone(), slot.clone());
                slot
            }
        };
        let mut guard = PendingRead {
            cache: self,
            resource,
            slot: Some(slot),
        };
        let result = guard
            .slot
            .as_ref()
            .unwrap()
            .get_or_try_init(|| load)
            .await
            .cloned();
        let slot = guard.slot.take().unwrap();
        let mut state = self.state.lock().unwrap();
        // A write or notification can detach this fetch. On error, keep a
        // shared slot until a waiting reader has had a chance to refill it.
        // The table and this caller own the last two references.
        if state
            .pending
            .get(resource)
            .is_some_and(|p| Arc::ptr_eq(p, &slot))
            && (result.is_ok() || Arc::strong_count(&slot) == 2)
        {
            let (resource, _) = state.pending.remove_entry(resource).unwrap();
            if let Ok(data) = &result {
                state.insert(resource, data, Instant::now());
            }
        }
        result
    }
}

#[cfg(test)]
impl Cache {
    pub(crate) fn insert_for_test(&self, resource: Resource, bytes: &[u8]) {
        let payload = Data {
            bytes: bytes.into(),
            mime: Some("text/plain".into()),
            ttl: TTL,
            digest: [0; 32],
            fetched: FetchTime::now(),
        };
        self.state
            .lock()
            .unwrap()
            .insert(resource, &payload, Instant::now());
    }

    pub(crate) fn has_cached_for_test(&self, resource: &Resource) -> bool {
        self.state
            .lock()
            .unwrap()
            .cached(resource, Instant::now())
            .is_some()
    }
}

#[cfg(test)]
mod tests;
