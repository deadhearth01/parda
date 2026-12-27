//! Cache of whole redacted texts.
//!
//! An agent resends its entire conversation every turn, so nearly every
//! text of a request was redacted moments ago. A cached result is reused
//! as it is while the scope got no new stand-ins, and after a cheap
//! self-check when it did.
//!
//! Entries hold the redacted text (what was sent), never the input: that is
//! only present as part of the key's hash.

use std::sync::Arc;
use std::time::Instant;

use lru::LruCache;
use parda_core::EntityKind;
use parking_lot::Mutex;

use crate::cache::Key;
use crate::engine::{Placed, Replacement};

/// What one cached text may take, and all of them together.
const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;

pub(crate) struct Cached {
    pub text: String,
    pub replaced: Vec<Replacement>,
    pub placed: Vec<Placed>,
    pub warned: Vec<EntityKind>,
    /// Vault rows removed since invalidate the entry ([`Store::deletions`]).
    ///
    /// [`Store::deletions`]: parda_vault::Store::deletions
    pub deletions: u64,
    /// Stand-ins the scope had when the text was last checked.
    pub known: usize,
    /// When its mappings were last marked as used.
    pub touched: Instant,
}

impl Cached {
    fn bytes(&self) -> usize {
        self.text.len() + self.replaced.len() * 96 + self.placed.len() * 56 + 128
    }
}

#[derive(Default)]
pub(crate) struct RenderCache {
    inner: Mutex<Inner>,
}

struct Inner {
    map: LruCache<Key, Arc<Cached>>,
    bytes: usize,
}

impl Default for Inner {
    fn default() -> Self {
        Inner {
            map: LruCache::unbounded(),
            bytes: 0,
        }
    }
}

impl RenderCache {
    pub(crate) fn get(&self, key: &Key) -> Option<Arc<Cached>> {
        self.inner.lock().map.get(key).cloned()
    }

    pub(crate) fn put(&self, key: Key, value: Cached) {
        let n = value.bytes();
        if n > MAX_ENTRY_BYTES {
            return;
        }
        let mut i = self.inner.lock();
        i.bytes += n;
        if let Some(old) = i.map.put(key, Arc::new(value)) {
            i.bytes -= old.bytes();
        }
        while i.bytes > MAX_TOTAL_BYTES {
            match i.map.pop_lru() {
                Some((_, old)) => i.bytes -= old.bytes(),
                None => break,
            }
        }
    }

    pub(crate) fn clear(&self) {
        *self.inner.lock() = Inner::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cached(n: usize) -> Cached {
        Cached {
            text: "x".repeat(n),
            replaced: Vec::new(),
            placed: Vec::new(),
            warned: Vec::new(),
            deletions: 0,
            known: 0,
            touched: Instant::now(),
        }
    }

    #[test]
    fn stays_within_its_budget() {
        let c = RenderCache::default();
        for i in 0..100u8 {
            c.put([i; 32], cached(1024 * 1024));
        }
        assert!(c.inner.lock().bytes <= MAX_TOTAL_BYTES);
        assert!(c.get(&[99; 32]).is_some());
        assert!(c.get(&[0; 32]).is_none());
        c.put([200; 32], cached(MAX_ENTRY_BYTES + 1));
        assert!(c.get(&[200; 32]).is_none(), "too large to keep");
        // Replacing an entry does not count it twice.
        let before = c.inner.lock().bytes;
        c.put([99; 32], cached(1024 * 1024));
        assert_eq!(c.inner.lock().bytes, before);
        c.clear();
        assert!(c.get(&[99; 32]).is_none());
        assert_eq!(c.inner.lock().bytes, 0);
    }
}
