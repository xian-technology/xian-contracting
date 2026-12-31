//! The node's current state as Rust reads it: the block overlay first, then
//! the committed store (the node's LMDB environment, or memory), decoded with
//! the stored-value reader.
use crate::block_state::{lock, BlockState, Stored};
use crate::committed_store::CommittedStore;
use crate::stored_value::decode_stored_value;
use crate::{VmExecutionError, VmValue};
use std::iter::Peekable;
use std::sync::{Arc, Mutex};
use std::vec::IntoIter;

#[derive(Clone)]
pub struct StateView {
    store: Arc<dyn CommittedStore>,
    pub(crate) overlay: Arc<Mutex<BlockState>>,
}

impl StateView {
    pub fn new(store: Arc<dyn CommittedStore>, overlay: Arc<Mutex<BlockState>>) -> Self {
        Self { store, overlay }
    }

    /// Fork pending effects only. The caller pins or serializes access to
    /// the committed store for the duration of a query.
    #[cfg(feature = "validator")]
    pub(crate) fn fork(&self) -> Result<Self, String> {
        let overlay = self.overlay.lock().map_err(|error| error.to_string())?;
        let copy = overlay.snapshot().map_err(|error| error.to_string())?;
        Ok(Self::new(self.store.clone(), Arc::new(Mutex::new(copy))))
    }

    pub fn overlay(&self) -> &Arc<Mutex<BlockState>> {
        &self.overlay
    }

    /// The value at `key` as `Driver.get` returns it: `None` when it is
    /// missing or pending deletion. A read or decode failure is a host fault,
    /// described by the error.
    pub fn get(&self, key: &str) -> Result<Option<VmValue>, String> {
        self.read(key, |stored| stored.map(decode_stored_value).transpose())
    }

    /// What `decode` makes of the bytes stored at `key` (`None` when it is
    /// missing or pending deletion), failing as `get` does.
    pub(crate) fn read<T>(
        &self,
        key: &str,
        mut decode: impl FnMut(Option<&[u8]>) -> Result<T, VmExecutionError>,
    ) -> Result<T, String> {
        let pending = lock(&self.overlay).lookup(key).cloned();
        let mut decoded = None;
        match pending {
            Some(entry) => decoded = Some(decode(entry.as_deref())),
            None => self
                .store
                .read(key.as_bytes(), &mut |stored| decoded = Some(decode(stored)))
                .map_err(|error| format!("reading {key:?}: {error}"))?,
        }
        decoded
            .expect("a store calls its reader")
            .map_err(|error| format!("corrupt stored value at {key:?}: {error}"))
    }

    /// The committed entry at `key`, whatever the overlay holds.
    pub(crate) fn committed(&self, key: &str) -> Result<Stored, String> {
        let mut stored = None;
        self.store
            .read(key.as_bytes(), &mut |raw| stored = raw.map(Arc::from))
            .map_err(|error| format!("reading {key:?}: {error}"))?;
        Ok(stored)
    }

    /// Compare a previously decoded entry against the same source as get().
    /// Pending deletions shadow the committed value, even on a cache hit.
    pub(crate) fn matches_raw(&self, key: &str, expected: &[u8]) -> Result<bool, String> {
        if let Some(pending) = lock(&self.overlay).lookup(key) {
            return Ok(pending.as_deref() == Some(expected));
        }
        let mut matches = false;
        self.store
            .read(key.as_bytes(), &mut |raw| matches = raw == Some(expected))
            .map_err(|error| format!("reading {key:?}: {error}"))?;
        Ok(matches)
    }

    /// Presence alone controls account enrollment, including malformed stored
    /// records. Avoid copying or decoding several kilobytes to answer it.
    pub fn contains(&self, key: &str) -> Result<bool, String> {
        if let Some(pending) = lock(&self.overlay).lookup(key) {
            return Ok(pending.is_some());
        }
        let mut present = false;
        self.store
            .read(key.as_bytes(), &mut |raw| present = raw.is_some())?;
        Ok(present)
    }

    /// The entries under `prefix` as `Driver.iter_items` yields them, in key
    /// order: the overlay's pending entries over the committed entries, a
    /// pending deletion hiding the stored entry. Only decode entries as
    /// the scan reaches them: the metered visitor may stop after one entry
    /// even if earlier transactions wrote a large overlay under this prefix.
    /// A read or decode failure is a host fault, described by the error.
    #[cfg(any(feature = "validator", test))]
    pub fn visit_prefix(
        &self,
        prefix: &str,
        visit: &mut dyn FnMut(String, VmValue) -> bool,
    ) -> Result<(), String> {
        self.visit_prefix_if(prefix, |_| true, visit)
    }

    /// Apply a scan's visibility rule to the stored bytes before decoding.
    /// An excluded overlay entry still hides the committed entry at that key.
    pub(crate) fn visit_prefix_if(
        &self,
        prefix: &str,
        visible: impl Fn(&[u8]) -> bool,
        visit: &mut dyn FnMut(String, VmValue) -> bool,
    ) -> Result<(), String> {
        let pending = PendingEntries::new(&self.overlay, prefix)
            .map(|(key, value)| (key, value.filter(|bytes| visible(bytes))));
        let mut merge = OverlayMerge::new(
            pending,
            |key, bytes: Arc<[u8]>| decode_entry(key, &bytes),
            visit,
        );
        self.store
            .scan_from(prefix.as_bytes(), &mut |key, stored| {
                if !key.starts_with(prefix.as_bytes()) {
                    return Ok(false);
                }
                let key =
                    std::str::from_utf8(key).map_err(|error| format!("stored key: {error}"))?;
                if !visible(stored) {
                    return Ok(true);
                }
                merge.stored(key, || decode_entry(key, stored))
            })
            .map_err(|error| format!("scanning {prefix:?}: {error}"))?;
        merge.finish()
    }
}

pub(crate) fn decode_entry(key: &str, stored: &[u8]) -> Result<VmValue, String> {
    decode_stored_value(stored).map_err(|error| format!("corrupt stored value at {key:?}: {error}"))
}

/// The overlay's entries under a prefix, copied a batch at a time. A scan
/// that stops early copies about as many entries as it reached, however many
/// earlier transactions staged under the prefix. Execution never writes the
/// overlay during a scan, so the batches form one consistent view.
struct PendingEntries<'a> {
    overlay: &'a Mutex<BlockState>,
    prefix: &'a str,
    batch: IntoIter<(String, Stored)>,
    /// The last key copied; the next batch starts after it.
    last: Option<String>,
    next_size: usize,
    exhausted: bool,
}

impl<'a> PendingEntries<'a> {
    const FIRST_BATCH: usize = 16;
    const MAX_BATCH: usize = 4096;

    fn new(overlay: &'a Mutex<BlockState>, prefix: &'a str) -> Self {
        Self {
            overlay,
            prefix,
            batch: Vec::new().into_iter(),
            last: None,
            next_size: Self::FIRST_BATCH,
            exhausted: false,
        }
    }

    fn refill(&mut self) {
        let batch: Vec<_> = lock(self.overlay)
            .items_after(self.prefix, self.last.as_deref())
            .take(self.next_size)
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect();
        self.exhausted = batch.len() < self.next_size;
        self.next_size = (self.next_size * 2).min(Self::MAX_BATCH);
        self.last = batch.last().map(|(key, _)| key.clone());
        self.batch = batch.into_iter();
    }
}

impl Iterator for PendingEntries<'_> {
    type Item = (String, Stored);

    fn next(&mut self) -> Option<Self::Item> {
        let entry = self.batch.next();
        if entry.is_some() || self.exhausted {
            return entry;
        }
        self.refill();
        self.batch.next()
    }
}

/// A scan's pending entries merged into the stored entries it reaches, as
/// `contracting.storage.ordered.iter_overlay_items` merges them: a pending
/// entry replaces the stored one with its key, a pending deletion (`None`)
/// hides it, and live entries go to the visitor until it asks to stop.
pub(crate) struct OverlayMerge<'v, T = VmValue, E = std::convert::Infallible> {
    pending: Peekable<Box<dyn Iterator<Item = (String, Option<T>)> + 'v>>,
    decode: fn(&str, T) -> Result<VmValue, E>,
    visit: &'v mut dyn FnMut(String, VmValue) -> bool,
    stopped: bool,
}

impl<'v, T: 'v, E> OverlayMerge<'v, T, E> {
    /// `pending` in key order, read only as far as the scan reaches.
    pub(crate) fn new(
        pending: impl IntoIterator<Item = (String, Option<T>), IntoIter: 'v>,
        decode: fn(&str, T) -> Result<VmValue, E>,
        visit: &'v mut dyn FnMut(String, VmValue) -> bool,
    ) -> Self {
        let pending: Box<dyn Iterator<Item = _> + 'v> = Box::new(pending.into_iter());
        Self {
            pending: pending.peekable(),
            decode,
            visit,
            stopped: false,
        }
    }

    fn pending_entry(&mut self, key: String, value: Option<T>) -> Result<(), E> {
        if let Some(value) = value {
            let value = (self.decode)(&key, value)?;
            self.stopped = !(self.visit)(key, value);
        }
        Ok(())
    }

    /// The stored entry at `key`, after the pending entries ordered before
    /// it; its value is read only when the visitor gets it. False once the
    /// visitor stopped.
    pub(crate) fn stored<K>(
        &mut self,
        key: K,
        value: impl FnOnce() -> Result<VmValue, E>,
    ) -> Result<bool, E>
    where
        K: AsRef<str> + Into<String>,
    {
        let mut replaced = false;
        while let Some((pending_key, pending)) = self
            .pending
            .next_if(|(pending_key, _)| pending_key.as_str() <= key.as_ref())
        {
            replaced = pending_key == key.as_ref();
            self.pending_entry(pending_key, pending)?;
            if self.stopped {
                return Ok(false);
            }
        }
        if !replaced {
            self.stopped = !(self.visit)(key.into(), value()?);
        }
        Ok(!self.stopped)
    }

    /// The pending entries after the last stored one.
    pub(crate) fn finish(mut self) -> Result<(), E> {
        while !self.stopped {
            let Some((key, value)) = self.pending.next() else {
                break;
            };
            self.pending_entry(key, value)?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::lmdb_env::{LmdbEnv, OpenOptions};
    use crate::memory_store::MemoryStore;
    use crate::stored_value_encoder::encode_stored_value;

    fn text(value: &str) -> VmValue {
        VmValue::String(value.to_owned())
    }

    pub(crate) fn encoded(value: &str) -> Arc<[u8]> {
        Arc::from(encode_stored_value(&text(value)).unwrap())
    }

    /// Where a fixture keeps its committed entries.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Backend {
        Lmdb,
        Memory,
    }

    pub(crate) const BACKENDS: [Backend; 2] = [Backend::Lmdb, Backend::Memory];

    /// A state view over a fresh committed store holding `stored` and an
    /// overlay holding `pending` (`None`: a pending deletion).
    pub(crate) struct Fixture {
        pub(crate) view: StateView,
        lmdb: Option<(LmdbEnv, std::path::PathBuf)>,
    }

    impl Fixture {
        /// The fixture over LMDB, the node's store.
        pub(crate) fn new(
            name: &str,
            stored: &[(&str, &[u8])],
            pending: &[(&str, Option<&str>)],
        ) -> Self {
            Self::over(Backend::Lmdb, name, stored, pending)
        }

        pub(crate) fn over(
            backend: Backend,
            name: &str,
            stored: &[(&str, &[u8])],
            pending: &[(&str, Option<&str>)],
        ) -> Self {
            let mut overlay = BlockState::default();
            for (key, value) in pending {
                overlay.write(key, value.map(encoded));
            }
            let overlay = Arc::new(Mutex::new(overlay));
            match backend {
                Backend::Lmdb => {
                    let (env, dir) = lmdb_store(name, stored);
                    let view = StateView::new(Arc::new(env.clone()), overlay);
                    Self {
                        view,
                        lmdb: Some((env, dir)),
                    }
                }
                Backend::Memory => {
                    let store = MemoryStore::from_entries(
                        stored
                            .iter()
                            .map(|(key, value)| (key.as_bytes().to_vec(), Arc::from(*value))),
                    );
                    Self {
                        view: StateView::new(Arc::new(store), overlay),
                        lmdb: None,
                    }
                }
            }
        }

        /// The first `limit` entries under `prefix`.
        fn scan(&self, prefix: &str, limit: usize) -> Result<Vec<(String, VmValue)>, String> {
            let mut seen = Vec::new();
            self.view.visit_prefix(prefix, &mut |key, value| {
                seen.push((key, value));
                seen.len() < limit
            })?;
            Ok(seen)
        }
    }

    fn lmdb_store(name: &str, stored: &[(&str, &[u8])]) -> (LmdbEnv, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("xian-state-view-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let options = OpenOptions {
            map_size: 1 << 20,
            max_dbs: 1,
            readahead: true,
            writemap: false,
            sync: false,
            metasync: false,
            readonly: false,
            lock: true,
        };
        let env = LmdbEnv::open(&dir, options).unwrap();
        env.write(|txn| {
            stored
                .iter()
                .try_for_each(|(key, value)| txn.put(key.as_bytes(), value))
        })
        .unwrap();
        (env, dir)
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some((env, dir)) = self.lmdb.take() {
                env.close();
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    fn entries(pairs: &[(&str, &str)]) -> Vec<(String, VmValue)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), text(value)))
            .collect()
    }

    fn hash_fixture(backend: Backend, name: &str) -> Fixture {
        let stored = ["g.h:z", "h:a", "h:b", "h:d", "i:a"].map(|key| (key, encoded(key)));
        let stored: Vec<(&str, &[u8])> = stored
            .iter()
            .map(|(key, value)| (*key, &value[..]))
            .collect();
        Fixture::over(
            backend,
            name,
            &stored,
            &[
                ("h:b", Some("pending b")),
                ("h:c", Some("pending c")),
                ("h:d", None),
                ("h:e", Some("pending e")),
                ("j:a", Some("pending j")),
            ],
        )
    }

    #[test]
    fn a_pinned_committed_store_keeps_gets_and_scans_on_one_base() {
        let old = encoded("old");
        let fixture = Fixture::new(
            "pinned-base",
            &[("h:a", &old), ("h:b", &old)],
            &[("h:b", Some("pending"))],
        );
        let env = &fixture.lmdb.as_ref().unwrap().0;
        let pinned = StateView::new(
            Arc::new(env.snapshot().unwrap()),
            fixture.view.overlay.clone(),
        );
        let new = encoded("new");
        env.write(|txn| {
            txn.put(b"h:a", &new)?;
            txn.delete(b"h:b")?;
            txn.put(b"h:c", &new)
        })
        .unwrap();

        assert_eq!(pinned.get("h:a").unwrap(), Some(text("old")));
        assert_eq!(pinned.get("h:c").unwrap(), None);
        let mut seen = Vec::new();
        pinned
            .visit_prefix("h:", &mut |key, value| {
                seen.push((key, value));
                true
            })
            .unwrap();
        assert_eq!(seen, entries(&[("h:a", "old"), ("h:b", "pending")]));
        assert_eq!(fixture.view.get("h:a").unwrap(), Some(text("new")));
    }

    #[test]
    fn pending_entries_replace_or_hide_stored_ones_in_key_order() {
        for backend in BACKENDS {
            pending_entries_replace_or_hide_stored_ones(backend);
        }
    }

    fn pending_entries_replace_or_hide_stored_ones(backend: Backend) {
        let fixture = hash_fixture(backend, "merge");
        assert_eq!(
            fixture.scan("h:", usize::MAX).unwrap(),
            entries(&[
                ("h:a", "h:a"),
                ("h:b", "pending b"),
                ("h:c", "pending c"),
                ("h:e", "pending e"),
            ])
        );
        assert_eq!(
            fixture.scan("j:", usize::MAX).unwrap(),
            entries(&[("j:a", "pending j")])
        );
        assert_eq!(
            fixture.scan("i:", usize::MAX).unwrap(),
            entries(&[("i:a", "i:a")])
        );
        assert_eq!(fixture.scan("k:", usize::MAX).unwrap(), Vec::new());
        // A prefix longer than LMDB's largest key still scans.
        assert_eq!(
            fixture.scan(&"h".repeat(600), usize::MAX).unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn the_visitor_stops_the_scan() {
        for backend in BACKENDS {
            let fixture = hash_fixture(backend, "stop");
            for limit in 1..=4 {
                let seen = fixture.scan("h:", limit).unwrap();
                assert_eq!(seen.len(), limit);
            }
            // Stopping on a pending entry before a stored key ends the scan.
            let seen = fixture.scan("h:", 3).unwrap();
            assert_eq!(seen.last().unwrap().0, "h:c");
        }
    }

    #[test]
    fn a_prefix_scan_does_not_read_the_rest_of_the_store() {
        struct Store;
        impl CommittedStore for Store {
            fn read(&self, _: &[u8], _: &mut dyn FnMut(Option<&[u8]>)) -> Result<(), String> {
                unreachable!("only a scan is expected")
            }

            fn scan_from(
                &self,
                start: &[u8],
                visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, String>,
            ) -> Result<(), String> {
                assert_eq!(start, b"h:");
                if visit(b"h:a", b"1")? && visit(b"i:a", b"2")? {
                    return Err("read past the first unrelated key".into());
                }
                Ok(())
            }
        }

        let view = StateView::new(Arc::new(Store), Default::default());
        let mut keys = Vec::new();
        view.visit_prefix("h:", &mut |key, _| {
            keys.push(key);
            true
        })
        .unwrap();
        assert_eq!(keys, ["h:a"]);
    }

    #[test]
    fn stopped_scans_do_not_decode_later_pending_entries() {
        // Use invalid bytes as a sentinel for work performed after a stop.
        // Test a pending tail both before a stored key and after the last one.
        for backend in BACKENDS {
            let fixture = Fixture::over(
                backend,
                "pending-stop",
                &[("h:z", b"1")],
                &[("h:a", Some("a")), ("i:a", Some("a"))],
            );
            for prefix in ["h:", "i:"] {
                let key = format!("{prefix}b");
                lock(fixture.view.overlay()).write(&key, Some(Arc::from(&b"invalid"[..])));
                assert_eq!(
                    fixture.scan(prefix, 1).unwrap(),
                    vec![(format!("{prefix}a"), text("a"))]
                );
                let error = fixture.scan(prefix, 2).unwrap_err();
                assert!(error.contains(&key), "{error}");
            }
        }
    }

    #[test]
    fn stopped_scans_do_not_copy_later_pending_entries() {
        // Earlier transactions can stage a large overlay under one prefix.
        // A scan that stops at its first entry must not copy all of them:
        // each copy holds another reference to the staged value.
        for backend in BACKENDS {
            let fixture = Fixture::over(backend, "pending-copy", &[], &[]);
            let tail = encoded("tail");
            {
                let mut overlay = lock(fixture.view.overlay());
                for index in 0..10_000 {
                    overlay.write(&format!("h:{index:05}"), Some(encoded("x")));
                }
                overlay.write("h:99999", Some(tail.clone()));
            }
            let mut references = Vec::new();
            fixture
                .view
                .visit_prefix("h:", &mut |_, _| {
                    references.push(Arc::strong_count(&tail));
                    false
                })
                .unwrap();
            assert_eq!(references, [2], "{backend:?}");
            assert_eq!(fixture.scan("h:", usize::MAX).unwrap().len(), 10_001);
        }
    }

    #[test]
    fn finished_pending_entries_do_not_restart() {
        let overlay = Mutex::new(BlockState::default());
        for index in 0..20 {
            lock(&overlay).write(&format!("h:{index:02}"), Some(encoded("x")));
        }
        let mut pending = PendingEntries::new(&overlay, "h:");
        assert_eq!(pending.by_ref().count(), 20);
        assert!(pending.next().is_none());
    }

    #[test]
    fn reads_see_pending_entries_over_stored_ones() {
        for backend in BACKENDS {
            let fixture = hash_fixture(backend, "get");
            assert_eq!(fixture.view.get("h:a").unwrap(), Some(text("h:a")));
            assert_eq!(fixture.view.get("h:b").unwrap(), Some(text("pending b")));
            assert_eq!(fixture.view.get("h:d").unwrap(), None);
            assert_eq!(fixture.view.get("h:x").unwrap(), None);
            assert!(fixture.view.matches_raw("h:a", &encoded("h:a")).unwrap());
            assert!(!fixture.view.matches_raw("h:b", &encoded("h:b")).unwrap());
            assert!(fixture
                .view
                .matches_raw("h:b", &encoded("pending b"))
                .unwrap());
            assert!(!fixture.view.matches_raw("h:d", &encoded("h:d")).unwrap());
        }
    }

    #[test]
    fn a_corrupt_value_in_the_scanned_range_is_a_fault() {
        for backend in BACKENDS {
            let fixture = Fixture::over(backend, "corrupt", &[("h:a", b"\xff")], &[]);
            let error = fixture.scan("h:", usize::MAX).unwrap_err();
            assert!(error.contains("corrupt stored value at \"h:a\""), "{error}");
            let error = fixture.view.get("h:a").unwrap_err();
            assert!(error.contains("corrupt stored value at \"h:a\""), "{error}");
        }
    }

    #[test]
    fn a_store_failure_is_a_fault_naming_the_read() {
        let fixture = hash_fixture(Backend::Lmdb, "closed");
        fixture.lmdb.as_ref().unwrap().0.close();
        assert_eq!(
            fixture.view.get("h:x").unwrap_err(),
            "reading \"h:x\": LMDB environment is closed"
        );
        assert_eq!(
            fixture.scan("i:", usize::MAX).unwrap_err(),
            "scanning \"i:\": LMDB environment is closed"
        );
    }
}
