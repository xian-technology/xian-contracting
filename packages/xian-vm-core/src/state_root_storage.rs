//! The state root of committed storage: every hashed key with the exact bytes
//! the store holds for it, read from one snapshot. Values are not decoded; a
//! leaf commits to the stored bytes themselves (see `state_root.rs`).
// The browser build runs single transactions: block-only parts are unused there.
#![cfg_attr(not(feature = "python-extension"), allow(dead_code))]
use crate::block_state::BlockState;
use crate::committed_store::{storage_key_error, CommittedStore};
use crate::state_root::{leaf_hash, DuplicateKey, Hash, StateRootTree};

/// A stored JSON `null`: the key reads as absent, as the driver reads it.
pub(crate) const ABSENT: &[u8] = b"null";

/// The keys the state root hashes: every key that does not start with `__`,
/// and the node keys and node key prefixes listed.
pub struct HashedKeys {
    node_keys: Vec<String>,
    node_prefixes: Vec<String>,
}

impl HashedKeys {
    pub fn new(node_keys: Vec<String>, node_prefixes: Vec<String>) -> Self {
        Self {
            node_keys,
            node_prefixes,
        }
    }

    pub fn contains(&self, key: &str) -> bool {
        !key.starts_with("__")
            || self.node_keys.iter().any(|node_key| node_key == key)
            || self
                .node_prefixes
                .iter()
                .any(|prefix| key.starts_with(prefix.as_str()))
    }
}

/// A tree with at most one prepared block. Its undo log holds only changed
/// keys and previous leaf hashes, never the values or the block overlay.
#[derive(Default)]
pub struct StagedRoot {
    pub(crate) tree: StateRootTree,
    undo: Vec<(String, Option<Hash>)>,
}

impl StagedRoot {
    pub fn inclusion_proof(&self, key: &str, committed: &[u8]) -> Option<Vec<u8>> {
        if !self.undo.is_empty() {
            return None;
        }
        self.tree.inclusion_proof(key, committed)
    }

    pub fn new(tree: StateRootTree) -> Self {
        Self {
            tree,
            undo: Vec::new(),
        }
    }

    pub fn prepare(&mut self, overlay: &BlockState, hashed: &HashedKeys) -> Result<Hash, String> {
        self.rollback();
        // Commit persists even unhashed keys. Validate all keys in storage
        // order before changing the first leaf.
        if let Some(message) = overlay
            .items("")
            .find_map(|(key, _)| storage_key_error(key))
        {
            return Err(message);
        }
        // BlockState contains only the final write per key.
        for (key, stored) in overlay.items("").filter(|(key, _)| hashed.contains(key)) {
            let next = stored
                .as_deref()
                .filter(|value| *value != ABSENT)
                .map(|value| leaf_hash(key, value));
            let previous = self.tree.leaf_hash(key);
            if previous != next {
                self.undo.push((key.clone(), previous));
                self.apply(key, next);
            }
        }
        Ok(self.tree.root_hash())
    }

    fn apply(&mut self, key: &str, leaf: Option<Hash>) {
        match leaf {
            Some(hash) => self.tree.set(key, hash),
            None => {
                self.tree.remove(key);
            }
        }
    }

    pub fn commit(&mut self) {
        self.undo.clear();
    }

    pub fn rollback(&mut self) {
        while let Some((key, previous)) = self.undo.pop() {
            self.apply(&key, previous);
        }
    }
}

#[derive(Debug)]
pub enum StorageRootError {
    /// The store failed (its failure text).
    Store(String),
    /// A stored key that is not UTF-8 text (the node only writes text keys).
    KeyNotText(Vec<u8>),
}

/// The tree of every hashed entry committed in `store`, from one snapshot.
pub fn storage_state_root(
    store: &dyn CommittedStore,
    hashed: &HashedKeys,
) -> Result<StateRootTree, StorageRootError> {
    let mut leaves = Vec::new();
    let mut not_text = None;
    store
        .scan_from(b"", &mut |key, stored| {
            let Ok(text) = std::str::from_utf8(key) else {
                not_text = Some(key.to_vec());
                return Ok(false);
            };
            if stored != ABSENT && hashed.contains(text) {
                leaves.push((text.to_owned(), leaf_hash(text, stored)));
            }
            Ok(true)
        })
        .map_err(StorageRootError::Store)?;
    match not_text {
        Some(key) => Err(StorageRootError::KeyNotText(key)),
        // An intact store holds each key once; a damaged one may not.
        None => StateRootTree::from_leaves(leaves).map_err(|DuplicateKey(key)| {
            StorageRootError::Store(format!("damaged storage: key '{key}' is stored twice"))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lmdb_env::{LmdbEnv, OpenOptions};
    use crate::memory_store::MemoryStore;
    use std::sync::Arc;

    fn hashed_keys() -> HashedKeys {
        HashedKeys::new(
            vec!["__fee_policy".to_owned(), "__execution_policy".to_owned()],
            vec!["__n:".to_owned(), "__runtime_features.".to_owned()],
        )
    }

    fn storage(name: &str, entries: &[(&[u8], &[u8])]) -> LmdbEnv {
        let dir =
            std::env::temp_dir().join(format!("xian-state-root-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let options = OpenOptions {
            map_size: 1 << 24,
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
            entries
                .iter()
                .try_for_each(|(key, value)| txn.put(key, value))
        })
        .unwrap();
        env
    }

    #[test]
    fn the_hashed_keys_are_contract_state_and_the_listed_node_keys() {
        let keys = hashed_keys();
        for key in ["__local", "__n", "__fee_policyx", "__runtime_features"] {
            assert!(!keys.contains(key), "{key}");
        }
        for key in [
            "con.a",
            "_x",
            "__fee_policy",
            "__execution_policy",
            "__n:alice",
            "__runtime_features.zk",
        ] {
            assert!(keys.contains(key), "{key}");
        }
    }

    #[test]
    fn the_storage_root_hashes_the_stored_bytes_of_every_hashed_key() {
        // Values are hashed as stored, whether or not they decode.
        let entries: &[(&[u8], &[u8])] = &[
            (b"con.b", br#"{"y":1,"x":2}"#),
            (b"con.a", b"1"),
            (b"__local", b"2"),
            (b"__n:alice", b"3"),
            (b"con.null", b"null"),
            (b"con.raw", br#"{"__bytes__":"ff27"}"#),
            (b"con.bad", b"1.5"),
        ];
        let (mut tree, mut expected) = (
            storage_state_root(&storage("scan", entries), &hashed_keys()).unwrap(),
            StateRootTree::from_leaves(vec![
                ("__n:alice".to_owned(), leaf_hash("__n:alice", b"3")),
                ("con.a".to_owned(), leaf_hash("con.a", b"1")),
                ("con.b".to_owned(), leaf_hash("con.b", br#"{"y":1,"x":2}"#)),
                ("con.bad".to_owned(), leaf_hash("con.bad", b"1.5")),
                (
                    "con.raw".to_owned(),
                    leaf_hash("con.raw", br#"{"__bytes__":"ff27"}"#),
                ),
            ])
            .unwrap(),
        );
        assert_eq!(tree.root_hash(), expected.root_hash());
        assert_eq!(tree.len(), 5);
        let memory = MemoryStore::from_entries(
            entries
                .iter()
                .map(|(key, value)| (key.to_vec(), Arc::from(*value))),
        );
        let mut in_memory = storage_state_root(&memory, &hashed_keys()).unwrap();
        assert_eq!(in_memory.root_hash(), expected.root_hash());
    }

    #[test]
    fn replacement_checks_even_unhashed_keys_in_storage_order() {
        let keys = hashed_keys();
        let mut root = StagedRoot::default();
        let initial = root.tree.root_hash();
        let mut writes = BlockState::default();
        writes.write("absent", None);
        writes.write("A", Some(Arc::from(&b"1"[..])));
        assert_ne!(root.prepare(&writes, &keys).unwrap(), initial);
        writes.write(&"z".repeat(513), None);
        let local = format!("__{}", "é".repeat(255));
        writes.write(&local, None);
        assert_eq!(
            root.prepare(&writes, &keys).err(),
            storage_key_error(&local)
        );
        assert_eq!(root.tree.root_hash(), initial);
    }

    #[test]
    fn overlay_roots_match_snapshots_across_retry_and_commit() {
        let keys = hashed_keys();
        let db = storage("staged", &[(b"a", b"0"), (b"b", b"1"), (b"c", b"2")]);
        let mut root = StagedRoot::new(storage_state_root(&db, &keys).unwrap());
        let initial = root.tree.root_hash();
        let mut writes = BlockState::default();
        writes.write("a", Some(Arc::from(&b"new"[..])));
        writes.write("b", None);
        writes.write("c", Some(Arc::from(&b"null"[..])));
        writes.write("__n:alice", Some(Arc::from(&b"4"[..])));
        writes.write("__local", Some(Arc::from(&b"5"[..])));
        let prepared = root.prepare(&writes, &keys).unwrap();
        assert_ne!(prepared, initial);
        assert_eq!(storage_state_root(&db, &keys).unwrap().root_hash(), initial);
        root.rollback();
        assert_eq!(root.tree.root_hash(), initial);
        assert_eq!(root.prepare(&writes, &keys).unwrap(), prepared);
        db.write(|txn| {
            txn.put(b"a", b"new")?;
            txn.delete(b"b")?;
            txn.put(b"c", b"null")?;
            txn.put(b"__n:alice", b"4")?;
            txn.put(b"__local", b"5")
        })
        .unwrap();
        root.commit();
        root.rollback();
        assert_eq!(root.tree.root_hash(), prepared);
        assert_eq!(
            storage_state_root(&db, &keys).unwrap().root_hash(),
            prepared
        );
    }

    #[test]
    fn a_key_that_is_not_text_is_refused() {
        let env = storage("bytes", &[(b"con.a", b"1"), (b"con.\xff", b"1")]);
        assert!(matches!(
            storage_state_root(&env, &hashed_keys()),
            Err(StorageRootError::KeyNotText(key)) if key == b"con.\xff"
        ));
    }

    /// A damaged tree can lead one scan to the same page twice.
    struct RepeatingStore;

    impl CommittedStore for RepeatingStore {
        fn read(&self, _: &[u8], _: &mut dyn FnMut(Option<&[u8]>)) -> Result<(), String> {
            unreachable!("the root only scans")
        }

        fn scan_from(
            &self,
            _: &[u8],
            visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, String>,
        ) -> Result<(), String> {
            visit(b"con.a", b"1")?;
            visit(b"con.a", b"1").map(drop)
        }
    }

    #[test]
    fn a_store_that_repeats_a_key_reports_the_storage_error() {
        assert!(matches!(
            storage_state_root(&RepeatingStore, &hashed_keys()),
            Err(StorageRootError::Store(text))
                if text == "damaged storage: key 'con.a' is stored twice"
        ));
    }

    #[test]
    fn a_closed_environment_reports_the_storage_error() {
        let env = storage("closed", &[(b"con.a", b"1")]);
        env.close();
        assert!(matches!(
            storage_state_root(&env, &hashed_keys()),
            Err(StorageRootError::Store(text)) if text == "LMDB environment is closed"
        ));
    }

    #[test]
    fn empty_storage_has_the_empty_root() {
        let mut tree = storage_state_root(&storage("empty", &[]), &hashed_keys()).unwrap();
        assert_eq!(tree.root_hash(), crate::state_root::empty_root());
        assert!(tree.is_empty());
    }
}
