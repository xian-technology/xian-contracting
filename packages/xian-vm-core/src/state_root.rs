//! The consensus state root (`xian-state-root-v4`): a binary Merkle trie over
//! the hashed state keys, addressed by a hash of each key. The root depends only
//! on the set of (key, stored value), never on the order of writes.
//!
//! - path = sha256("xian-state-root-v4:path:" | key): 256 bits, read most
//!   significant bit first; bit `d` picks the side at depth `d` (0 left, 1 right);
//! - leaf = sha256("xian-state-root-v4:leaf:" | len8(key) | key | len8(stored) | stored),
//!   where `stored` is exactly the value's bytes in LMDB (the V2 stored
//!   encoding, written byte-identically by the Python and Rust encoders) and
//!   `len8` a big-endian u64 length. The leaf commits to the stored value, so
//!   values that only render alike (a datetime and its text) never share it;
//! - the hash of the entries whose paths share a prefix of `d` bits is
//!   sha256("xian-state-root-v4:empty") when there are none, the leaf when
//!   there is one, and otherwise
//!   sha256("xian-state-root-v4:node:" | hash(next bit 0) | hash(next bit 1));
//! - the root is the hash of all entries (`d` = 0).
//!
//! A leaf sits one level below the longest path prefix it shares with another
//! key, so the tree is about log2(keys) deep. To sink a key `k` levels deeper,
//! an attacker grinds about 2^k keys, and no path is longer than 256 bits.
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub type Hash = [u8; 32];

/// The state-root format, a component of every protocol (fixed by decision D8).
pub const STATE_ROOT_FORMAT: &str = "xian-state-root-v4";

const EMPTY_TAG: &[u8] = b"xian-state-root-v4:empty";
const LEAF_PREFIX: &[u8] = b"xian-state-root-v4:leaf:";
const NODE_PREFIX: &[u8] = b"xian-state-root-v4:node:";
const PATH_PREFIX: &[u8] = b"xian-state-root-v4:path:";
const NIL: u32 = u32::MAX;

/// The root of an empty state.
pub fn empty_root() -> Hash {
    static EMPTY: OnceLock<Hash> = OnceLock::new();
    *EMPTY.get_or_init(|| Sha256::digest(EMPTY_TAG).into())
}

/// The leaf hash of `key` whose value is stored as `stored`.
pub fn leaf_hash(key: &str, stored: &[u8]) -> Hash {
    let mut digest = Sha256::new();
    digest.update(LEAF_PREFIX);
    for part in [key.as_bytes(), stored] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    digest.finalize().into()
}

fn path_of(key: &str) -> Hash {
    let mut digest = Sha256::new();
    digest.update(PATH_PREFIX);
    digest.update(key.as_bytes());
    digest.finalize().into()
}

/// The side `path` takes at `depth`.
fn side(path: &Hash, depth: usize) -> usize {
    usize::from(path[depth / 8] >> (7 - depth % 8) & 1)
}

fn node_hash(left: Hash, right: Hash) -> Hash {
    let mut digest = Sha256::new();
    digest.update(NODE_PREFIX);
    digest.update(left);
    digest.update(right);
    digest.finalize().into()
}

/// A key given twice to `from_leaves`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateKey(pub String);

enum Node {
    /// The only key below its parent's side.
    Leaf { path: Hash, leaf: Hash },
    /// Two or more keys below; `hash` is None until the next root hash.
    Branch {
        children: [u32; 2],
        hash: Option<Hash>,
    },
}

/// The trie, its nodes in an arena (`NIL` is an empty side). Writes only
/// mark their branches stale; `root_hash` hashes each stale branch once.
pub struct StateRootTree {
    nodes: Vec<Node>,
    free: Vec<u32>,
    root: u32,
    leaves: usize,
}

impl Default for StateRootTree {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            root: NIL,
            leaves: 0,
        }
    }
}

impl StateRootTree {
    /// A tree of `leaves`, in any order.
    pub fn from_leaves(leaves: Vec<(String, Hash)>) -> Result<Self, DuplicateKey> {
        let mut entries: Vec<_> = leaves
            .into_iter()
            .map(|(key, leaf)| (path_of(&key), leaf, key))
            .collect();
        entries.sort_unstable_by_key(|entry| entry.0);
        if let Some(pair) = entries.windows(2).find(|pair| pair[0].0 == pair[1].0) {
            return Err(DuplicateKey(pair[1].2.clone()));
        }
        let mut tree = Self {
            leaves: entries.len(),
            ..Self::default()
        };
        tree.root = tree.build(&entries, 0);
        Ok(tree)
    }

    /// The subtree of `entries`, sorted by path and sharing `depth` bits.
    /// Recursion is bounded: distinct paths part within 256 bits.
    fn build(&mut self, entries: &[(Hash, Hash, String)], depth: usize) -> u32 {
        match entries {
            [] => NIL,
            [(path, leaf, _)] => self.alloc(Node::Leaf {
                path: *path,
                leaf: *leaf,
            }),
            _ => {
                let split = entries.partition_point(|entry| side(&entry.0, depth) == 0);
                let children = [
                    self.build(&entries[..split], depth + 1),
                    self.build(&entries[split..], depth + 1),
                ];
                let hash = node_hash(self.hash_of(children[0]), self.hash_of(children[1]));
                self.alloc(Node::Branch {
                    children,
                    hash: Some(hash),
                })
            }
        }
    }

    pub fn root_hash(&mut self) -> Hash {
        self.rehash();
        self.hash_of(self.root)
    }

    pub fn len(&self) -> usize {
        self.leaves
    }

    pub fn is_empty(&self) -> bool {
        self.leaves == 0
    }

    pub fn leaf_hash(&self, key: &str) -> Option<Hash> {
        let path = path_of(key);
        let (_, at) = self.descend(&path);
        match self.nodes.get(at as usize) {
            Some(Node::Leaf { path: found, leaf }) if *found == path => Some(*leaf),
            _ => None,
        }
    }

    /// Root-first sibling hashes for an existing leaf at a materialized root.
    /// Never finish hashing pending writes on behalf of a query.
    pub fn inclusion_proof(&self, key: &str, expected: &[u8]) -> Option<Vec<u8>> {
        if matches!(
            self.nodes.get(self.root as usize),
            Some(Node::Branch { hash: None, .. })
        ) || self.hash_of(self.root) != expected
        {
            return None;
        }
        let path = path_of(key);
        let (branches, at) = self.descend(&path);
        if self.leaf_path(at) != Some(&path) {
            return None;
        }
        let mut proof = Vec::with_capacity(32 * branches.len());
        for (index, direction) in branches {
            let Node::Branch { children, .. } = &self.nodes[index as usize] else {
                return None;
            };
            proof.extend_from_slice(&self.hash_of(children[1 - direction]));
        }
        Some(proof)
    }

    /// Remove `key`; false when it was absent.
    pub fn remove(&mut self, key: &str) -> bool {
        let path = path_of(key);
        let (mut branches, at) = self.descend(&path);
        if self.leaf_path(at) != Some(&path) {
            return false;
        }
        self.free.push(at);
        self.leaves -= 1;
        // A branch left with one leaf and an empty side is that leaf.
        let mut below = NIL;
        while let Some(&(at, side)) = branches.last() {
            let other = self.children(at)[1 - side];
            let lone = match (below, other) {
                (NIL, lone) | (lone, NIL) => lone,
                _ => break,
            };
            if matches!(self.nodes.get(lone as usize), Some(Node::Branch { .. })) {
                break;
            }
            self.free.push(at);
            branches.pop();
            below = lone;
        }
        self.attach(&branches, below);
        true
    }

    /// The branches on `path` with the side taken at each, and the node
    /// where it ends: NIL or a leaf, not necessarily `path`'s.
    fn descend(&self, path: &Hash) -> (Vec<(u32, usize)>, u32) {
        let mut branches = Vec::new();
        let mut at = self.root;
        while let Some(Node::Branch { children, .. }) = self.nodes.get(at as usize) {
            let side = side(path, branches.len());
            branches.push((at, side));
            at = children[side];
        }
        (branches, at)
    }

    /// Add `key` or replace its leaf.
    pub fn set(&mut self, key: &str, leaf: Hash) {
        let path = path_of(key);
        let (branches, at) = self.descend(&path);
        let other = self.leaf_path(at).copied();
        if other == Some(path) {
            self.nodes[at as usize] = Node::Leaf { path, leaf };
            return self.attach(&branches, at);
        }
        let mut below = self.alloc(Node::Leaf { path, leaf });
        if let Some(other) = other {
            // Branch from here down to the first bit where the paths part.
            let depth = branches.len();
            let split = (depth..256)
                .find(|&bit| side(&path, bit) != side(&other, bit))
                .expect("distinct keys have distinct paths");
            let mut children = [at; 2];
            children[side(&path, split)] = below;
            below = self.alloc(Node::Branch {
                children,
                hash: None,
            });
            for bit in (depth..split).rev() {
                let mut children = [NIL; 2];
                children[side(&path, bit)] = below;
                below = self.alloc(Node::Branch {
                    children,
                    hash: None,
                });
            }
        }
        self.leaves += 1;
        self.attach(&branches, below);
    }

    /// The path of the leaf at `at`, if it is one.
    fn leaf_path(&self, at: u32) -> Option<&Hash> {
        match self.nodes.get(at as usize) {
            Some(Node::Leaf { path, .. }) => Some(path),
            _ => None,
        }
    }

    /// Hang `subtree` where `branches` end and mark them stale.
    fn attach(&mut self, branches: &[(u32, usize)], subtree: u32) {
        match branches.last() {
            Some(&(at, side)) => self.children(at)[side] = subtree,
            None => self.root = subtree,
        }
        for &(at, _) in branches {
            if let Node::Branch { hash, .. } = &mut self.nodes[at as usize] {
                *hash = None;
            }
        }
    }

    fn children(&mut self, at: u32) -> &mut [u32; 2] {
        match &mut self.nodes[at as usize] {
            Node::Branch { children, .. } => children,
            Node::Leaf { .. } => unreachable!("a branch on the path"),
        }
    }

    /// Hash the stale branches, children first; how many were hashed.
    fn rehash(&mut self) -> usize {
        let mut hashed = 0;
        let mut pending = vec![(self.root, false)];
        while let Some((at, children_done)) = pending.pop() {
            let Some(&Node::Branch {
                children,
                hash: None,
            }) = self.nodes.get(at as usize)
            else {
                continue;
            };
            if children_done {
                let hash = node_hash(self.hash_of(children[0]), self.hash_of(children[1]));
                self.nodes[at as usize] = Node::Branch {
                    children,
                    hash: Some(hash),
                };
                hashed += 1;
            } else {
                pending.extend([(at, true), (children[0], false), (children[1], false)]);
            }
        }
        hashed
    }

    fn hash_of(&self, at: u32) -> Hash {
        match self.nodes.get(at as usize) {
            None => empty_root(),
            Some(Node::Leaf { leaf, .. }) => *leaf,
            Some(Node::Branch { hash, .. }) => hash.expect("children are hashed first"),
        }
    }

    fn alloc(&mut self, node: Node) -> u32 {
        match self.free.pop() {
            Some(at) => {
                self.nodes[at as usize] = node;
                at
            }
            None => {
                self.nodes.push(node);
                (self.nodes.len() - 1) as u32
            }
        }
    }

    /// The number of nodes from the root to `key`'s leaf, both included.
    #[cfg(test)]
    fn depth(&self, key: &str) -> Option<usize> {
        let path = path_of(key);
        let (branches, at) = self.descend(&path);
        (self.leaf_path(at) == Some(&path)).then_some(branches.len() + 1)
    }
}

#[cfg(test)]
mod tests {
    //! Roots pinned from the Python reference (xian-abci
    //! `tests/unit/state_root_reference.py`), which follows the definition.
    use super::*;

    #[test]
    fn inclusion_paths_bind_key_value_and_materialized_root() {
        let mut tree =
            StateRootTree::from_leaves(int_leaves([("a", 1), ("b", 2), ("c", 3)])).unwrap();
        let root = tree.root_hash();
        assert!(tree.inclusion_proof("d", &root).is_none());
        assert!(tree.inclusion_proof("a", &empty_root()).is_none());
        let proof = tree.inclusion_proof("b", &root).unwrap();
        let mut hash = leaf_hash("b", b"2");
        for (depth, bytes) in proof.chunks_exact(32).enumerate().rev() {
            let other = bytes.try_into().unwrap();
            hash = if side(&path_of("b"), depth) == 0 {
                node_hash(hash, other)
            } else {
                node_hash(other, hash)
            };
        }
        assert_eq!(hash, root);
        tree.remove("a");
        assert!(tree.inclusion_proof("b", &root).is_none());
    }

    #[test]
    fn every_domain_tag_names_the_format() {
        for tag in [EMPTY_TAG, LEAF_PREFIX, NODE_PREFIX, PATH_PREFIX] {
            assert!(tag.starts_with(format!("{STATE_ROOT_FORMAT}:").as_bytes()));
        }
    }

    fn int_leaves<'a>(items: impl IntoIterator<Item = (&'a str, i64)>) -> Vec<(String, Hash)> {
        items
            .into_iter()
            .map(|(key, value)| (key.to_owned(), leaf_hash(key, value.to_string().as_bytes())))
            .collect()
    }

    fn numbered(indices: impl Iterator<Item = i64>) -> Vec<(String, Hash)> {
        indices
            .map(|index| {
                let key = format!("con_x.v:{index}");
                let leaf = leaf_hash(&key, index.to_string().as_bytes());
                (key, leaf)
            })
            .collect()
    }

    fn incremental(leaves: &[(String, Hash)]) -> StateRootTree {
        let mut tree = StateRootTree::default();
        for (key, leaf) in leaves {
            tree.set(key, *leaf);
        }
        tree
    }

    fn hex_root(tree: &mut StateRootTree) -> String {
        hex::encode(tree.root_hash())
    }

    const TWO_HUNDRED: &str = "0b656d3058c7dd8b3f3548e10ce0c622021e72a6162f779b11b1e87ce1e2e6fe";
    const ODD: &str = "d9df05b03a0dccb0fba6fed498f4315f6189fb77e5c9f6a4c6eb06fbc6000b9e";

    #[test]
    fn hashes_match_the_python_definition() {
        assert_eq!(
            hex::encode(empty_root()),
            "aadd220210902ac8756bd16118c1c9ea8c6c93d5d1fef59ad107b174a3ac8e63"
        );
        let alice = leaf_hash("currency.balances:alice", b"1");
        assert_eq!(
            hex::encode(alice),
            "3f223438bbc12192767ca1e98c71fb3d3d95fd789fa2f1973f3ffddbe23a87d2"
        );
        // One key: the root is its leaf.
        let one = int_leaves([("currency.balances:alice", 1)]);
        assert_eq!(StateRootTree::from_leaves(one).unwrap().root_hash(), alice);
        let two = int_leaves([("currency.balances:alice", 1), ("currency.balances:bob", 2)]);
        assert_eq!(
            hex_root(&mut StateRootTree::from_leaves(two).unwrap()),
            "bb5b069c4807c24df210f885370ec87c7939ed388d5100da13a0f8cabd9d97dc"
        );
    }

    #[test]
    fn an_empty_tree_has_the_empty_root() {
        let mut tree = StateRootTree::from_leaves(Vec::new()).unwrap();
        assert_eq!(tree.root_hash(), empty_root());
        assert!(tree.is_empty());
        assert_eq!(StateRootTree::default().root_hash(), empty_root());
    }

    #[test]
    fn one_pass_and_incremental_builds_give_the_python_root() {
        let leaves = numbered(0..200);
        assert_eq!(
            hex_root(&mut StateRootTree::from_leaves(leaves.clone()).unwrap()),
            TWO_HUNDRED
        );
        assert_eq!(hex_root(&mut incremental(&leaves)), TWO_HUNDRED);
        let reversed: Vec<_> = leaves.iter().rev().cloned().collect();
        assert_eq!(hex_root(&mut incremental(&reversed)), TWO_HUNDRED);
        assert_eq!(StateRootTree::from_leaves(leaves).unwrap().len(), 200);
    }

    #[test]
    fn keys_hash_their_utf8_bytes() {
        let keys = ["b", "a\u{1f600}", "a\u{ffff}", "a\u{e9}", "a\u{7f}", "a"];
        let leaves = int_leaves(keys.iter().rev().copied().zip(1..));
        assert_eq!(
            hex_root(&mut StateRootTree::from_leaves(leaves).unwrap()),
            "63c93679af2b93f6c459c14875ab9c5491901ce2bb7e072cef15572321f60a19"
        );
    }

    #[test]
    fn removing_keys_gives_the_root_of_the_rest() {
        let mut tree = StateRootTree::from_leaves(numbered(0..200)).unwrap();
        for index in (0..200).step_by(2) {
            assert!(tree.remove(&format!("con_x.v:{index}")));
        }
        assert!(!tree.remove("con_x.v:0"));
        assert_eq!(hex_root(&mut tree), ODD);
        assert_eq!(tree.len(), 100);
        // Freed nodes are reused and the root follows the key set only.
        for (key, leaf) in numbered((0..200).step_by(2)) {
            tree.set(&key, leaf);
        }
        assert_eq!(hex_root(&mut tree), TWO_HUNDRED);
        assert_eq!(tree.len(), 200);
        // Down to one key and none: the leaf, then the empty root.
        for index in 1..200 {
            assert!(tree.remove(&format!("con_x.v:{index}")));
        }
        assert_eq!(tree.root_hash(), leaf_hash("con_x.v:0", b"0"));
        assert!(tree.remove("con_x.v:0"));
        assert_eq!(tree.root_hash(), empty_root());
        assert!(tree.is_empty());
    }

    #[test]
    fn replacing_a_leaf_changes_the_root_and_reverting_restores_it() {
        let mut tree = StateRootTree::from_leaves(numbered(0..50)).unwrap();
        let before = tree.root_hash();
        let original = tree.leaf_hash("con_x.v:7").unwrap();
        tree.set("con_x.v:7", leaf_hash("con_x.v:7", b"8"));
        assert_ne!(tree.root_hash(), before);
        tree.set("con_x.v:7", original);
        assert_eq!(tree.root_hash(), before);
        assert_eq!(tree.leaf_hash("con_x.v:none"), None);
        assert_eq!(tree.len(), 50);
    }

    /// Keys ground as an attacker could against the v3 treap: their
    /// priorities rose with their order, so each one made it a level deeper.
    fn spine(depth: usize) -> Vec<(String, Hash)> {
        let band = u64::MAX / depth as u64;
        let priority = |key: &str| {
            let digest = Sha256::digest([b"xian-state-root-v3:priority:", key.as_bytes()].concat());
            u64::from_be_bytes(digest[..8].try_into().unwrap())
        };
        (0..depth as u64)
            .map(|index| {
                let key = (0u64..)
                    .map(|nonce| format!("con_x.h:{index:06}:{nonce}"))
                    .find(|key| priority(key) / band == index)
                    .unwrap();
                let leaf = leaf_hash(&key, b"1");
                (key, leaf)
            })
            .collect()
    }

    #[test]
    fn ground_keys_stay_about_as_shallow_as_random_ones() {
        // log2(600) is 9.2; a key costs 2^k hashes to sink k levels deeper.
        let leaves = spine(600);
        let tree = StateRootTree::from_leaves(leaves.clone()).unwrap();
        let deepest = leaves.iter().map(|(key, _)| tree.depth(key).unwrap()).max();
        assert!(deepest.unwrap() <= 9 + 16, "{deepest:?}");
    }

    #[test]
    fn a_key_sinks_one_level_per_path_bit_it_shares() {
        // Ground to share the first 12 path bits with con_x.v:0: 2^12 tries.
        let mut tree = StateRootTree::from_leaves(numbered(0..1)).unwrap();
        let target = path_of("con_x.v:0");
        let twin = (0u64..)
            .map(|nonce| format!("con_x.t:{nonce}"))
            .find(|key| (0..12).all(|bit| side(&path_of(key), bit) == side(&target, bit)))
            .unwrap();
        tree.set(&twin, leaf_hash(&twin, b"1"));
        assert!(tree.depth(&twin).unwrap() > 12);
        // Every write of the twin rehashes its branches, and only those.
        let depth = tree.depth(&twin).unwrap();
        tree.root_hash();
        tree.set(&twin, leaf_hash(&twin, b"2"));
        assert_eq!(tree.rehash(), depth - 1);
        assert!(tree.remove(&twin));
        assert_eq!(tree.depth("con_x.v:0"), Some(1));
        assert_eq!(tree.root_hash(), leaf_hash("con_x.v:0", b"0"));
    }

    #[test]
    fn a_block_of_writes_hashes_each_stale_branch_once() {
        let mut tree = StateRootTree::from_leaves(numbered(0..1000)).unwrap();
        let mut expected = numbered(0..1000);
        for index in (0..1000).step_by(10) {
            let key = format!("con_x.v:{index}");
            let leaf = leaf_hash(&key, b"new");
            tree.set(&key, leaf);
            expected[index as usize].1 = leaf;
        }
        // 100 paths about 11 deep share their upper branches.
        let hashed = tree.rehash();
        assert!(hashed < 100 * 8, "{hashed}");
        assert_eq!(tree.rehash(), 0);
        assert_eq!(
            tree.root_hash(),
            StateRootTree::from_leaves(expected).unwrap().root_hash()
        );
    }

    #[test]
    fn a_key_given_twice_is_refused() {
        let mut leaves = numbered(0..3);
        leaves.push(leaves[1].clone());
        assert_eq!(
            StateRootTree::from_leaves(leaves).err(),
            Some(DuplicateKey("con_x.v:1".to_owned()))
        );
    }
}
