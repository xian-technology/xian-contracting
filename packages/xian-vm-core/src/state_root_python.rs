//! Python access to the consensus state root (xian-abci's `xian.state_root`).
use crate::block_state_python::{lock, PyBlockState};
use crate::lmdb_python::{LmdbStorageError, PyLmdbEnvironment};
use crate::state_root::{leaf_hash, DuplicateKey, Hash, StateRootTree};
use crate::state_root_storage::{storage_state_root, HashedKeys, StagedRoot, StorageRootError};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

fn hash_arg(leaf: &[u8]) -> PyResult<Hash> {
    leaf.try_into()
        .map_err(|_| PyValueError::new_err("a state root leaf hash has 32 bytes"))
}

fn bytes(py: Python<'_>, value: &[u8]) -> Py<PyBytes> {
    PyBytes::new(py, value).unbind()
}

/// The state root trie over (key, leaf hash); see `state_root.rs`.
#[pyclass(name = "StateRootTree", module = "xian_vm_core")]
pub(crate) struct PyStateRootTree {
    root: StagedRoot,
}

#[pymethods]
impl PyStateRootTree {
    #[new]
    fn new() -> Self {
        Self {
            root: StagedRoot::default(),
        }
    }

    /// The tree of `(key, leaf hash)` pairs in any order.
    #[staticmethod]
    fn from_leaves(leaves: Vec<(String, Vec<u8>)>) -> PyResult<Self> {
        let leaves = leaves
            .into_iter()
            .map(|(key, leaf)| Ok((key, hash_arg(&leaf)?)))
            .collect::<PyResult<Vec<_>>>()?;
        StateRootTree::from_leaves(leaves)
            .map(|tree| Self {
                root: StagedRoot::new(tree),
            })
            .map_err(|DuplicateKey(key)| {
                PyValueError::new_err(format!("duplicate consensus state key: {key}"))
            })
    }

    /// The tree of the hashed entries committed in `environment` (keys not
    /// starting with `__`, `node_keys` and keys under `node_prefixes`), each
    /// leaf over the stored bytes. Reads one snapshot with the GIL released.
    #[staticmethod]
    fn from_storage(
        py: Python<'_>,
        environment: PyRef<'_, PyLmdbEnvironment>,
        node_keys: Vec<String>,
        node_prefixes: Vec<String>,
    ) -> PyResult<Self> {
        let env = environment.env().clone();
        let hashed = HashedKeys::new(node_keys, node_prefixes);
        match py.detach(move || storage_state_root(&env, &hashed)) {
            Ok(tree) => Ok(Self {
                root: StagedRoot::new(tree),
            }),
            // A read fails with no other error than the storage error.
            Err(StorageRootError::Store(text)) => Err(LmdbStorageError::new_err(text)),
            Err(StorageRootError::KeyNotText(key)) => Err(PyValueError::new_err(format!(
                "stored state key is not UTF-8: {}",
                String::from_utf8_lossy(&key)
            ))),
        }
    }

    /// Prepare a replacement root from the VM block overlay. The driver
    /// keeps the writes until its independent atomic commit succeeds.
    fn prepare_overlay(
        &mut self,
        py: Python<'_>,
        overlay: PyRef<'_, PyBlockState>,
        node_keys: Vec<String>,
        node_prefixes: Vec<String>,
    ) -> PyResult<Py<PyBytes>> {
        let state = overlay.shared();
        let hashed = HashedKeys::new(node_keys, node_prefixes);
        let hash = self
            .root
            .prepare(&lock(&state), &hashed)
            .map_err(PyValueError::new_err)?;
        Ok(bytes(py, &hash))
    }

    /// Retain the prepared root after the driver has committed its writes.
    fn commit(&mut self) {
        self.root.commit();
    }

    /// Restore the root preceding the prepared block, if any.
    fn rollback(&mut self) {
        self.root.rollback();
    }

    #[getter]
    fn root_hash(&mut self, py: Python<'_>) -> Py<PyBytes> {
        bytes(py, &self.root.tree.root_hash())
    }

    fn __len__(&self) -> usize {
        self.root.tree.len()
    }

    fn inclusion_proof(&self, py: Python<'_>, key: &str, committed: &[u8]) -> Option<Py<PyBytes>> {
        self.root
            .inclusion_proof(key, committed)
            .map(|proof| bytes(py, &proof))
    }

    fn leaf_hash(&self, py: Python<'_>, key: &str) -> Option<Py<PyBytes>> {
        self.root.tree.leaf_hash(key).map(|leaf| bytes(py, &leaf))
    }

    fn set_leaf(&mut self, key: &str, leaf: &[u8]) -> PyResult<()> {
        self.root.tree.set(key, hash_arg(leaf)?);
        Ok(())
    }

    /// Remove `key`; False when it was absent.
    fn remove(&mut self, key: &str) -> bool {
        self.root.tree.remove(key)
    }
}

/// The leaf hash of `key` whose value is stored as `stored`.
#[pyfunction]
fn state_root_leaf_hash(py: Python<'_>, key: &str, stored: &[u8]) -> Py<PyBytes> {
    bytes(py, &leaf_hash(key, stored))
}

pub(crate) fn register(module: &Bound<'_, pyo3::types::PyModule>) -> PyResult<()> {
    module.add_class::<PyStateRootTree>()?;
    module.add_function(wrap_pyfunction!(state_root_leaf_hash, module)?)?;
    Ok(())
}
