//! `decode_and_validate_transaction`: static admission for the node.
#[path = "transaction_admission_python/batch.rs"]
mod batch;
use crate::chi_minimums::ChiMinimums;
use crate::live_admission::Authority;
use crate::transaction_admission::{admit_transaction, admit_transaction_with_chi_limit};
use crate::{block_state::lock, block_state_python::PyBlockState, lmdb_python::PyLmdbEnvironment};
use lru::LruCache;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use pyo3::IntoPyObjectExt;
use serde_json::Value;
use std::collections::HashMap;
use std::mem::size_of;
use xian_fastpath_core::compact_account::{self, opening_keys};
use xian_fastpath_core::{exceeds_chi_limit, AdmissionError};

// Charge for the entry, key handle, LRU and index structure apart from the
// raw key bytes and the document's heap allocations.
const ENTRY_OVERHEAD: usize = 256;

enum Admitted {
    Legacy(Value),
    Account {
        document: Value,
        record: Option<Box<[u8]>>,
        policy: Box<[u8]>,
    },
}

struct CachedTransaction {
    admitted: Admitted,
    retained_bytes: usize,
}

/// Successful admissions scoped to one application and its fixed chain ID.
/// Cache misses use the same native rules as uncached admission.
#[pyclass(module = "xian_vm_core")]
pub(super) struct TransactionAdmissionCache {
    #[pyo3(get)]
    chain_id: String,
    max_entries: usize,
    max_bytes: usize,
    #[pyo3(get)]
    check_transfer_amount: bool,
    transactions: LruCache<Box<[u8]>, CachedTransaction>,
    retained_bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

#[pymethods]
impl TransactionAdmissionCache {
    #[new]
    #[pyo3(signature = (chain_id, *, max_entries, max_bytes, check_transfer_amount = true))]
    fn new(
        chain_id: String,
        max_entries: usize,
        max_bytes: usize,
        check_transfer_amount: bool,
    ) -> Self {
        Self {
            chain_id,
            max_entries,
            max_bytes,
            check_transfer_amount,
            transactions: LruCache::unbounded(),
            retained_bytes: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    /// Materialize a fresh Python document for the caller to mutate.
    fn decode(&mut self, py: Python<'_>, raw: &[u8]) -> PyResult<Option<Py<PyAny>>> {
        self.decode_with_limit(py, raw, None)
    }

    /// Check the admitted transaction against committed state. The Python
    /// document is only needed when the caller must handle the state check.
    #[pyo3(signature = (raw, environment, overlay, *, max_chi, require_balance, min_chi=0))]
    #[allow(clippy::too_many_arguments)]
    fn check_live(
        &mut self,
        py: Python<'_>,
        raw: &[u8],
        environment: &PyLmdbEnvironment,
        overlay: &PyBlockState,
        max_chi: Option<u64>,
        require_balance: bool,
        min_chi: u64,
    ) -> PyResult<Option<Py<PyAny>>> {
        // CheckTx normally sees only committed state. An explicit overlay
        // needs the driver's existing state view and error handling.
        let committed_only = lock(&overlay.shared()).len() == 0;
        let check_transfer_amount = self.check_transfer_amount;
        self.with_admitted(raw, None, |document| {
            if committed_only {
                if let Some(decision) = crate::live_admission::check(
                    &document["payload"],
                    None,
                    environment.env(),
                    min_chi,
                    max_chi,
                    require_balance,
                    check_transfer_amount,
                ) {
                    return Ok(decision.map(|()| None));
                }
            }
            json_to_py(py, document).map(|tx| Ok(Some(tx)))
        })?
        .expect("check_live has no proposal limit")
        .map_err(PyValueError::new_err)
    }

    /// Trusted ABCI entry point after proof and live checks. The witnesses are
    /// the exact committed bytes that authenticated this wire, never a fresh
    /// lookup. Structural decoding alone must never call this method.
    fn remember_account(
        &mut self,
        raw: &[u8],
        expected_record: Option<&[u8]>,
        expected_policy: &[u8],
    ) -> PyResult<()> {
        let compact = crate::transaction_admission::compact_candidate(raw, &self.chain_id)
            .map_err(admission_error)?;
        self.retain_account(
            raw,
            (expected_record, expected_policy),
            compact.into_document(),
        )
    }

    /// Reuse structural decoding only. Proposals must still authorize each
    /// spend against their own registry, including in-block transitions.
    fn account_document(&mut self, py: Python<'_>, raw: &[u8]) -> PyResult<Option<Py<PyAny>>> {
        match self.transactions.get(raw).map(|entry| &entry.admitted) {
            Some(Admitted::Account { document, .. }) => json_to_py(py, document).map(Some),
            _ => Ok(None),
        }
    }

    /// True means this exact proof and current live state passed. With
    /// `proven=False` it means only that the live state passed: nothing is
    /// retained, so the caller still has to verify the proof. A miss,
    /// overlay, changed authority or irregular state takes the full ABCI path.
    /// Only trusted ABCI may supply authority, after verifying the exact wire.
    #[pyo3(signature = (raw, environment, overlay, *, max_chi, require_balance, min_chi=0, authority=None, proven=true))]
    #[allow(clippy::too_many_arguments)]
    fn check_account_live(
        &mut self,
        raw: &[u8],
        environment: &PyLmdbEnvironment,
        overlay: &PyBlockState,
        max_chi: Option<u64>,
        require_balance: bool,
        min_chi: u64,
        authority: Option<Authority<'_>>,
        proven: bool,
    ) -> PyResult<bool> {
        if lock(&overlay.shared()).len() != 0 {
            return Ok(false);
        }
        let check = |payload: &Value, authority: Authority<'_>| {
            crate::live_admission::check(
                payload,
                Some(authority),
                environment.env(),
                min_chi,
                max_chi,
                require_balance,
                self.check_transfer_amount,
            )
        };
        if let Some(authority) = authority {
            let compact = crate::transaction_admission::compact_candidate(raw, &self.chain_id)
                .map_err(admission_error)?;
            let Some(decision) = check(&compact.payload, authority) else {
                return Ok(false);
            };
            decision.map_err(PyValueError::new_err)?;
            if proven {
                self.retain_account(raw, authority, compact.into_document())?;
            }
            return Ok(true);
        }
        let result = match self.transactions.get(raw).map(|entry| &entry.admitted) {
            Some(Admitted::Account {
                document,
                record,
                policy,
            }) => check(&document["payload"], (record.as_deref(), policy)),
            _ => None,
        };
        match result {
            None => {
                self.misses = self.misses.saturating_add(1);
                Ok(false)
            }
            Some(decision) => {
                self.hits = self.hits.saturating_add(1);
                decision.map(|()| true).map_err(PyValueError::new_err)
            }
        }
    }

    fn stats(&self) -> HashMap<&'static str, u64> {
        HashMap::from([
            ("hits", self.hits),
            ("misses", self.misses),
            ("evictions", self.evictions),
            ("entries", self.transactions.len() as u64),
            ("retained_bytes", self.retained_bytes as u64),
        ])
    }
}

impl TransactionAdmissionCache {
    /// Reuse only the exact wire document for execution input preparation.
    /// No admission decision, policy, authority or block context travels with it.
    pub(super) fn peek_document(&self, raw: &[u8]) -> Option<&Value> {
        match &self.transactions.peek(raw)?.admitted {
            Admitted::Legacy(document) | Admitted::Account { document, .. } => Some(document),
        }
    }

    fn retain_account(
        &mut self,
        raw: &[u8],
        (record, policy): Authority<'_>,
        document: Value,
    ) -> PyResult<()> {
        let bytes = raw
            .len()
            .saturating_add(record.map_or(0, <[u8]>::len))
            .saturating_add(policy.len())
            .saturating_add(ENTRY_OVERHEAD);
        if self.max_entries == 0 || bytes > self.max_bytes {
            return Ok(());
        }
        let version = crate::stored_value::decode_stored_value(policy)
            .ok()
            .as_ref()
            .and_then(crate::account_policy::policy_version);
        // Only an opening can do without a committed record.
        let known = record.map_or(opening_keys(raw).is_some(), |record| !record.is_empty());
        if !known || version != Some(2) {
            return Err(PyValueError::new_err(
                "a committed record and a strict account policy are required",
            ));
        }
        let retained = bytes.saturating_add(json_heap_bytes(&document));
        if retained <= self.max_bytes {
            self.retain(
                raw,
                Admitted::Account {
                    document,
                    record: record.map(Into::into),
                    policy: policy.into(),
                },
                retained,
            );
        }
        Ok(())
    }

    fn decode_with_limit(
        &mut self,
        py: Python<'_>,
        raw: &[u8],
        max_chi: Option<u64>,
    ) -> PyResult<Option<Py<PyAny>>> {
        self.with_admitted(raw, max_chi, |document| json_to_py(py, document))
    }

    fn with_admitted<T>(
        &mut self,
        raw: &[u8],
        max_chi: Option<u64>,
        use_document: impl FnOnce(&Value) -> PyResult<T>,
    ) -> PyResult<Option<T>> {
        if let Some(CachedTransaction {
            admitted: Admitted::Legacy(document),
            ..
        }) = self.transactions.get(raw)
        {
            self.hits = self.hits.saturating_add(1);
            if max_chi.is_some_and(|limit| exceeds_chi_limit(document, limit)) {
                return Ok(None);
            }
            return use_document(document).map(Some);
        }
        self.misses = self.misses.saturating_add(1);
        let admitted = match max_chi {
            Some(limit) => admit_transaction_with_chi_limit(raw, &self.chain_id, limit),
            None => admit_transaction(raw, &self.chain_id).map(Some),
        };
        let Some(document) = admitted.map_err(admission_error)? else {
            return Ok(None);
        };
        let output = use_document(&document)?;
        if self.max_entries != 0 && raw.len() < self.max_bytes {
            let bytes = raw
                .len()
                .saturating_add(ENTRY_OVERHEAD)
                .saturating_add(json_heap_bytes(&document));
            self.retain(raw, Admitted::Legacy(document), bytes);
        }
        Ok(Some(output))
    }

    fn retain(&mut self, raw: &[u8], admitted: Admitted, retained_bytes: usize) {
        if retained_bytes > self.max_bytes {
            return;
        }
        if let Some(previous) = self.transactions.pop(raw) {
            self.retained_bytes -= previous.retained_bytes;
        }
        while retained_bytes > self.max_bytes - self.retained_bytes
            || self.transactions.len() == self.max_entries
        {
            let (_, evicted) = self
                .transactions
                .pop_lru()
                .expect("an admissible entry only evicts from a nonempty cache");
            self.retained_bytes -= evicted.retained_bytes;
            self.evictions = self.evictions.saturating_add(1);
        }
        self.transactions.put(
            raw.into(),
            CachedTransaction {
                admitted,
                retained_bytes,
            },
        );
        self.retained_bytes += retained_bytes;
    }
}

// The default serde_json map uses a B-tree. Charge each nonempty map for a
// root node and room for further nodes, including sparsely occupied nodes.
// This budget counts retained data and is not a measure of allocator RSS.
fn json_heap_bytes(value: &Value) -> usize {
    match value {
        Value::String(text) => text.capacity(),
        Value::Array(items) => items.iter().fold(
            items.capacity().saturating_mul(size_of::<Value>()),
            |bytes, item| bytes.saturating_add(json_heap_bytes(item)),
        ),
        Value::Object(items) if !items.is_empty() => items.iter().fold(
            1024_usize.saturating_add(items.len().saturating_mul(256)),
            |bytes, (key, value)| {
                bytes
                    .saturating_add(key.capacity())
                    .saturating_add(json_heap_bytes(value))
            },
        ),
        _ => 0,
    }
}

fn admission_error(refusal: AdmissionError) -> PyErr {
    PyValueError::new_err(refusal.to_string())
}

/// Check a decoded sender nonce against the last committed or included nonce.
#[pyfunction]
fn validate_nonce(nonce: u64, latest: Option<u64>) -> PyResult<()> {
    crate::live_admission::validate_nonce(nonce, latest).map_err(PyValueError::new_err)
}

/// The `__chi_minimums` record as `(min_tx_chi, bytes_per_chi)`, checked
/// against the chain's per-transaction cap when one is given.
#[pyfunction]
#[pyo3(signature = (value, *, max_tx_chi=None))]
fn validated_chi_minimums(
    value: Bound<'_, PyAny>,
    max_tx_chi: Option<u64>,
) -> PyResult<(u64, u64)> {
    let record = super::py_to_vm(value).unwrap_or(crate::VmValue::None);
    let minimums = ChiMinimums::parse(&record).map_err(PyValueError::new_err)?;
    if let Some(cap) = max_tx_chi {
        minimums.check_cap(cap).map_err(PyValueError::new_err)?;
    }
    Ok(minimums.fields())
}

/// The chi a transaction of `wire_bytes` charged bytes must supply.
#[pyfunction]
fn required_chi(minimums: (u64, u64), wire_bytes: usize) -> PyResult<u64> {
    let (floor, per_chi) = minimums;
    let minimums = ChiMinimums::new(floor, per_chi).map_err(PyValueError::new_err)?;
    Ok(minimums.required(wire_bytes))
}

/// The bytes of `raw` its sender pays for (`required_chi`): all but the public
/// keys an opening carries.
#[pyfunction]
fn charged_bytes(raw: &[u8]) -> usize {
    compact_account::charged_bytes(raw)
}

/// The decoded transaction document (plain JSON types) if `raw` is admitted
/// for `chain_id`; `ValueError` with the refusal text otherwise.
#[pyfunction]
fn decode_and_validate_transaction(
    py: Python<'_>,
    raw: &[u8],
    chain_id: &str,
) -> PyResult<Py<PyAny>> {
    let document = admit_transaction(raw, chain_id).map_err(admission_error)?;
    json_to_py(py, &document)
}

/// Verify a hybrid account frame by one key pair at `epoch` for `role` over
/// `payload`. The caller reads the keys and epoch from committed state.
#[pyfunction]
fn verify_account_proof(
    ed_public: &[u8],
    pq_public: &[u8],
    epoch: u64,
    role: &str,
    payload: &[u8],
    frame: &[u8],
) -> PyResult<bool> {
    use crate::signature_components::AccountRole;
    let role =
        AccountRole::parse(role).ok_or_else(|| PyValueError::new_err("invalid signing role"))?;
    let (Ok(ed), Ok(pq)) = (ed_public.try_into(), pq_public.try_into()) else {
        return Ok(false);
    };
    Ok(crate::signature_components::verify_account_proof(
        ed, pq, epoch, role, payload, frame,
    ))
}

/// Decode canonical account bytes. This never authenticates a sender or grants admission.
#[pyfunction]
fn decode_account_candidate(py: Python<'_>, raw: &[u8], chain_id: &str) -> PyResult<Py<PyAny>> {
    let doc =
        crate::transaction_admission::account_candidate(raw, chain_id).map_err(admission_error)?;
    json_to_py(py, &doc)
}

/// Return a fully admitted document, or None when it exceeds the proposal budget.
#[pyfunction]
#[pyo3(signature = (raw, chain_id, max_chi, cache=None))]
fn decode_transaction_for_proposal(
    py: Python<'_>,
    raw: &[u8],
    chain_id: &str,
    max_chi: u64,
    cache: Option<PyRefMut<'_, TransactionAdmissionCache>>,
) -> PyResult<Option<Py<PyAny>>> {
    if let Some(mut cache) = cache.filter(|cache| cache.chain_id == chain_id) {
        return cache.decode_with_limit(py, raw, Some(max_chi));
    }
    admit_transaction_with_chi_limit(raw, chain_id, max_chi)
        .map_err(admission_error)?
        .map(|document| json_to_py(py, &document))
        .transpose()
}

fn json_to_py(py: Python<'_>, value: &Value) -> PyResult<Py<PyAny>> {
    match value {
        Value::Null => Ok(py.None()),
        Value::Bool(raw) => raw.into_py_any(py),
        Value::Number(number) => number_to_py(py, number),
        Value::String(raw) => raw.into_py_any(py),
        Value::Array(items) => list_to_py(py, items),
        Value::Object(items) => dict_to_py(py, items),
    }
}

fn list_to_py(py: Python<'_>, items: &[Value]) -> PyResult<Py<PyAny>> {
    let list = PyList::empty(py);
    for item in items {
        list.append(json_to_py(py, item)?)?;
    }
    Ok(list.into_any().unbind())
}

fn dict_to_py(py: Python<'_>, items: &serde_json::Map<String, Value>) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    for (key, item) in items {
        dict.set_item(key, json_to_py(py, item)?)?;
    }
    Ok(dict.into_any().unbind())
}

fn number_to_py(py: Python<'_>, number: &serde_json::Number) -> PyResult<Py<PyAny>> {
    if let Some(value) = number.as_i64() {
        value.into_py_any(py)
    } else if let Some(value) = number.as_u64() {
        value.into_py_any(py)
    } else if let Some(value) = number.as_f64() {
        value.into_py_any(py)
    } else {
        Err(PyValueError::new_err("Unsupported JSON number"))
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    batch::register(module)?;
    module.add_function(wrap_pyfunction!(decode_and_validate_transaction, module)?)?;
    module.add_function(wrap_pyfunction!(decode_transaction_for_proposal, module)?)?;
    module.add_function(wrap_pyfunction!(decode_account_candidate, module)?)?;
    module.add_function(wrap_pyfunction!(verify_account_proof, module)?)?;
    module.add_function(wrap_pyfunction!(validate_nonce, module)?)?;
    module.add_function(wrap_pyfunction!(validated_chi_minimums, module)?)?;
    module.add_function(wrap_pyfunction!(required_chi, module)?)?;
    module.add_function(wrap_pyfunction!(charged_bytes, module)?)?;
    module.add_class::<TransactionAdmissionCache>()?;
    Ok(())
}
