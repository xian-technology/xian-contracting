//! Python access to the Rust block executor: the node adds a block's
//! transactions and runs them all.
use super::settlement_python::rewards_to_py;
use super::transaction_admission_python::TransactionAdmissionCache;
use super::transaction_inputs_python::block_meta_from_py;
use super::{bigint_to_py, event_to_py, exception_to_py, vm_to_py};
use crate::block_executor::{BlockExecutor, BlockPolicy, PreparedTx, TxOutcome};
use crate::block_state_python::PyBlockState;
use crate::chi_minimums::ChiMinimums;
use crate::lmdb_python::{LmdbStorageError, PyLmdbEnvironment};
use crate::receipt_wire::encode_receipt;
use crate::state_view::StateView;
use crate::transaction_inputs::{prepared_cached_tx, prepared_transition, prepared_tx, BlockMeta};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple};
use std::time::Instant;
use xian_fastpath_core::compact_account::charged_bytes;

/// Values the executor moves across `Python::detach`.
///
/// SAFETY: `detach` runs its closure on the calling thread and returns
/// before the GIL is taken again, so nothing in here is ever touched by two
/// threads; the wrapper only satisfies the `Send` bound.
pub(super) struct Unshared<T>(pub(super) T);
unsafe impl<T> Send for Unshared<T> {}

impl<T> Unshared<T> {
    /// Moves the whole wrapper into a closure (a field access would capture
    /// only the field).
    pub(super) fn into_inner(self) -> T {
        self.0
    }
}

/// A block's transactions for the Rust executor, over the node's LMDB
/// environment and block overlay.
#[pyclass(name = "BlockExecutor", module = "xian_vm_core", unsendable)]
pub(super) struct PyBlockExecutor {
    executor: BlockExecutor,
    block_meta: BlockMeta,
    txs: Vec<PreparedTx>,
    #[cfg(unix)]
    worker: Option<crate::payment_worker::Program>,
}

/// `items` converted one by one into a Python list.
fn list_to_py<T>(
    py: Python<'_>,
    items: &[T],
    convert: impl Fn(&T) -> PyResult<Py<PyAny>>,
) -> PyResult<Py<PyAny>> {
    let list = PyList::empty(py);
    for item in items {
        list.append(convert(item)?)?;
    }
    Ok(list.into_any().unbind())
}

fn outcome_to_py(py: Python<'_>, outcome: &TxOutcome) -> PyResult<Py<PyAny>> {
    let writes = list_to_py(py, &outcome.writes, |(key, value)| {
        Ok((key, vm_to_py(py, value)?)
            .into_pyobject(py)?
            .into_any()
            .unbind())
    })?;
    let events = list_to_py(py, &outcome.events, |event| {
        Ok(event_to_py(py, event)?.into_any().unbind())
    })?;
    let fields: Vec<Py<PyAny>> = vec![
        outcome.status.into_pyobject(py)?.into_any().unbind(),
        vm_to_py(py, &outcome.result)?,
        exception_to_py(py, outcome.exception.as_ref())?,
        writes,
        events,
        bigint_to_py(py, &outcome.chi_used)?,
        optional_to_py(py, outcome.rewards.as_ref(), |rewards| {
            rewards_to_py(py, rewards)
        })?,
        optional_to_py(py, outcome.chi_rate.as_ref(), |rate| bigint_to_py(py, rate))?,
        outcome.output_writes.into_pyobject(py)?.into_any().unbind(),
    ];
    Ok(PyTuple::new(py, fields)?.into_any().unbind())
}

fn outcomes_to_py(py: Python<'_>, outcomes: &[TxOutcome]) -> PyResult<Vec<Py<PyAny>>> {
    outcomes
        .iter()
        .map(|outcome| outcome_to_py(py, outcome))
        .collect()
}

/// `value` converted, or `None`.
fn optional_to_py<T>(
    py: Python<'_>,
    value: Option<&T>,
    convert: impl Fn(&T) -> PyResult<Py<PyAny>>,
) -> PyResult<Py<PyAny>> {
    value.map_or_else(|| Ok(py.None()), convert)
}

type PythonReceipt = (Py<PyBytes>, Py<PyAny>);
type ReceiptRun = (Vec<PythonReceipt>, u128, u128, u128);

struct NativeReceipt {
    hash: String,
    outcome: TxOutcome,
    wire: Option<Vec<u8>>,
}

impl NativeReceipt {
    fn new(hash: String, mut outcome: TxOutcome, include_details: bool) -> PyResult<Self> {
        let wire = (outcome.status == 0)
            .then(|| encode_receipt(&hash, &outcome, None))
            .transpose()
            .map_err(receipt_error)?;
        // Compact ABCI receipts use the success result and rewards only in
        // the wire bytes. Drop each payload as soon as it is encoded instead
        // of retaining both copies for the block. Failures still need Python.
        if wire.is_some() && !include_details {
            outcome.result = crate::VmValue::None;
            outcome.exception = None;
            outcome.rewards = None;
        }
        Ok(Self {
            hash,
            outcome,
            wire,
        })
    }

    fn into_python(
        self,
        py: Python<'_>,
        failure_text: &Bound<'_, PyAny>,
    ) -> PyResult<PythonReceipt> {
        let fields = outcome_to_py(py, &self.outcome)?;
        let wire = match self.wire {
            Some(wire) => wire,
            None => {
                // Preserve the host's human-readable failure representation.
                let tuple = fields.bind(py).cast::<PyTuple>()?;
                let text: Option<String> = failure_text
                    .call1((self.outcome.status, tuple.get_item(1)?, tuple.get_item(2)?))?
                    .extract()?;
                encode_receipt(&self.hash, &self.outcome, text.as_deref()).map_err(receipt_error)?
            }
        };
        Ok((PyBytes::new(py, &wire).unbind(), fields))
    }
}

fn receipt_error(error: crate::VmExecutionError) -> PyErr {
    super::VmRuntimeExecutionError::new_err(error.to_string())
}

fn elapsed_ns(start: Option<Instant>) -> u128 {
    start.map_or(0, |start| start.elapsed().as_nanos())
}

fn ordinary_input(
    raw: &[u8],
    meta: &BlockMeta,
    cache: Option<&Bound<'_, TransactionAdmissionCache>>,
) -> PyResult<PreparedTx> {
    // Admission may be using the same cache on the event loop. Never wait for
    // it, affect eviction order, or hold a borrow across execution.
    let cache = cache.and_then(|cache| cache.try_borrow().ok());
    match cache.as_ref().and_then(|cache| cache.peek_document(raw)) {
        Some(document) => prepared_cached_tx(raw, document, meta),
        None => prepared_tx(raw, meta),
    }
    .ok_or_else(|| PyValueError::new_err("not an admitted transaction"))
}

fn transition_input(raw: &[u8], meta: &BlockMeta, chi: u64) -> PyResult<PreparedTx> {
    prepared_transition(raw, meta, chi)
        .ok_or_else(|| PyValueError::new_err("not an authorized account transition"))
}

fn is_transition(tx: &Bound<'_, PyAny>) -> PyResult<bool> {
    if !tx
        .get_item("payload")?
        .get_item("contract")?
        .eq("_accounts")?
    {
        return Ok(false);
    }
    tx.get_item("metadata")?
        .call_method1("get", ("tx_format",))?
        .eq(xian_fastpath_core::ACCOUNT_TX_FORMAT)
}

#[pymethods]
impl PyBlockExecutor {
    #[new]
    #[pyo3(signature = (
        environment,
        overlay,
        *,
        meter_execution,
        charge_fees,
        distribute_fee_rewards,
        protected_keys,
        block_meta,
        protocol,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        environment: PyRef<'_, PyLmdbEnvironment>,
        overlay: PyRef<'_, PyBlockState>,
        meter_execution: bool,
        charge_fees: bool,
        distribute_fee_rewards: bool,
        protected_keys: Vec<String>,
        block_meta: &Bound<'_, PyDict>,
        protocol: u32,
    ) -> PyResult<Self> {
        let view = StateView::new(environment.store(), overlay.shared());
        let policy = BlockPolicy {
            meter_execution,
            charge_fees,
            distribute_fee_rewards,
            protected_keys,
            rules: &super::protocols_python::supported(protocol)?.rules,
        };
        Ok(Self {
            executor: BlockExecutor::new(view, policy),
            block_meta: block_meta_from_py(block_meta)?,
            txs: Vec::new(),
            #[cfg(unix)]
            worker: worker_paths(block_meta.py()),
        })
    }

    /// Add an admitted transaction by its wire bytes; Rust reads its call,
    /// arguments and context (`transaction_inputs`). Bytes admission would
    /// refuse raise `ValueError`.
    #[pyo3(signature=(raw, *, minimum_chi=0))]
    fn add(&mut self, raw: &[u8], minimum_chi: u64) -> PyResult<()> {
        let tx = ordinary_input(raw, &self.block_meta, None)?;
        self.txs.push(
            tx.with_minimum(minimum_chi)
                .map_err(PyValueError::new_err)?,
        );
        Ok(())
    }

    /// Queue a lifecycle change only after ABCI has authenticated this exact wire
    /// document, its current record, proofs and fee policy.
    #[pyo3(signature=(raw, transition_chi, *, minimum_chi=0))]
    fn add_account_transition(
        &mut self,
        raw: &[u8],
        transition_chi: u64,
        minimum_chi: u64,
    ) -> PyResult<()> {
        let tx = transition_input(raw, &self.block_meta, transition_chi)?;
        self.txs.push(
            tx.with_minimum(minimum_chi)
                .map_err(PyValueError::new_err)?,
        );
        Ok(())
    }

    /// Queue the already authenticated (document, wire) pairs atomically.
    /// Read live transition cost once if needed. No cache hit authorizes a
    /// transition or bypasses validation of its authenticated wire.
    #[pyo3(signature=(admitted, *, transition_chi, minimums=None, admission_cache=None))]
    fn add_batch(
        &mut self,
        admitted: &Bound<'_, PyAny>,
        transition_chi: &Bound<'_, PyAny>,
        minimums: Option<(u64, u64)>,
        admission_cache: Option<&Bound<'_, TransactionAdmissionCache>>,
    ) -> PyResult<()> {
        let minimums = minimums
            .map(|(floor, per_chi)| ChiMinimums::new(floor, per_chi))
            .transpose()
            .map_err(PyValueError::new_err)?;
        let mut batch = Vec::new();
        let mut cost = None;
        for pair in admitted.try_iter()? {
            let pair = pair?;
            let (document, raw): (Bound<'_, PyDict>, &[u8]) = pair.extract()?;
            let tx =
                self.batch_input(&document, raw, transition_chi, &mut cost, admission_cache)?;
            let minimum = minimums.map_or(0, |minimums| minimums.required(charged_bytes(raw)));
            batch.push(tx.with_minimum(minimum).map_err(PyValueError::new_err)?);
        }
        self.txs.extend(batch);
        Ok(())
    }

    fn __len__(&self) -> usize {
        self.txs.len()
    }

    /// Execute and stage every transaction with the GIL released. Returns
    /// one `(status, result, exception, writes, events, chi_used, rewards,
    /// chi_rate, output_writes)` per transaction (the last two feed the
    /// per-transaction log records). A host fault raises
    /// `LmdbStorageError`: the node halts.
    fn run(&self, py: Python<'_>) -> PyResult<Vec<Py<PyAny>>> {
        let (outcomes, _) = self.execute_detached::<false>(py)?;
        outcomes_to_py(py, &outcomes)
    }

    /// The outcomes from `run` plus the execution and conversion durations
    /// in nanoseconds. Execution is timed inside the detached region.
    fn run_profiled(&self, py: Python<'_>) -> PyResult<(Vec<Py<PyAny>>, u128, u128)> {
        let (outcomes, execution_ns) = self.execute_detached::<true>(py)?;
        let start = Instant::now();
        let converted = outcomes_to_py(py, &outcomes)?;
        Ok((converted, execution_ns, start.elapsed().as_nanos()))
    }

    /// Encode receipt bytes alongside the projection needed by ABCI.
    fn run_receipts(
        &self,
        py: Python<'_>,
        hashes: Vec<String>,
        include_details: bool,
        failure_text: &Bound<'_, PyAny>,
    ) -> PyResult<Vec<PythonReceipt>> {
        self.receipt_run::<false>(py, hashes, include_details, failure_text)
            .map(|(receipts, _, _, _)| receipts)
    }

    /// Return the receipts and timings for execution, detached success
    /// encoding, and projection (including Python-assisted failures).
    fn run_receipts_profiled(
        &self,
        py: Python<'_>,
        hashes: Vec<String>,
        include_details: bool,
        failure_text: &Bound<'_, PyAny>,
    ) -> PyResult<ReceiptRun> {
        self.receipt_run::<true>(py, hashes, include_details, failure_text)
    }
}

#[cfg(unix)]
fn worker_paths(py: Python<'_>) -> Option<crate::payment_worker::Program> {
    if !crate::payment_worker::enabled(std::env::var_os("XIAN_MATRICT_VERIFY_PROCESSES").as_deref())
    {
        return None;
    }
    let path = |module: &str, key: &str| {
        py.import(module)
            .ok()?
            .getattr(key)
            .ok()?
            .extract::<String>()
            .ok()
    };
    Some(crate::payment_worker::Program::Python(
        path("sys", "executable")?,
        path("xian_vm_core._native", "__file__")?,
    ))
}

impl PyBlockExecutor {
    fn batch_input(
        &self,
        document: &Bound<'_, PyDict>,
        raw: &[u8],
        transition_chi: &Bound<'_, PyAny>,
        cost: &mut Option<u64>,
        cache: Option<&Bound<'_, TransactionAdmissionCache>>,
    ) -> PyResult<PreparedTx> {
        if raw.starts_with(b"XPF1") || raw.starts_with(b"XPF2") {
            return crate::block_executor::private_fee::prepare(raw, &self.block_meta)
                .ok_or_else(|| PyValueError::new_err("invalid private fee frame"));
        }
        if !is_transition(document)? {
            return ordinary_input(raw, &self.block_meta, cache);
        }
        let chi = match *cost {
            Some(chi) => chi,
            None => *cost.insert(transition_chi.call0()?.extract()?),
        };
        transition_input(raw, &self.block_meta, chi)
    }

    fn execute<const PROFILE: bool>(&self) -> PyResult<(Vec<TxOutcome>, u128)> {
        let start = PROFILE.then(Instant::now);
        self.executor.begin_run();
        let outcomes = self
            .txs
            .iter()
            .enumerate()
            .map(|(_index, tx)| {
                #[cfg(unix)]
                if let Some(paths) = &self.worker {
                    return self.executor.notes.with_next(
                        paths,
                        tx,
                        self.txs.get(_index + 1),
                        || self.executor.execute(tx),
                    );
                }
                self.executor.execute(tx)
            })
            .collect::<Result<_, _>>()
            .map_err(|fault| {
                let crate::settlement::Stop::Fault(fault) = fault;
                LmdbStorageError::new_err(fault)
            })?;
        Ok((outcomes, elapsed_ns(start)))
    }

    fn execute_detached<const PROFILE: bool>(
        &self,
        py: Python<'_>,
    ) -> PyResult<(Vec<TxOutcome>, u128)> {
        let work = Unshared(self);
        py.detach(move || Unshared(work.into_inner().execute::<PROFILE>()))
            .into_inner()
    }

    fn receipt_run<const PROFILE: bool>(
        &self,
        py: Python<'_>,
        hashes: Vec<String>,
        include_details: bool,
        failure_text: &Bound<'_, PyAny>,
    ) -> PyResult<ReceiptRun> {
        if hashes.len() != self.txs.len() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "one receipt hash is required per transaction",
            ));
        }
        let work = Unshared(self);
        let (receipts, execution_ns, encoding_ns) = py.detach(move || {
            let (outcomes, execution_ns) = work.into_inner().execute::<PROFILE>()?;
            let start = PROFILE.then(Instant::now);
            let receipts = hashes
                .into_iter()
                .zip(outcomes)
                .map(|(hash, outcome)| NativeReceipt::new(hash, outcome, include_details))
                .collect::<PyResult<Vec<_>>>()?;
            Ok::<_, PyErr>((Unshared(receipts), execution_ns, elapsed_ns(start)))
        })?;
        let start = PROFILE.then(Instant::now);
        let projected = receipts
            .into_inner()
            .into_iter()
            .map(|receipt| receipt.into_python(py, failure_text))
            .collect::<PyResult<Vec<_>>>()?;
        Ok((projected, execution_ns, encoding_ns, elapsed_ns(start)))
    }
}

/// Public display data only. This never approves a spend.
#[pyfunction]
fn private_fee_description(raw: &[u8]) -> PyResult<(u64, &'static str)> {
    let frame = xian_matrict::PrivateFee::decode(raw)
        .map_err(|_| PyValueError::new_err("invalid private fee frame"))?;
    Ok((frame.chi(), frame.operation()))
}

#[pyfunction]
fn private_fee_admission(
    raw: &[u8],
    chain: &str,
    store: PyRef<'_, PyLmdbEnvironment>,
    overlay: PyRef<'_, PyBlockState>,
) -> PyResult<(u64, String, Vec<String>)> {
    use crate::block_executor::private_fee::{Plan, Refusal};
    let view = StateView::new(store.store(), overlay.shared());
    match Plan::check(&view, chain, raw) {
        Ok(plan) => Ok((plan.chi, plan.action.into(), plan.claims)),
        Err(Refusal::Invalid) => Err(PyValueError::new_err(
            "invalid or unavailable private fee spend",
        )),
        Err(Refusal::Storage(crate::settlement::Stop::Fault(reason))) => {
            Err(LmdbStorageError::new_err(reason))
        }
    }
}

pub(super) fn register(module: &Bound<'_, pyo3::types::PyModule>) -> PyResult<()> {
    #[cfg(unix)]
    module.add_function(wrap_pyfunction!(
        crate::payment_worker::_payment_worker,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(private_fee_admission, module)?)?;
    module.add_function(wrap_pyfunction!(private_fee_description, module)?)?;
    module.add_class::<PyBlockExecutor>()?;
    Ok(())
}
