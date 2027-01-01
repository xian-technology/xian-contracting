//! Python access to one transaction run by the block executor's rules.
//!
//! The simulator, contract-view queries, genesis contract deploys and the
//! local `ContractingClient` run a single call with exactly the code a block
//! runs (`BlockExecutor::execute`), over an LMDB environment and a block
//! overlay. A caller that must not keep the effects passes a fork
//! (`BlockState.snapshot()`) and drops it; one that keeps them passes its own
//! overlay, where the writes are staged as a block stages them.
use super::block_executor_python::Unshared;
use super::{bigint_to_py, context_from_py, event_to_py, exception_to_py, py_to_vm, vm_to_py};
use crate::block_executor::{BlockExecutor, BlockPolicy, FeeMode, PreparedTx, TxOutcome};
use crate::block_state_python::PyBlockState;
use crate::lmdb_python::{committed_store_from_py, LmdbStorageError};
use crate::panic_guard::catching;
use crate::settlement::Stop;
use crate::state_view::StateView;
use crate::{VmExecutionError, VmValue};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use pyo3::IntoPyObjectExt;

/// The call's keyword arguments as the VM receives them (the caller
/// coerced them as `coerce_call_kwargs` does).
fn kwargs_from_py(kwargs: &Bound<'_, PyDict>) -> Result<Vec<(String, VmValue)>, VmExecutionError> {
    kwargs
        .iter()
        .map(|(key, value)| {
            let key = key
                .extract::<String>()
                .map_err(|error| VmExecutionError::new(error.to_string()))?;
            Ok((key, py_to_vm(value)?))
        })
        .collect()
}

/// The transaction, or `None` for inputs the VM does not take.
#[allow(clippy::too_many_arguments)]
fn prepared(
    sender: String,
    contract: String,
    function: String,
    kwargs: &Bound<'_, PyDict>,
    context: &Bound<'_, PyDict>,
    chi_budget: &Bound<'_, PyAny>,
    size_bytes: usize,
) -> Option<PreparedTx> {
    let VmValue::Int(chi_budget) = py_to_vm(chi_budget.clone()).ok()? else {
        return None;
    };
    Some(PreparedTx {
        transition_chi: None,
        opening: None,
        private_frame: None,
        kwargs: kwargs_from_py(kwargs).ok()?,
        context: context_from_py(context.as_any()).ok()?,
        sender,
        contract,
        function,
        minimum_chi: 0,
        chi_budget,
        size_bytes,
    })
}

fn writes_to_py<'py>(py: Python<'py>, outcome: &TxOutcome) -> PyResult<Bound<'py, PyList>> {
    let writes = PyList::empty(py);
    for (key, value) in &outcome.writes {
        writes.append((key, vm_to_py(py, value)?))?;
    }
    Ok(writes)
}

fn events_to_py<'py>(py: Python<'py>, outcome: &TxOutcome) -> PyResult<Bound<'py, PyList>> {
    let events = PyList::empty(py);
    for event in &outcome.events {
        events.append(event_to_py(py, event)?)?;
    }
    Ok(events)
}

fn costs_to_py<'py>(py: Python<'py>, outcome: &TxOutcome) -> PyResult<Bound<'py, PyDict>> {
    let costs = PyDict::new(py);
    for (contract, cost) in &outcome.contract_costs {
        costs.set_item(contract, bigint_to_py(py, cost)?)?;
    }
    Ok(costs)
}

fn outcome_to_py(py: Python<'_>, outcome: &TxOutcome) -> PyResult<Py<PyAny>> {
    let entries: [(&str, PyResult<Py<PyAny>>); 8] = [
        ("status", outcome.status.into_py_any(py)),
        ("result", vm_to_py(py, &outcome.result)),
        ("exception", exception_to_py(py, outcome.exception.as_ref())),
        (
            "writes",
            writes_to_py(py, outcome).map(|items| items.into_any().unbind()),
        ),
        (
            "events",
            events_to_py(py, outcome).map(|items| items.into_any().unbind()),
        ),
        ("chi_used", bigint_to_py(py, &outcome.chi_used)),
        (
            "contract_costs",
            costs_to_py(py, outcome).map(|costs| costs.into_any().unbind()),
        ),
        ("unprepared", outcome.unprepared.into_py_any(py)),
    ];
    let dict = PyDict::new(py);
    for (key, value) in entries {
        dict.set_item(key, value?)?;
    }
    Ok(dict.into_any().unbind())
}

const NOT_AN_ESTIMATE_SUPPLY: &str = "an estimate's chi_supplied must be an integer";

/// How the call's fee is settled: a dry run (`FeeMode::Estimated`) when it
/// names the chi its transaction will supply, `None` when that is no int.
fn fee_mode(estimate_chi_supplied: Option<&Bound<'_, PyAny>>) -> Option<FeeMode> {
    match estimate_chi_supplied.map(|supplied| py_to_vm(supplied.clone())) {
        None => Some(FeeMode::Reserved),
        Some(Ok(VmValue::Int(supplied))) => Some(FeeMode::Estimated { supplied }),
        Some(_) => None,
    }
}

/// Run one call by the block executor's rules over `environment` and
/// `overlay` with the GIL released, staging its writes into `overlay`.
///
/// `context` is the call's VM context dictionary (the owner is read from
/// state); `estimate_chi_supplied` (the chi the transaction will supply)
/// makes the call a dry run (`FeeMode::Estimated`).
/// Returns `(outcome, None)` with the outcome as a dictionary (`status`,
/// `result`, `exception`, `writes` in receipt order, `events`, `chi_used`,
/// `contract_costs`, `unprepared`), or `(None, reason)` for inputs the VM
/// does not take (nothing is staged then). A storage fault raises
/// `LmdbStorageError`; a panic raises `RuntimeError`.
#[pyfunction]
#[pyo3(signature = (
    environment,
    overlay,
    *,
    sender,
    contract,
    function,
    kwargs,
    context,
    chi_budget,
    transaction_size_bytes,
    meter_execution,
    charge_fees,
    protected_keys,
    protocol,
    estimate_chi_supplied = None,
    minimum_chi = 0,
))]
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_tx(
    py: Python<'_>,
    environment: &Bound<'_, PyAny>,
    overlay: PyRef<'_, PyBlockState>,
    sender: String,
    contract: String,
    function: String,
    kwargs: &Bound<'_, PyDict>,
    context: &Bound<'_, PyDict>,
    chi_budget: &Bound<'_, PyAny>,
    transaction_size_bytes: usize,
    meter_execution: bool,
    charge_fees: bool,
    protected_keys: Vec<String>,
    protocol: u32,
    estimate_chi_supplied: Option<&Bound<'_, PyAny>>,
    minimum_chi: u64,
) -> PyResult<(Option<Py<PyAny>>, Option<String>)> {
    let rules = &super::protocols_python::supported(protocol)?.rules;
    let store = committed_store_from_py(environment)?;
    let Some(tx) = prepared(
        sender,
        contract,
        function,
        kwargs,
        context,
        chi_budget,
        transaction_size_bytes,
    ) else {
        return Ok((None, Some("call inputs the VM does not take".to_owned())));
    };
    let tx = tx
        .with_minimum(minimum_chi)
        .map_err(pyo3::exceptions::PyValueError::new_err)?;
    let policy = BlockPolicy {
        meter_execution,
        charge_fees,
        distribute_fee_rewards: false,
        protected_keys,
        rules,
    };
    let Some(fee_mode) = fee_mode(estimate_chi_supplied) else {
        return Ok((None, Some(NOT_AN_ESTIMATE_SUPPLY.to_owned())));
    };
    let view = StateView::new(store, overlay.shared());
    let executor = BlockExecutor::settling(view, policy, fee_mode);
    let work = Unshared((&executor, &tx));
    let run = py
        .detach(move || {
            let (executor, tx) = work.into_inner();
            // A run must never take the node down, a simulation above all.
            Unshared(catching(|| executor.execute(tx)))
        })
        .into_inner();
    match run {
        Err(panic) => Err(PyRuntimeError::new_err(format!(
            "the transaction executor panicked: {panic}"
        ))),
        Ok(Err(Stop::Fault(fault))) => Err(LmdbStorageError::new_err(fault)),
        Ok(Ok(outcome)) => Ok((Some(outcome_to_py(py, &outcome)?), None)),
    }
}

pub(super) fn register(module: &Bound<'_, pyo3::types::PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(execute_tx, module)?)
}
