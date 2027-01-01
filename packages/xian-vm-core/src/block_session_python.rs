//! One execution session per driver. The host supplies the chain services,
//! request data and asynchronous worker. No worker runs while staging or
//! committing. A session never holds a Python host or a worker across a yield.
use crate::block_state_python::{lock, PyBlockState};
use crate::live_admission::nonce_key;
use crate::lmdb_env::storage_key_error;
use crate::lmdb_python::PyLmdbEnvironment;
use crate::state_view::StateView;
use crate::stored_value_encoder::encode_stored_value;
use crate::VmValue;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyList;
use std::sync::Arc;

type Nonces = Vec<(String, Arc<[u8]>)>;

enum Phase {
    Idle,
    // Any error during a host hook leaves rollback as the only option.
    Transition,
    Executing(Nonces),
    Assembled,
    Staged(Py<PyAny>),
}

impl Phase {
    fn restore(&self, driver: &Bound<'_, PyAny>) -> PyResult<()> {
        match self {
            Self::Staged(writes) => {
                driver.call_method1("attach_pending_state", (writes,))?;
                Ok(())
            }
            // Direct driver commits have no detached overlay.
            Self::Idle => Ok(()),
            _ => Err(out_of_order()),
        }
    }
}

#[pyclass(module = "xian_vm_core")]
pub(super) struct BlockSession {
    driver: Py<PyAny>,
    phase: Phase,
}

fn out_of_order() -> PyErr {
    PyRuntimeError::new_err("block lifecycle operation out of order")
}

// Consume every admitted nonce, including failed executions, in block order.
// Extract first, without holding the VM lock across any Python operations.
fn admitted_nonces(transactions: &Bound<'_, PyList>) -> PyResult<Nonces> {
    let mut writes = Vec::with_capacity(transactions.len());
    for tx in transactions.iter() {
        let payload = tx.get_item("payload")?;
        let sender = payload.get_item("sender")?.extract::<String>()?;
        // A pool queue identity is not a public account. Its serials prevent replay.
        if sender.starts_with("private-fee/") {
            continue;
        }
        let key = nonce_key(&sender);
        if let Some(message) = storage_key_error(&key) {
            return Err(PyValueError::new_err(message));
        }
        let nonce = payload.get_item("nonce")?.extract::<u64>()?;
        let bytes = encode_stored_value(&VmValue::Int(nonce.into()))
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
        writes.push((key, Arc::from(bytes)));
    }
    Ok(writes)
}

/// The block's state: the driver's committed store under its overlay.
fn view(driver: &Bound<'_, PyAny>) -> PyResult<StateView> {
    let (store, overlay): (PyRef<'_, PyLmdbEnvironment>, PyRef<'_, PyBlockState>) =
        driver.call_method0("committed_storage")?.extract()?;
    Ok(StateView::new(store.store(), overlay.shared()))
}

fn stage_nonces(driver: &Bound<'_, PyAny>, writes: &Nonces) -> PyResult<()> {
    let view = view(driver)?;
    let mut state = lock(view.overlay());
    for (key, bytes) in writes {
        state.write(key, Some(Arc::clone(bytes)));
    }
    Ok(())
}

#[pymethods]
impl BlockSession {
    #[new]
    fn new(driver: Py<PyAny>) -> Self {
        Self {
            driver,
            phase: Phase::Idle,
        }
    }

    #[getter]
    fn has_pending(&self) -> bool {
        matches!(self.phase, Phase::Staged(_))
    }

    /// Freeze stake before processing successor clocks or admitting the batch.
    fn begin<'py>(&mut self, host: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        if !matches!(self.phase, Phase::Idle) {
            return Err(out_of_order());
        }
        self.phase = Phase::Transition;
        let view = view(self.driver.bind(host.py()))?;
        view.record_chain(true);
        host.call_method0("evidence")?;
        host.call_method0("checkpoints")?;
        host.call_method0("anchors")?;
        view.record_chain(false);
        let entries = host.call_method0("admit")?;
        // Never consult a worker's mutable transaction dictionaries to decide
        // which nonces to publish after execution.
        let nonces = admitted_nonces(host.getattr("transactions")?.cast()?)?;
        self.phase = Phase::Executing(nonces);
        Ok(entries)
    }

    /// Resume only once the VM worker has completely returned.
    fn receipts<'py>(
        &mut self,
        host: &Bound<'py, PyAny>,
        processed: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let Phase::Executing(writes) = &self.phase else {
            return Err(out_of_order());
        };
        stage_nonces(self.driver.bind(host.py()), writes)?;
        self.phase = Phase::Transition;
        let response = host.call_method1("assemble", (processed,))?;
        self.phase = Phase::Assembled;
        Ok(response)
    }

    fn finalize<'py>(
        &mut self,
        host: &Bound<'py, PyAny>,
        response: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        if !matches!(self.phase, Phase::Assembled) {
            return Err(out_of_order());
        }
        self.phase = Phase::Transition;
        let view = view(self.driver.bind(host.py()))?;
        view.record_chain(true);
        host.call_method0("penalties")?;
        host.call_method0("rebalance")?;
        host.call_method1("prepare", (response,))?;
        if let Some(receipt) = view.take_chain_receipt().map_err(PyRuntimeError::new_err)? {
            host.call_method1("system_receipt", (response, receipt))?;
        }
        let writes = self
            .driver
            .bind(host.py())
            .call_method0("detach_pending_state")?;
        self.phase = Phase::Staged(writes.unbind());
        Ok(response.clone())
    }

    /// Reattach only during the atomic write. The state root remains
    /// reversible until the driver durably stores both the writes and marker.
    fn commit<'py>(
        &mut self,
        root: &Bound<'py, PyAny>,
        marker: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let driver = self.driver.bind(root.py());
        self.phase.restore(driver)?;
        let persisted = marker.call0().and_then(|value| {
            driver.call_method0("commit")?;
            Ok(value)
        });
        if self.has_pending() && persisted.is_err() {
            self.phase = Phase::Staged(driver.call_method0("detach_pending_state")?.unbind());
        }
        let result = persisted?;
        self.phase = Phase::Idle;
        root.call_method0("commit")?;
        Ok(result)
    }

    fn rollback(&mut self, root: &Bound<'_, PyAny>) -> PyResult<()> {
        self.phase = Phase::Idle;
        self.driver.bind(root.py()).call_method0("rollback")?;
        root.call_method0("rollback")?;
        Ok(())
    }
}
