//! Batch admission owns only a single pass. Re-read policy, authority and
//! the committed nonces on every pass, including after a cache hit.
use crate::live_admission::validate_nonce;
use crate::proposal_order::{Gap, ProposalOrder};
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{IntoPyDict, PyBytes, PyDict};
use std::collections::HashMap;

#[derive(FromPyObject)]
struct Batch<'py> {
    decode: Bound<'py, PyAny>,
    cost: Bound<'py, PyAny>,
    validate_total: Bound<'py, PyAny>,
    get_nonce: Bound<'py, PyAny>,
    accept: Bound<'py, PyAny>,
    refusal: Bound<'py, PyAny>,
    chi_limit: Option<u64>,
}

impl Batch<'_> {
    fn invalid(&self, message: String) -> PyErr {
        match self.refusal.call1((message,)) {
            Ok(error) => PyErr::from_value(error),
            Err(error) => error,
        }
    }

    fn charge(&self, tx: &Bound<'_, PyAny>, size: usize) -> PyResult<u64> {
        self.cost.call1((tx, size))?.extract()
    }
}

fn identity(tx: &Bound<'_, PyAny>) -> PyResult<(String, u64)> {
    let payload = tx.get_item("payload")?;
    Ok((
        payload.get_item("sender")?.extract()?,
        payload.get_item("nonce")?.extract()?,
    ))
}

#[derive(Default)]
struct Ordered {
    latest: HashMap<String, u64>,
    chi: u128,
}

impl Ordered {
    // Preserve the decoded document for policy and nonce diagnostics.
    // Decode failures, in contrast, have no trusted transaction to report.
    fn check<'py>(
        &mut self,
        batch: &Batch<'py>,
        raw: &Bound<'py, PyBytes>,
    ) -> (Bound<'py, PyAny>, PyResult<()>) {
        let py = raw.py();
        match batch.decode.call1((raw, py.None())) {
            Ok(tx) => {
                let result = self.include(batch, &tx, raw.as_bytes().len());
                (tx, result)
            }
            Err(error) => (py.None().into_bound(py), Err(error)),
        }
    }

    fn include(&mut self, batch: &Batch<'_>, tx: &Bound<'_, PyAny>, size: usize) -> PyResult<()> {
        // Even a full u64 budget per transaction fits in u128 across a block.
        let total = self.chi + u128::from(batch.charge(tx, size)?);
        batch.validate_total.call1((total,))?;
        self.advance(batch, tx)?;
        batch.accept.call1((tx,))?;
        self.chi = total;
        Ok(())
    }

    fn advance(&mut self, batch: &Batch<'_>, tx: &Bound<'_, PyAny>) -> PyResult<()> {
        let (sender, nonce) = identity(tx)?;
        // A rejected transaction cannot populate this sender's frontier.
        let latest = match self.latest.get(&sender) {
            Some(&nonce) => Some(nonce),
            None => batch.get_nonce.call1((&sender,))?.extract()?,
        };
        validate_nonce(nonce, latest).map_err(|why| batch.invalid(why))?;
        self.latest.insert(sender, nonce);
        Ok(())
    }
}

/// ProcessProposal stops at the first rejection. FinalizeBlock emits a
/// receipt per input and propagates any non-deterministic host failure.
#[pyfunction]
fn admit_batch(
    raws: &Bound<'_, PyAny>,
    batch: Batch<'_>,
    on_error: &Bound<'_, PyAny>,
    on_success: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let py = raws.py();
    let refused = if on_success.is_some() {
        batch.refusal.clone()
    } else {
        py.get_type::<PyException>().into_any()
    };
    let mut order = Ordered::default();
    for raw in raws.try_iter()? {
        let raw = raw?.cast_into::<PyBytes>()?;
        let (tx, result) = order.check(&batch, &raw);
        if !report(result, raw, tx, &refused, on_error, on_success)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn report(
    result: PyResult<()>,
    raw: Bound<'_, PyBytes>,
    tx: Bound<'_, PyAny>,
    refused: &Bound<'_, PyAny>,
    on_error: &Bound<'_, PyAny>,
    on_success: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    match result {
        Err(error) if error.is_instance(raw.py(), refused) => {
            on_error.call1((&raw, tx, error.value(raw.py())))?;
            Ok(on_success.is_some())
        }
        Err(error) => Err(error),
        Ok(()) => {
            if let Some(accept) = on_success {
                accept.call1((raw, tx))?;
            }
            Ok(true)
        }
    }
}

type Raw = Py<PyBytes>;

#[derive(Default)]
struct Packing {
    order: ProposalOrder<Raw>,
    bytes_left: i64,
    chi_left: Option<u64>,
}

impl Packing {
    fn full(&self) -> bool {
        self.bytes_left == 0 || self.chi_left == Some(0)
    }

    fn debit(&mut self, size: usize, cost: u64) {
        self.bytes_left -= size as i64;
        if let Some(budget) = self.chi_left.as_mut() {
            *budget -= cost;
        }
    }

    fn try_include(
        &mut self,
        batch: &Batch<'_>,
        tx: &Bound<'_, PyAny>,
        raw: Bound<'_, PyBytes>,
        compact: bool,
        gap: Gap,
    ) -> PyResult<bool> {
        let result = identity(tx).and_then(|(sender, nonce)| {
            self.order
                .try_include(&sender, nonce, compact, gap, raw.unbind(), |sender| {
                    batch.get_nonce.call1((sender,))?.extract()
                })
        });
        match result {
            Err(e) if e.is_instance(tx.py(), &batch.refusal) => Ok(false),
            result => result,
        }
    }

    fn consider(
        &mut self,
        batch: &Batch<'_>,
        raw: Bound<'_, PyBytes>,
        compact_prefix: &[u8],
        gap: Gap,
    ) -> PyResult<&'static str> {
        let size = raw.as_bytes().len();
        if size as i64 > self.bytes_left {
            return Ok("skipped_over_block_bytes");
        }
        let (tx, cost) = match candidate(batch, &raw, self.chi_left) {
            Ok(Some(pair)) => pair,
            Ok(None) => return Ok("skipped_over_block_chi"),
            Err(e) if e.is_instance_of::<PyException>(raw.py()) => return Ok("skipped_invalid"),
            Err(e) => return Err(e),
        };
        let compact = raw.as_bytes().starts_with(compact_prefix);
        if !self.try_include(batch, &tx, raw, compact, gap)? {
            return Ok("skipped_nonce");
        }
        batch.accept.call1((&tx,))?;
        self.debit(size, cost);
        Ok("included_txs")
    }
}

fn candidate<'py>(
    batch: &Batch<'py>,
    raw: &Bound<'py, PyBytes>,
    remaining: Option<u64>,
) -> PyResult<Option<(Bound<'py, PyAny>, u64)>> {
    let tx = batch.decode.call1((raw, remaining))?;
    if tx.is_none() {
        return Ok(None);
    }
    let cost = batch.charge(&tx, raw.as_bytes().len())?;
    if remaining.is_some_and(|budget| cost > budget) {
        return Ok(None);
    }
    Ok(Some((tx, cost)))
}

/// Fit a batch in priority order, retaining the original immutable bytes.
/// `hold` runs parallel to `raws`: a held candidate may not skip a nonce.
#[pyfunction]
#[pyo3(signature = (raws, batch, byte_limit, compact_prefix, hold=Vec::new()))]
fn select_proposal(
    raws: &Bound<'_, PyAny>,
    batch: Batch<'_>,
    byte_limit: i64,
    compact_prefix: &[u8],
    hold: Vec<bool>,
) -> PyResult<(Vec<Raw>, Py<PyDict>)> {
    // The rejection summary preserves first occurrence order.
    let mut counts = Vec::<(&str, usize)>::new();
    let mut packing = Packing {
        bytes_left: byte_limit,
        chi_left: batch.chi_limit,
        ..Packing::default()
    };
    for (index, raw) in raws.try_iter()?.enumerate() {
        if packing.full() {
            break;
        }
        let gap = match hold.get(index) {
            Some(true) => Gap::Hold,
            _ => Gap::Allow,
        };
        let reason = packing.consider(&batch, raw?.cast_into::<PyBytes>()?, compact_prefix, gap)?;
        if let Some((_, count)) = counts.iter_mut().find(|(key, _)| *key == reason) {
            *count += 1;
        } else {
            counts.push((reason, 1));
        }
    }
    Ok((
        packing.order.finish(),
        counts.into_py_dict(raws.py())?.unbind(),
    ))
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(select_proposal, module)?)?;
    module.add_function(wrap_pyfunction!(admit_batch, module)?)?;
    Ok(())
}
