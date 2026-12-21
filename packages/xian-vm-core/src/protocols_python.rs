//! Python access to the protocol schedule (`protocols.rs`): xian-abci reads
//! and changes `__execution_policy` only through these functions, so the
//! Python node and native-app decide every height alike.
//!
//! A schedule crosses as its stored text (the bytes LMDB holds for the key).
//! Every refusal raises `ValueError` with the reason.
use crate::protocols::{self, Protocol, Schedule, ScheduleError};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

/// `(proposal id, text)` pairs: statuses or refusal reasons.
type ProposalTexts = Vec<(u64, String)>;

fn refused(error: ScheduleError) -> PyErr {
    PyValueError::new_err(error.to_string())
}

fn parsed(schedule: &str) -> PyResult<Schedule> {
    Schedule::parse(schedule).map_err(refused)
}

/// The protocol `id` when this build implements it.
pub(crate) fn supported(id: u32) -> PyResult<&'static Protocol> {
    protocols::protocol(id)
        .ok_or_else(|| PyValueError::new_err(format!("this build does not support protocol {id}")))
}

/// The stored text of a new chain's schedule: `protocol` from height 1.
#[pyfunction(signature = (
    protocol,
    *,
    min_lead_blocks = protocols::PUBLIC_MIN_LEAD_BLOCKS,
    cancel_cutoff_blocks = protocols::PUBLIC_CANCEL_CUTOFF_BLOCKS,
))]
fn initial_schedule_json(
    protocol: u32,
    min_lead_blocks: u64,
    cancel_cutoff_blocks: u64,
) -> PyResult<String> {
    Schedule::genesis(supported(protocol)?, min_lead_blocks, cancel_cutoff_blocks)
        .map(|schedule| schedule.encode())
        .map_err(refused)
}

/// The components of a protocol this build implements, as JSON text (what
/// a `protocol_upgrade` proposal must carry).
#[pyfunction]
fn protocol_components_json(protocol: u32) -> PyResult<String> {
    Ok(serde_json::to_string(&supported(protocol)?.components).expect("components serialize"))
}

/// What a node of this build with committed height `committed_height` must
/// do (`protocols::Status` as JSON text).
#[pyfunction]
fn schedule_status_json(schedule: &str, committed_height: u64) -> PyResult<String> {
    let status = parsed(schedule)?.status(committed_height);
    Ok(serde_json::to_string(&status).expect("a status serializes"))
}

/// The protocol block `height` runs under, supported or not (indexers).
#[pyfunction]
fn schedule_protocol_at(schedule: &str, height: u64) -> PyResult<u32> {
    Ok(parsed(schedule)?.protocol_at(height))
}

/// The protocol block `height` runs under; `ValueError` with the stop
/// message when this build does not implement it exactly.
#[pyfunction]
fn schedule_protocol_for(schedule: &str, height: u64) -> PyResult<u32> {
    parsed(schedule)?
        .protocol_for(height)
        .map(|protocol| protocol.id)
        .map_err(refused)
}

/// Check a genesis schedule (`Schedule::check_genesis`).
#[pyfunction(signature = (schedule, *, checkpoint = false))]
fn schedule_check_genesis(schedule: &str, checkpoint: bool) -> PyResult<()> {
    parsed(schedule)?.check_genesis(checkpoint).map_err(refused)
}

/// The protocol proposals governance marked in block `height`, applied
/// (`Schedule::apply_governance`): `records` are `(proposal id, record JSON
/// text)`. Returns the schedule's stored text, the `(proposal id, status)`
/// writes in order, and the `(proposal id, reason)` of refused records.
#[pyfunction(signature = (schedule, *, height, records))]
fn schedule_apply_governance(
    schedule: &str,
    height: u64,
    records: Vec<(u64, String)>,
) -> PyResult<(String, ProposalTexts, ProposalTexts)> {
    let records = records
        .into_iter()
        .map(|(id, text)| {
            serde_json::from_str(&text)
                .map(|record| (id, record))
                .map_err(|reason| {
                    PyValueError::new_err(format!("invalid governance record: {reason}"))
                })
        })
        .collect::<PyResult<Vec<_>>>()?;
    let governed = parsed(schedule)?.apply_governance(height, records);
    Ok((
        governed.schedule.encode(),
        governed.statuses,
        governed.refusals,
    ))
}

pub(crate) fn register(module: &Bound<'_, pyo3::types::PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(initial_schedule_json, module)?)?;
    module.add_function(wrap_pyfunction!(protocol_components_json, module)?)?;
    module.add_function(wrap_pyfunction!(schedule_status_json, module)?)?;
    module.add_function(wrap_pyfunction!(schedule_protocol_at, module)?)?;
    module.add_function(wrap_pyfunction!(schedule_protocol_for, module)?)?;
    module.add_function(wrap_pyfunction!(schedule_check_genesis, module)?)?;
    module.add_function(wrap_pyfunction!(schedule_apply_governance, module)?)?;
    Ok(())
}
