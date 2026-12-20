//! Single-call execution for contract views and fee estimates.
use super::{BlockExecutor, BlockMeta, BlockPolicy, QueryCall, StateView, Stop, TxOutcome};
use crate::block_executor::FeeMode;
use crate::panic_guard::catching;

/// One simulation round. The proposed supply determines the fee reservation
/// and envelope size. The simulation budget independently caps VM execution.
#[derive(Clone, Copy, Default)]
pub struct Estimate {
    pub supplied: u64,
    pub budget: u64,
    pub minimum: u64,
    pub size_bytes: usize,
}

impl QueryCall {
    /// Run a view (`None`) or simulation on a fresh fork, returning its
    /// outcome without staging the writes. Use the same committed parent
    /// across all estimation rounds. Pass unmetered, fee-free policy for views.
    pub fn execute(
        &self,
        view: &StateView,
        meta: &BlockMeta,
        mut policy: BlockPolicy,
        estimate: Option<Estimate>,
    ) -> Result<TxOutcome, String> {
        let terms = estimate.unwrap_or_default();
        let tx = self
            .clone()
            .prepare(meta, terms.budget.into(), terms.size_bytes, None)
            .ok_or("invalid query block time")?
            .with_minimum(terms.minimum)?;
        let mode = match estimate {
            Some(round) => FeeMode::Estimated {
                supplied: round.supplied.into(),
            },
            None => FeeMode::Reserved,
        };
        policy.distribute_fee_rewards = false;
        let executor = BlockExecutor::settling(view.fork()?, policy, mode);
        catching(|| executor.execute(&tx))
            .map_err(|panic| format!("the transaction executor panicked: {panic}"))?
            .map_err(|Stop::Fault(fault)| fault)
    }
}
