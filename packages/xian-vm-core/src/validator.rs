//! Native host interface for the block engine. Enable the `validator`
//! feature to use the same execution and storage code as the Python bindings.
//!
//! The host owns chain policy and block ordering. Static admission and
//! structural account decoding do not authorize execution. Check authority,
//! nonce and fee requirements against the correct parent before preparing a
//! transaction. In particular, only use `prepared_cached_tx` with the admitted
//! document for those exact bytes. Only call `prepared_transition` after
//! authenticating the lifecycle operation and all required possession proofs
//! for the current registry policy with `verify_account_proof`.

pub use crate::account_policy::{
    allows_classical, opening_record, policy_version, record_key, POLICY_KEY,
};
pub use crate::block_executor::{event_value, BlockExecutor, BlockPolicy, TxOutcome};
pub use crate::block_state::{BlockState, BlockStateError, Stored};
pub use crate::chi_minimums::{ChiMinimums, CHI_MINIMUMS_KEY};
pub use crate::committed_store::CommittedStore;
pub use crate::live_admission::{
    check as check_live, check_chi, check_reservation, nonce_key, validate_nonce,
};
pub use crate::proposal_order::{Gap, ProposalOrder};
pub use crate::receipt_wire::{bytes_repr, encode_receipt, value as write_abci_json};
pub use crate::rendering::escape_character;
pub use crate::settlement::Stop;
pub use crate::signature_components::{verify_account_proof, AccountRole};
pub use crate::state_root_storage::{storage_state_root, HashedKeys, StagedRoot, StorageRootError};
pub use crate::state_view::StateView;
pub use crate::stored_value::{decode_stored_value, wire::parse_wire_json};
pub use crate::stored_value_encoder::{encode_stored_value, write_json};
pub use crate::transaction_admission::{
    account_candidate, admit_transaction, admit_transaction_with_chi_limit, compact_candidate,
};
pub use crate::transaction_inputs::{
    ascii_json_size, call_kwargs, prepared_cached_tx, prepared_transition, prepared_tx, BlockMeta,
    ExternalCall as QueryCall, PreparedTx,
};
pub use crate::tx_rewards::{valid_chi_rate, TxRewards, CHI_RATE_KEY};

#[cfg(unix)]
pub use crate::payment_worker::{enable_payment_worker, run_payment_worker};

#[cfg(unix)]
impl BlockExecutor {
    /// Settle only this transaction. A successful preview of its immediate
    /// successor is usable only after ordered resolution of its exact inputs.
    pub fn execute_with_next(
        &self,
        tx: &PreparedTx,
        next: Option<&PreparedTx>,
    ) -> Result<TxOutcome, Stop> {
        match crate::payment_worker::NATIVE.get() {
            Some(program) => self.notes.with_next(program, tx, next, || self.execute(tx)),
            None => self.execute(tx),
        }
    }
}

mod query;
pub use query::Estimate;

/// Admission checks for a standalone fee frame. The queue key only
/// identifies a public serial. It conveys no authority over an account.
pub struct PrivateAdmission {
    pub chi: u64,
    pub operation: &'static str,
    pub claims: Vec<String>,
}

pub fn private_fee_admission(
    view: &StateView,
    chain: &str,
    raw: &[u8],
) -> Result<Option<PrivateAdmission>, Stop> {
    use crate::block_executor::private_fee::{Plan, Refusal};
    match Plan::check(view, chain, raw) {
        Ok(plan) => Ok(Some(PrivateAdmission {
            chi: plan.chi,
            operation: plan.action,
            claims: plan.claims,
        })),
        Err(Refusal::Invalid) => Ok(None),
        Err(Refusal::Storage(stop)) => Err(stop),
    }
}

/// Parse the frame for ordered execution. Execution checks the full proof
/// and current ledger again regardless of what admission returned.
pub fn prepared_private_fee(raw: &[u8], meta: &BlockMeta) -> Option<PreparedTx> {
    crate::block_executor::private_fee::prepare(raw, meta)
}

/// Evaluate a stored flag with the same truth rules as VM execution.
pub fn is_truthy(value: &crate::VmValue) -> bool {
    value.truthy()
}

/// Price a paid simulation at the committed chi rate with settlement precision.
/// The host chooses whether the chain charges fees.
pub fn execution_fee(chi: u64, rate: &num_bigint::BigInt) -> Option<crate::VmDecimal> {
    if rate.sign() != num_bigint::Sign::Plus {
        return None;
    }
    crate::settlement::chi_to_tokens(&chi.into(), rate).ok()
}

#[cfg(test)]
mod tests {
    use super::execution_fee;

    #[test]
    fn estimate_uses_settlement_precision_and_rejects_bad_rates() {
        assert_eq!(
            execution_fee(2, &3.into()).unwrap().to_string(),
            "0.666666666666666666666666666666"
        );
        assert_eq!(execution_fee(10, &5.into()).unwrap().to_string(), "2");
        assert!(execution_fee(10, &0.into()).is_none());
        assert!(execution_fee(10, &(-1).into()).is_none());
    }
}
