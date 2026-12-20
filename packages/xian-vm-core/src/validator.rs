//! Native host interface for the block engine. Enable the `validator`
//! feature to use the same execution and storage code as the Python bindings.
//!
//! The host owns chain policy and block ordering. Static admission and
//! structural account decoding do not authorize execution. Check authority,
//! nonce and fee requirements against the correct parent before preparing a
//! transaction. In particular, only use `prepared_cached_tx` with the admitted
//! document for those exact bytes.

pub use crate::account_policy::{allows_classical, record_key, POLICY_KEY};
pub use crate::block_executor::{BlockExecutor, BlockPolicy, TxOutcome};
pub use crate::block_state::{BlockState, BlockStateError, Stored};
pub use crate::committed_store::CommittedStore;
pub use crate::live_admission::{check as check_live, check_chi, nonce_key, validate_nonce};
pub use crate::receipt_wire::{bytes_repr, encode_receipt};
pub use crate::rendering::escape_character;
pub use crate::settlement::Stop;
pub use crate::state_root_storage::{storage_state_root, HashedKeys, StagedRoot, StorageRootError};
pub use crate::state_view::StateView;
pub use crate::stored_value::decode_stored_value;
pub use crate::stored_value_encoder::{encode_stored_value, write_json};
pub use crate::transaction_admission::{
    account_candidate, admit_transaction, admit_transaction_with_chi_limit, compact_candidate,
};
pub use crate::transaction_inputs::{prepared_cached_tx, prepared_tx, BlockMeta, PreparedTx};
pub use crate::tx_rewards::TxRewards;
