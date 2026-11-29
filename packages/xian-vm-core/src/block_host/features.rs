//! Archived IR naming a removed BN254 host dependency is never executable.
use super::{charges::host_runtime_error, BlockHost};
use crate::VmExecutionError;

pub(crate) fn zk_retired(contract: &str) -> String {
    format!("contract '{contract}' requires retired BN254 host operations and its pinned historical release")
}

impl BlockHost<'_> {
    pub(super) fn require_zk(&self, contract: &str) -> Result<(), VmExecutionError> {
        Err(host_runtime_error(zk_retired(contract)))
    }
}
