//! The hybrid account proof: the one transcript, frame check and verifier
//! of the account protocol (xian-meta/docs/ACCOUNT_REGISTRY_PROTOCOL.md).
//! The node (Python and native admission) and the VM (contract proofs) both
//! call `verify_account_proof`; signers build the same transcript.
use libcrux_ml_dsa::ml_dsa_65::{verify, MLDSA65Signature, MLDSA65VerificationKey};
use xian_fastpath_core::compact_account::{FRAME_BYTES, FRAME_TAG};

/// Pure ML-DSA-65 with the empty FIPS 204 context.
pub(crate) fn ml_dsa_65(
    key: &MLDSA65VerificationKey,
    message: &[u8],
    sig: &MLDSA65Signature,
) -> bool {
    verify(key, message, b"", sig).is_ok()
}

/// Every signing role is its own domain: a proof for one role never
/// verifies for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountRole {
    /// An ordinary transaction by the active pair.
    Transaction,
    /// The first transaction of an account, by the active pair it carries. No
    /// signature is valid both with and without the keys on the wire.
    Opening,
    /// A rotation or recovery authorized by the current recovery pair.
    Authority,
    /// Possession of the proposed active pair.
    NewActive,
    /// Possession of the proposed recovery pair.
    NewRecovery,
    /// A message the active pair signs for one contract
    /// (`crypto.verify_account`, see `contract_proof_payload`).
    ContractProof,
    /// A wallet proposal approval over the 32-byte proposal digest. Only
    /// wallets verify it; no node or VM path accepts this role.
    WalletApproval,
}

impl AccountRole {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "transaction" => Self::Transaction,
            "opening" => Self::Opening,
            "authority" => Self::Authority,
            "new_active" => Self::NewActive,
            "new_recovery" => Self::NewRecovery,
            "contract_proof" => Self::ContractProof,
            "wallet_approval" => Self::WalletApproval,
            _ => return None,
        })
    }

    fn name(self) -> &'static [u8] {
        match self {
            Self::Transaction => b"transaction",
            Self::Opening => b"opening",
            Self::Authority => b"authority",
            Self::NewActive => b"new_active",
            Self::NewRecovery => b"new_recovery",
            Self::ContractProof => b"contract_proof",
            Self::WalletApproval => b"wallet_approval",
        }
    }
}

/// The payload of a contract proof: `u8 contract length | contract | owner
/// handle (32 bytes) | message`. The verifying contract is the one that
/// calls `crypto.verify_account`, so a proof for one contract fails in any other.
pub fn contract_proof_payload(contract: &str, owner: &[u8; 32], message: &[u8]) -> Option<Vec<u8>> {
    let length = u8::try_from(contract.len())
        .ok()
        .filter(|length| *length > 0)?;
    Some([&[length], contract.as_bytes(), owner, message].concat())
}

/// `XIAN-ACCOUNT-TX\0 01 01 | u8 role length | role | u64 epoch | ed25519 key
/// | ML-DSA-65 key | u32 payload length | payload`, integers big-endian.
fn transcript(
    role: AccountRole,
    epoch: u64,
    ed: &[u8; 32],
    pq: &[u8; 1952],
    payload: &[u8],
) -> Option<Vec<u8>> {
    let role = role.name();
    Some(
        [
            b"XIAN-ACCOUNT-TX\0\x01\x01".as_slice(),
            &[u8::try_from(role.len()).ok()?],
            role,
            &epoch.to_be_bytes(),
            ed,
            pq,
            &u32::try_from(payload.len()).ok()?.to_be_bytes(),
            payload,
        ]
        .concat(),
    )
}

/// Verify a hybrid frame `FRAME_TAG | u64 epoch | Ed25519 signature |
/// ML-DSA-65 signature` by the pair `ed`/`pq` at `epoch` for `role` over
/// `payload`. The caller reads the keys and epoch from committed state.
pub fn verify_account_proof(
    ed: &[u8; 32],
    pq: &[u8; 1952],
    epoch: u64,
    role: AccountRole,
    payload: &[u8],
    frame: &[u8],
) -> bool {
    if frame.len() != FRAME_BYTES {
        return false;
    }
    let Some(proofs) = frame
        .strip_prefix(FRAME_TAG)
        .and_then(|rest| rest.strip_prefix(&epoch.to_be_bytes()))
    else {
        return false;
    };
    transcript(role, epoch, ed, pq, payload)
        .is_some_and(|message| components(ed, pq, &message, proofs))
}

/// Both signatures authenticate exactly `message`.
fn components(ed: &[u8; 32], pq: &[u8; 1952], message: &[u8], proofs: &[u8]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    let Some((ed_sig, pq_sig)) = proofs.split_at_checked(64) else {
        return false;
    };
    let (Ok(ed_sig), Ok(pq_sig)) = (Signature::try_from(ed_sig), pq_sig.try_into()) else {
        return false;
    };
    let Ok(ed) = VerifyingKey::from_bytes(ed) else {
        return false;
    };
    ed.verify_strict(message, &ed_sig).is_ok()
        && ml_dsa_65(
            &MLDSA65VerificationKey::new(*pq),
            message,
            &MLDSA65Signature::new(pq_sig),
        )
}
