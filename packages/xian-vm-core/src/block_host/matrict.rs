//! The canonical native XIAN pool may verify against immutable indexed ledger notes.
use super::{charges::host_runtime_error, text, BlockHost};
use crate::{VmExecutionError, VmValue};
use base64::{engine::general_purpose::STANDARD, Engine};
use num_traits::ToPrimitive;
use sha3::{Digest, Sha3_256};

const POOL: &str = "con_native_shielded_pool";
const PK_BYTES: usize = 3584;
const RAW_PER_CHI: u64 = 1000;
const DEPOSIT_CHI: u64 = 4000;
const SPEND_CHI: u64 = 40000;

type Served = Result<VmValue, VmExecutionError>;

pub(super) fn call(
    host: &mut BlockHost<'_>,
    id: &str,
    args: &[VmValue],
    kwargs: &[(String, VmValue)],
) -> Option<Served> {
    if id != "matrict.verify" {
        return None;
    }
    Some(match args {
        [VmValue::String(action), VmValue::String(record)] if kwargs.is_empty() => {
            host.verify_matrict(action, record)
        }
        _ => Err(host_runtime_error(
            "matrict.verify expects an action and a base64 record",
        )),
    })
}

impl BlockHost<'_> {
    // Only the pre-transaction block overlay and committed database are authoritative.
    // A nested call in a transaction cannot manufacture a capability or ring member.
    fn matrict_state(&mut self, key: &str) -> Result<Option<VmValue>, VmExecutionError> {
        self.view
            .get(key)
            .map_err(|error| self.halt(super::fault(error)))
    }

    fn verify_matrict(&mut self, action: &str, record: &str) -> Served {
        if self.matrict_state("__runtime_features.matrict")? != Some(VmValue::Bool(true)) {
            return Err(host_runtime_error("native XIAN pool is disabled"));
        }
        let Some(VmValue::String(pool)) = self.matrict_state("__matrict_pool_id")? else {
            return Err(host_runtime_error("invalid committed private XIAN pool ID"));
        };
        let mut pool_id = [0u8; 32];
        hex::decode_to_slice(&pool, &mut pool_id).map_err(host_runtime_error)?;
        if hex::encode(pool_id) != pool {
            return Err(host_runtime_error("noncanonical pool ID"));
        }

        let chi = match action {
            "deposit" => DEPOSIT_CHI,
            "pay" | "withdraw" => SPEND_CHI,
            _ => return Err(host_runtime_error("unsupported native XIAN pool action")),
        };
        // Reserve the proof cost before parsing, loading notes or invoking the native verifier.
        self.charges.record(chi * RAW_PER_CHI)?;
        let refs = xian_matrict::references(action, record).map_err(host_runtime_error)?;
        let mut ring = Vec::with_capacity(refs.len() * xian_matrict::NOTE_BYTES);
        if !refs.is_empty() {
            let Some(VmValue::Int(count)) = self.matrict_state(&format!("{POOL}.note_count"))?
            else {
                return Err(host_runtime_error("invalid native XIAN ledger count"));
            };
            if !count.to_u64().is_some_and(|count| {
                count <= u64::from(u32::MAX) + 1
                    && refs.iter().all(|index| u64::from(*index) < count)
            }) {
                return Err(host_runtime_error("unknown native XIAN ring member"));
            }
        }
        for index in refs {
            let key = format!("{POOL}.notes:{index}");
            let Some(VmValue::String(note)) = self.matrict_state(&key)? else {
                return Err(host_runtime_error(
                    "unknown committed native XIAN ring member",
                ));
            };
            if note.len() != xian_matrict::NOTE_BYTES.div_ceil(3) * 4 {
                return Err(host_runtime_error("invalid ledger note length"));
            }
            self.charges.record(2 * (note.len() + key.len()) as u64)?;
            let offset = ring.len();
            ring.resize(offset + xian_matrict::NOTE_BYTES, 0);
            if STANDARD
                .decode_slice(note.as_bytes(), &mut ring[offset..])
                .map_err(host_runtime_error)?
                != xian_matrict::NOTE_BYTES
            {
                return Err(host_runtime_error("invalid ledger note"));
            }
        }
        let VmValue::String(chain_id) = &self.tx.context.chain_id else {
            return Err(host_runtime_error("private XIAN pool requires chain ID"));
        };
        let verified = xian_matrict::verify(chain_id, &pool_id, action, record, &ring)
            .map_err(host_runtime_error)?;
        let outputs = verified
            .outputs
            .into_iter()
            .map(|row| {
                let identifier = hex::encode(Sha3_256::digest(&row.note[..PK_BYTES]));
                VmValue::Dict(vec![
                    (text("note"), VmValue::String(STANDARD.encode(row.note))),
                    (
                        text("delivery"),
                        VmValue::String(STANDARD.encode(row.delivery)),
                    ),
                    (text("key_id"), VmValue::String(identifier)),
                ])
            })
            .collect();
        let serials = verified
            .serials
            .into_iter()
            .map(|s| VmValue::String(hex::encode(s)))
            .collect();
        Ok(VmValue::Dict(vec![
            (text("outputs"), VmValue::List(outputs)),
            (text("serials"), VmValue::List(serials)),
            (
                text("amount_atoms"),
                VmValue::Int(verified.amount_atoms.into()),
            ),
            (
                text("withdraw_to"),
                verified
                    .withdraw_to
                    .map(|id| VmValue::String(hex::encode(id)))
                    .unwrap_or(VmValue::None),
            ),
        ]))
    }
}
