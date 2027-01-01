//! The canonical native XIAN pool may verify against immutable indexed ledger notes.
use super::{charges::host_runtime_error, text, BlockHost};
use crate::{VmExecutionError, VmValue};
use base64::{engine::general_purpose::STANDARD, Engine};
use num_traits::ToPrimitive;
use sha3::{Digest, Sha3_256};
use std::{cell::RefCell, collections::HashMap, rc::Rc};

const POOL: &str = "con_native_shielded_pool";
const PK_BYTES: usize = 3584;
const RAW_PER_CHI: u64 = 1000;
const DEPOSIT_CHI: u64 = 4000;
const SPEND_CHI: u64 = 40000;

const NOTE_TEXT_LEN: usize = xian_matrict::NOTE_BYTES.div_ceil(3) * 4;
// At most 9.2 MiB of note payloads, even for disjoint rings.
const MAX_NOTES: usize = 512;

#[derive(Default)]
pub(crate) struct NoteCache {
    entries: RefCell<HashMap<u32, CachedNote>>,
    #[cfg(all(unix, any(feature = "python-extension", feature = "validator")))]
    lookahead: RefCell<Lookahead>,
}

// A candidate is only dispatched once a paid verification has reached the
// native host. Speculative reads never settle a transaction or decide errors.
#[cfg(all(unix, any(feature = "python-extension", feature = "validator")))]
#[derive(Default)]
enum Lookahead {
    #[default]
    Idle,
    Next {
        program: crate::payment_worker::Program,
        record: String,
    },
    Checking(crate::payment_worker::Pending),
    Unavailable,
}

#[cfg(all(unix, any(feature = "python-extension", feature = "validator")))]
impl NoteCache {
    pub(crate) fn with_next<T>(
        &self,
        program: &crate::payment_worker::Program,
        current: &crate::transaction_inputs::PreparedTx,
        next: Option<&crate::transaction_inputs::PreparedTx>,
        run: impl FnOnce() -> T,
    ) -> T {
        // Only the immediate successor can use a job. A rejected
        // transaction may never enter the host, so clean up both
        // unstarted candidates and unconsumed jobs at the boundary.
        let was_checking = matches!(*self.lookahead.borrow(), Lookahead::Checking(_));
        if matches!(*self.lookahead.borrow(), Lookahead::Idle)
            && current.contract == POOL
            && current.function == "pay"
        {
            if let Some(record) = next.and_then(Self::candidate) {
                self.lookahead.replace(Lookahead::Next {
                    program: program.clone(),
                    record: record.to_owned(),
                });
            }
        }
        let result = run();
        let stale = match *self.lookahead.borrow() {
            Lookahead::Next { .. } => true,
            Lookahead::Checking(_) => was_checking,
            _ => false,
        };
        if stale {
            self.lookahead.take();
        }
        result
    }

    fn candidate(tx: &crate::transaction_inputs::PreparedTx) -> Option<&str> {
        if tx.contract != POOL || tx.function != "pay" || tx.chi_budget < SPEND_CHI.into() {
            return None;
        }
        match tx.kwargs.as_slice() {
            [(key, VmValue::String(record))] if key == "record" => Some(record),
            _ => None,
        }
    }

    fn preview_ring(&self, view: &super::StateView, record: &str) -> Option<Vec<u8>> {
        let refs = xian_matrict::references("pay", record).ok()?;
        let mut ring = Vec::with_capacity(refs.len() * xian_matrict::NOTE_BYTES);
        for index in refs {
            let key = format!("{POOL}.notes:{index}");
            if let Some(bytes) = self.lookup(index, view, &key).ok()? {
                ring.extend_from_slice(&bytes);
            } else {
                let VmValue::String(note) = view.get(&key).ok()?? else {
                    return None;
                };
                if note.len() != NOTE_TEXT_LEN {
                    return None;
                }
                self.append(index, note, &mut ring).ok()?;
            }
        }
        Some(ring)
    }

    fn overlap(
        &self,
        view: &super::StateView,
        chain: &str,
        pool: &[u8; 32],
        record: &str,
        ring: &[u8],
    ) -> Option<xian_matrict::Verified> {
        use crate::payment_worker::{Payment, Pending};
        match self.lookahead.take() {
            Lookahead::Next { program, record } => {
                let ring = self.preview_ring(view, &record)?;
                let payment = Payment {
                    chain: chain.into(),
                    pool: *pool,
                    record,
                    ring,
                };
                let job = Pending::start(payment, &program);
                self.lookahead.replace(
                    job.map(Lookahead::Checking)
                        .unwrap_or(Lookahead::Unavailable),
                );
            }
            Lookahead::Checking(job) => {
                // An ordinary rejection still takes the local error path. Only a
                // stale job or broken transport disables further previews.
                if let Ok(result) = job.finish(chain, pool, record, ring) {
                    return result;
                }
                self.lookahead.replace(Lookahead::Unavailable);
            }
            state => {
                self.lookahead.replace(state);
            }
        }
        None
    }
}

struct CachedNote {
    stored: String,
    bytes: Rc<[u8]>,
}

impl NoteCache {
    pub(crate) fn clear(&self) {
        self.entries.borrow_mut().clear();
        #[cfg(all(unix, any(feature = "python-extension", feature = "validator")))]
        self.lookahead.take();
    }

    // Compare the entire stored value before skipping JSON and base64 decoding.
    fn lookup(
        &self,
        index: u32,
        view: &super::StateView,
        key: &str,
    ) -> Result<Option<Rc<[u8]>>, String> {
        if let Some(note) = self.entries.borrow().get(&index) {
            if view.matches_raw(key, note.stored.as_bytes())? {
                return Ok(Some(note.bytes.clone()));
            }
        }
        Ok(None)
    }

    fn append(&self, index: u32, note: String, ring: &mut Vec<u8>) -> Result<(), VmExecutionError> {
        let offset = ring.len();
        ring.resize(offset + xian_matrict::NOTE_BYTES, 0);
        let bytes = &mut ring[offset..];
        if STANDARD
            .decode_slice(note.as_bytes(), bytes)
            .map_err(host_runtime_error)?
            != bytes.len()
        {
            return Err(host_runtime_error("invalid ledger note"));
        }
        let mut entries = self.entries.borrow_mut();
        if entries.len() < MAX_NOTES {
            // Successfully decoded standard base64 needs no JSON escapes.
            entries.insert(
                index,
                CachedNote {
                    stored: format!(r#""{note}""#),
                    bytes: Rc::from(&*bytes),
                },
            );
        }
        Ok(())
    }
}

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
        let decoded =
            xian_matrict::PreparedRecord::decode(action, record).map_err(host_runtime_error)?;
        let refs = decoded.indices();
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
        for &index in refs {
            let key = format!("{POOL}.notes:{index}");
            let cost = 2 * (NOTE_TEXT_LEN + key.len()) as u64;
            if let Some(bytes) = self
                .notes
                .lookup(index, &self.view, &key)
                .map_err(|error| self.halt(super::fault(error)))?
            {
                self.charges.record(cost)?;
                ring.extend_from_slice(&bytes);
                continue;
            }
            let Some(VmValue::String(note)) = self.matrict_state(&key)? else {
                return Err(host_runtime_error(
                    "unknown committed native XIAN ring member",
                ));
            };
            if note.len() != NOTE_TEXT_LEN {
                return Err(host_runtime_error("invalid ledger note length"));
            }
            self.charges.record(cost)?;
            self.notes.append(index, note, &mut ring)?;
        }
        let VmValue::String(chain_id) = &self.tx.context.chain_id else {
            return Err(host_runtime_error("private XIAN pool requires chain ID"));
        };
        // Always charge and resolve the authoritative ring in transaction order.
        #[cfg(all(unix, any(feature = "python-extension", feature = "validator")))]
        let ready = if action == "pay" {
            self.notes
                .overlap(&self.view, chain_id, &pool_id, record, &ring)
        } else {
            None
        };
        #[cfg(not(all(unix, any(feature = "python-extension", feature = "validator"))))]
        let ready = None;
        let verified = match ready {
            Some(result) => result,
            None => decoded
                .verify(chain_id, &pool_id, &ring)
                .map_err(host_runtime_error)?,
        };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn note_reuse_requires_identical_contents_and_is_bounded() {
        use crate::state_view::tests::{encoded, Fixture};
        let cache = NoteCache::default();
        let mut ring = Vec::new();
        for byte in [1, 1, 2] {
            cache
                .append(
                    3,
                    STANDARD.encode([byte; xian_matrict::NOTE_BYTES]),
                    &mut ring,
                )
                .unwrap();
        }
        assert_eq!(
            ring,
            [1, 1, 2]
                .into_iter()
                .flat_map(|b| [b; xian_matrict::NOTE_BYTES])
                .collect::<Vec<_>>()
        );
        let current = encoded(&STANDARD.encode([2; xian_matrict::NOTE_BYTES]));
        let fixture = Fixture::new(
            "cached_note",
            &[("key", &current), ("other", &current)],
            &[("other", Some("changed"))],
        );
        let hit = cache.lookup(3, &fixture.view, "key").unwrap().unwrap();
        assert_eq!(&*hit, &[2; xian_matrict::NOTE_BYTES]);
        assert!(cache.lookup(3, &fixture.view, "other").unwrap().is_none());
        assert!(cache.lookup(3, &fixture.view, "missing").unwrap().is_none());
        assert!(cache
            .append(3, "!".repeat(NOTE_TEXT_LEN), &mut ring)
            .is_err());
        let note = STANDARD.encode([0; xian_matrict::NOTE_BYTES]);
        for i in 0..=MAX_NOTES {
            ring.clear();
            cache.append(i as u32, note.clone(), &mut ring).unwrap();
            assert_eq!(ring.len(), xian_matrict::NOTE_BYTES);
        }
        assert_eq!(cache.entries.borrow().len(), MAX_NOTES);
        cache.clear();
        assert!(cache.entries.borrow().is_empty());
    }
}
