//! Bound repeated proof work across CheckTx, proposal and execution. This is
//! never an authorization cache. Re-read all ordered inputs on every hit.
use super::{read, Check, Refusal, POOL};
use crate::block_host::fault;
use crate::{state_view::StateView, VmValue};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha3::{Digest, Sha3_384};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use xian_matrict::{AuthorizedFee, VerifiedFee, NOTE_BYTES};

// At most 16 x (200 canonical Base64 notes and 3 public outputs), under
// 35 MiB of retained data. Never retain signed frames or wallet material.
const CAPACITY: usize = 16;
static PROOFS: Mutex<VecDeque<Arc<Proof>>> = Mutex::new(VecDeque::new());

struct Proof {
    id: [u8; 48],
    inputs: Vec<(String, String)>,
    movement: Arc<VerifiedFee>,
}

impl Proof {
    fn current(&self, view: &StateView) -> Check<bool> {
        for (key, note) in &self.inputs {
            if !view
                .matches_raw(key, note.as_bytes())
                .map_err(|s| Refusal::Storage(fault(s)))?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub(super) fn verified(
    view: &StateView,
    raw: &[u8],
    auth: AuthorizedFee,
) -> Check<Arc<VerifiedFee>> {
    // Signature verification just bound every byte to this chain and pool.
    // Only the lattice check and decoding are independent of that context.
    let id = Sha3_384::digest(raw).into();
    let cached = PROOFS
        .lock()
        .ok()
        .and_then(|entries| entries.iter().find(|p| p.id == id).cloned());
    if let Some(entry) = cached {
        if entry.current(view)? {
            return Ok(entry.movement.clone());
        }
    }
    let indices = auth.indices();
    let mut bytes = vec![0; indices.len() * NOTE_BYTES];
    let mut inputs = Vec::with_capacity(indices.len());
    for (index, out) in indices.iter().zip(bytes.as_chunks_mut::<NOTE_BYTES>().0) {
        let key = format!("{POOL}.notes:{index}");
        let Some(VmValue::String(note)) = read(view, &key)? else {
            return Err(Refusal::Invalid);
        };
        super::ensure(STANDARD.decode_slice(&note, out) == Ok(NOTE_BYTES))?;
        inputs.push((key, format!(r#""{note}""#)));
    }
    let movement = Arc::new(auth.verify(&bytes)?);
    if let Ok(mut entries) = PROOFS.lock() {
        if entries.len() >= CAPACITY {
            entries.pop_front();
        }
        entries.push_back(Arc::new(Proof {
            id,
            inputs,
            movement: movement.clone(),
        }));
    }
    Ok(movement)
}
