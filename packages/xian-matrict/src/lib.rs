//! Experimental native-currency payment format. Verification requires the ledger
//! notes resolved by the consensus host for the exact indices in the record.
mod wire;

use std::fmt;
use wire::Record;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Format,
    Ring,
    Scope,
    Output,
    Opening,
    Amount,
    Authority,
    Proof,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Error::Format => "invalid private XIAN record encoding or action",
            Error::Ring => "invalid private XIAN input ring",
            Error::Scope => "invalid private XIAN network scope",
            Error::Output => "invalid private XIAN output",
            Error::Opening => "invalid private XIAN public coin opening",
            Error::Amount => "invalid private XIAN public amount",
            Error::Authority => "invalid private XIAN note authorization",
            Error::Proof => "invalid MatRiCT+ proof",
        };
        f.write_str(message)
    }
}
impl std::error::Error for Error {}

pub fn references(action: &str, record_b64: &str) -> Result<Vec<u32>, Error> {
    Record::decode(action, record_b64)?.input_indices()
}

mod authority;
mod private_fee;
pub use private_fee::{AuthorizedFee, PrivateFee, VerifiedFee};
mod lattice;
use sha3::{Digest, Sha3_384};
use wire::{Action, COIN, KEY, NOTE, REFS};

pub const MAX_PUBLIC_ATOMS: u64 = i64::MAX as u64;
pub const NOTE_BYTES: usize = NOTE;
/// Delivery packet accompanying one verified output.
pub const DELIVERY_BYTES: usize = wire::PACKET;

#[derive(Debug, Eq, PartialEq)]
pub struct Output {
    pub note: Vec<u8>,
    pub delivery: Vec<u8>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Verified {
    pub outputs: Vec<Output>,
    pub serials: Vec<[u8; 32]>,
    pub amount_atoms: u64,
    pub withdraw_to: Option<[u8; 32]>,
}

fn enrolled(output: &[u8]) -> Result<Output, Error> {
    let (note, delivery) = output.split_at(NOTE);
    if delivery.iter().all(|b| *b == 0) {
        return Err(Error::Output);
    }
    Ok(Output {
        note: note.to_vec(),
        delivery: delivery.to_vec(),
    })
}

fn opened(output: &[u8], disclosure: &[u8]) -> Result<u64, Error> {
    let amount = u64::from_le_bytes(disclosure[..8].try_into().expect("fixed amount"));
    if amount > MAX_PUBLIC_ATOMS {
        return Err(Error::Amount);
    }
    let mut expected = [0; COIN];
    lattice::run(3, disclosure, &mut expected, Error::Opening)?;
    if expected != output[KEY..NOTE] {
        return Err(Error::Opening);
    }
    Ok(amount)
}

fn deposit(record: &Record, ring: &[u8]) -> Result<Verified, Error> {
    if !ring.is_empty() {
        return Err(Error::Ring);
    }
    let (first, second) = record.outputs();
    let (a, b) = record.deposit_disclosures();
    let amount_atoms = opened(first, a)?
        .checked_add(opened(second, b)?)
        .filter(|n| *n <= MAX_PUBLIC_ATOMS)
        .ok_or(Error::Amount)?;
    Ok(Verified {
        outputs: vec![enrolled(first)?, enrolled(second)?],
        serials: Vec::new(),
        amount_atoms,
        withdraw_to: None,
    })
}

fn spend_record(
    record: &Record,
    serials: Vec<[u8; 32]>,
    ring: &[u8],
    fee: Option<u64>,
) -> Result<Verified, Error> {
    let spend = record.spend();
    if ring.len() != REFS * NOTE || &Sha3_384::digest(ring)[..] != spend.digest {
        return Err(Error::Ring);
    }
    let (first, second) = record.outputs();
    let (outputs, amount_atoms, withdraw_to) = match spend.withdrawal {
        None => (vec![enrolled(first)?, enrolled(second)?], 0, None),
        Some((dest, disclosure)) => {
            if first[NOTE..].iter().any(|v| *v != 0) {
                return Err(Error::Output);
            }
            let amount = opened(first, disclosure)?;
            if amount == 0 {
                return Err(Error::Amount);
            }
            (
                vec![enrolled(second)?],
                amount,
                Some(dest.try_into().expect("fixed address")),
            )
        }
    };
    let public_term = fee.map(u64::to_le_bytes);
    let input = [
        public_term.as_ref().map_or(&[][..], |bytes| &bytes[..]),
        ring,
        &first[..KEY],
        &second[..KEY],
        &first[KEY..NOTE],
        &second[KEY..NOTE],
        spend.serials,
        spend.proof,
    ]
    .concat();
    lattice::run(
        if fee.is_some() { 8 } else { 5 },
        &input,
        &mut [],
        Error::Proof,
    )?;
    Ok(Verified {
        outputs,
        serials,
        amount_atoms,
        withdraw_to,
    })
}

/// The caller resolves the committed network scope and actual append-only ledger
/// notes, then atomically reserves serials, enrolls keys and transfers native funds.
pub fn verify(
    chain_id: &str,
    pool_id: &[u8; 32],
    action: &str,
    record_b64: &str,
    ring: &[u8],
) -> Result<Verified, Error> {
    scope(chain_id, pool_id)?;
    let record = Record::decode(action, record_b64)?;
    check_keys(&record)?;
    PreparedRecord::from_record(record)?.verify_contents(chain_id, pool_id, ring)
}

fn scope(chain_id: &str, pool_id: &[u8; 32]) -> Result<(), Error> {
    if chain_id.is_empty() || chain_id.len() > 50 || pool_id == &[0; 32] {
        return Err(Error::Scope);
    }
    Ok(())
}

fn check_keys(record: &Record) -> Result<(), Error> {
    let (first, second) = record.outputs();
    if first[..KEY] == second[..KEY] {
        return Err(Error::Output);
    }
    for output in [first, second] {
        lattice::run(6, &output[..KEY], &mut [], Error::Output)?;
    }
    Ok(())
}

/// A decoded record bound to its checked reference list. This carries no
/// authority until verification succeeds against the host-resolved ring.
pub struct PreparedRecord {
    record: Record,
    indices: Vec<u32>,
}

impl PreparedRecord {
    pub fn decode(action: &str, encoded: &str) -> Result<Self, Error> {
        Self::from_record(Record::decode(action, encoded)?)
    }

    fn from_record(record: Record) -> Result<Self, Error> {
        let indices = record.input_indices()?;
        Ok(Self { record, indices })
    }

    pub fn indices(&self) -> &[u32] {
        &self.indices
    }

    pub fn verify(&self, chain: &str, pool: &[u8; 32], ring: &[u8]) -> Result<Verified, Error> {
        scope(chain, pool)?;
        check_keys(&self.record)?;
        self.verify_contents(chain, pool, ring)
    }

    fn verify_contents(
        &self,
        chain: &str,
        pool: &[u8; 32],
        ring: &[u8],
    ) -> Result<Verified, Error> {
        match self.record.action {
            Action::Deposit => deposit(&self.record, ring),
            Action::Pay | Action::Withdraw => {
                let serials =
                    authority::verify_inputs(&authority::scope(chain, pool), &self.record.spend())?;
                spend_record(&self.record, serials, ring, None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    fn deposited_note(seed: u8, amount: u64) -> (Vec<u8>, Vec<u8>) {
        let mut output = vec![0; wire::OUTPUT];
        lattice::run(1, &[seed; 64], &mut output[..KEY], Error::Output).unwrap();
        let mint = [&amount.to_le_bytes()[..], &[seed; 32]].concat();
        let mut coin_opening = vec![0; COIN + wire::OPENING];
        lattice::run(2, &mint, &mut coin_opening, Error::Output).unwrap();
        output[KEY..NOTE].copy_from_slice(&coin_opening[..COIN]);
        output[NOTE..].fill(seed);
        let disclosure = [&amount.to_le_bytes()[..], &coin_opening[COIN..]].concat();
        (output, disclosure)
    }

    #[test]
    fn native_deposit_requires_both_disclosed_coins_and_bounded_escrow() {
        let (first, opening) = deposited_note(1, MAX_PUBLIC_ATOMS);
        let (second, zero) = deposited_note(2, 0);
        let record = |b: &[u8], d: &[u8]| {
            STANDARD.encode([&b"XMP1\x01"[..], &first, b, &opening, d].concat())
        };
        let check = |s: &str| verify("test", &[1; 32], "deposit", s, &[]);
        let result = check(&record(&second, &zero)).unwrap();
        let prepared = PreparedRecord::decode("deposit", &record(&second, &zero)).unwrap();
        assert!(prepared.indices().is_empty());
        assert_eq!(prepared.verify("test", &[1; 32], &[]).unwrap(), result);
        assert_eq!(prepared.verify("", &[1; 32], &[]), Err(Error::Scope));
        assert_eq!(prepared.verify("test", &[1; 32], &[1]), Err(Error::Ring));
        assert_eq!(result.amount_atoms, MAX_PUBLIC_ATOMS);
        assert_eq!(result.outputs[0].note, first[..NOTE]);
        assert_eq!(result.outputs[1].delivery, second[NOTE..]);
        assert_eq!(check(&record(&first, &opening)), Err(Error::Output));
        let (third, one) = deposited_note(3, 1);
        assert_eq!(check(&record(&third, &one)), Err(Error::Amount));
        assert_eq!(check(&record(&second, &one)), Err(Error::Opening));
        let mut no_delivery = second;
        no_delivery[NOTE..].fill(0);
        assert_eq!(check(&record(&no_delivery, &zero)), Err(Error::Output));
    }
}

#[cfg(test)]
mod wire_experiment;
