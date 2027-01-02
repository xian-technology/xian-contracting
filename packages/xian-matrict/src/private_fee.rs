//! A private fee frame authorizes exactly one movement, including its private fee.
//! No component of this frame carries an ordinary spend authorization.
use super::{
    authority, check_keys, scope, spend_record, wire, Action, Error, Output, Record,
    MAX_PUBLIC_ATOMS,
};
use sha3::{Digest, Sha3_384};
use std::collections::BTreeSet;

pub struct PrivateFee {
    header: [u8; 12],
    payment: Option<Record>,
    debit: Record,
    fee: u64,
}

pub struct AuthorizedFee {
    frame: PrivateFee,
    indices: Vec<u32>,
    serials: Vec<[u8; 32]>,
}

pub struct VerifiedFee {
    pub outputs: Vec<(u8, Output)>,
    pub serials: Vec<[u8; 32]>,
    pub debit: u64,
    pub payout: Option<([u8; 32], u64)>,
}

impl PrivateFee {
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        let (header, bytes) = raw.split_first_chunk::<12>().ok_or(Error::Format)?;
        let fee = u64::from_le_bytes(header[4..].try_into().unwrap());
        if !(1..=MAX_PUBLIC_ATOMS).contains(&fee) {
            return Err(Error::Amount);
        }
        match &header[..4] {
            b"XPF2" => {
                return Ok(Self {
                    header: *header,
                    payment: None,
                    debit: Record::binary(Action::Pay, wire::PAY_SIZE, bytes.to_vec())?,
                    fee,
                })
            }
            b"XPF1" => (),
            _ => return Err(Error::Format),
        }
        let (payment, tail) = match bytes.len() {
            wire::WITHDRAW_SIZE => (None, bytes),
            n if n == wire::PAY_SIZE + wire::WITHDRAW_SIZE => {
                let (p, tail) = bytes.split_at(wire::PAY_SIZE);
                (
                    Some(Record::binary(Action::Pay, wire::PAY_SIZE, p.to_vec())?),
                    tail,
                )
            }
            _ => return Err(Error::Format),
        };
        let debit = Record::binary(Action::Withdraw, wire::WITHDRAW_SIZE, tail.to_vec())?;
        let (destination, opening) = debit.spend().withdrawal.ok_or(Error::Format)?;
        let gross = u64::from_le_bytes(opening[..8].try_into().unwrap());
        match payment {
            Some(_) if destination != [0; 32] || gross != fee => return Err(Error::Amount),
            None if gross <= fee || gross > MAX_PUBLIC_ATOMS => return Err(Error::Amount),
            _ => {}
        }
        Ok(Self {
            header: *header,
            payment,
            debit,
            fee,
        })
    }

    pub fn fee_atoms(&self) -> u64 {
        self.fee
    }
    pub fn chi(&self) -> u64 {
        if self.payment.is_some() {
            90_000
        } else {
            45_000
        }
    }
    /// The fee is part of the only payment proof in XPF2.
    pub fn single_payment(&self) -> bool {
        self.debit.action == Action::Pay
    }

    pub fn operation(&self) -> &'static str {
        if self.single_payment() || self.payment.is_some() {
            "pay"
        } else {
            "withdraw"
        }
    }

    fn records(&self) -> impl Iterator<Item = &Record> {
        self.payment.iter().chain(std::iter::once(&self.debit))
    }

    /// Check the cheap shape and spend signatures before any ledger reads.
    pub fn authorize(self, chain: &str, pool: &[u8; 32]) -> Result<AuthorizedFee, Error> {
        scope(chain, pool)?;
        let mut digest = Sha3_384::new()
            .chain_update(authority::scope(chain, pool))
            .chain_update(self.header);
        for record in self.records() {
            digest.update(record.spend().body);
        }
        // An ordinary authorization always starts with a nonzero chain length.
        let mut binding = [0u8; 49];
        binding[1..].copy_from_slice(&digest.finalize());
        let mut indices = Vec::new();
        let mut serials = Vec::new();
        for record in self.records() {
            check_keys(record)?;
            indices.extend(record.input_indices()?);
            serials.extend(authority::verify_inputs(&binding, &record.spend())?);
        }
        if indices.iter().collect::<BTreeSet<_>>().len() != indices.len() {
            return Err(Error::Ring);
        }
        if serials.iter().collect::<BTreeSet<_>>().len() != serials.len() {
            return Err(Error::Authority);
        }
        Ok(AuthorizedFee {
            frame: self,
            indices,
            serials,
        })
    }
}

impl AuthorizedFee {
    pub fn indices(&self) -> &[u32] {
        &self.indices
    }
    pub fn serials(&self) -> &[[u8; 32]] {
        &self.serials
    }
    pub fn verify(self, ring: &[u8]) -> Result<VerifiedFee, Error> {
        if ring.len() != self.indices.len() * wire::NOTE {
            return Err(Error::Ring);
        }
        let mut outputs = Vec::new();
        let mut payout = None;
        let term = self.frame.single_payment().then_some(self.frame.fee);
        let mut debit = term.unwrap_or(0);
        for ((record, serials), notes) in self
            .frame
            .records()
            .zip(self.serials.as_chunks::<2>().0)
            .zip(ring.as_chunks::<{ wire::NOTE * wire::REFS }>().0)
        {
            let verified = spend_record(record, serials.to_vec(), notes, term)?;
            let first = u8::from(verified.withdraw_to.is_some());
            outputs.extend((first..).zip(verified.outputs));
            if let Some(destination) = verified.withdraw_to {
                debit = verified.amount_atoms;
                if self.frame.payment.is_none() {
                    payout = Some((
                        destination,
                        debit.checked_sub(self.frame.fee).ok_or(Error::Amount)?,
                    ));
                }
            }
        }
        Ok(VerifiedFee {
            outputs,
            serials: self.serials,
            debit,
            payout,
        })
    }
}
