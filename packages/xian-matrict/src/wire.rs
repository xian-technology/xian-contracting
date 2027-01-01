use super::Error;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::BTreeSet;

pub(crate) const KEY: usize = 3584;
pub(crate) const COIN: usize = 4480;
pub(crate) const NOTE: usize = KEY + COIN;
pub(crate) const PACKET: usize = 1605;
pub(crate) const OUTPUT: usize = NOTE + PACKET;
pub(crate) const OPENING: usize = 461;
pub(crate) const DISCLOSURE: usize = 8 + OPENING;
pub(crate) const REFS: usize = 100;
pub(crate) const PROOF: usize = 66864;
pub(crate) const AUTH_KEY: usize = 1952;
pub(crate) const AUTH: usize = AUTH_KEY + 3309;
const HEADER: usize = 5;
const SPEND_PREFIX: usize = HEADER + 48 + 4 * REFS + 64;
const DEPOSIT_SIZE: usize = HEADER + 2 * (OUTPUT + DISCLOSURE);
pub(crate) const PAY_SIZE: usize = SPEND_PREFIX + 2 * OUTPUT + PROOF + 2 * AUTH;
pub(crate) const WITHDRAW_SIZE: usize = PAY_SIZE + 32 + DISCLOSURE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Deposit = 1,
    Pay = 2,
    Withdraw = 3,
}

pub(crate) struct Record {
    pub action: Action,
    bytes: Vec<u8>,
}

impl Record {
    pub fn decode(action: &str, text: &str) -> Result<Self, Error> {
        let (action, size) = match action {
            "deposit" => (Action::Deposit, DEPOSIT_SIZE),
            "pay" => (Action::Pay, PAY_SIZE),
            "withdraw" => (Action::Withdraw, WITHDRAW_SIZE),
            _ => return Err(Error::Format),
        };
        if text.len() != size.div_ceil(3) * 4 {
            return Err(Error::Format);
        }
        let bytes = STANDARD.decode(text).map_err(|_| Error::Format)?;
        Self::binary(action, size, bytes)
    }

    pub(crate) fn binary(action: Action, size: usize, bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() != size || &bytes[..4] != b"XMP1" || bytes[4] != action as u8 {
            return Err(Error::Format);
        }
        Ok(Self { action, bytes })
    }

    pub fn input_indices(&self) -> Result<Vec<u32>, Error> {
        if self.action == Action::Deposit {
            return Ok(Vec::new());
        }
        let mut seen = BTreeSet::new();
        self.bytes[HEADER + 48..SPEND_PREFIX - 64]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| {
                let idx = u32::from_le_bytes(*chunk);
                if !seen.insert(idx) {
                    return Err(Error::Ring);
                }
                Ok(idx)
            })
            .collect()
    }

    fn output_start(&self) -> usize {
        if self.action == Action::Deposit {
            HEADER
        } else {
            SPEND_PREFIX
        }
    }

    pub fn outputs(&self) -> (&[u8], &[u8]) {
        let start = self.output_start();
        (
            &self.bytes[start..start + OUTPUT],
            &self.bytes[start + OUTPUT..start + 2 * OUTPUT],
        )
    }

    pub fn deposit_disclosures(&self) -> (&[u8], &[u8]) {
        let start = HEADER + 2 * OUTPUT;
        (
            &self.bytes[start..start + DISCLOSURE],
            &self.bytes[start + DISCLOSURE..],
        )
    }

    pub fn spend(&self) -> Spend<'_> {
        let proof = SPEND_PREFIX + 2 * OUTPUT;
        let auth = self.bytes.len() - 2 * AUTH;
        Spend {
            digest: &self.bytes[HEADER..HEADER + 48],
            serials: &self.bytes[SPEND_PREFIX - 64..SPEND_PREFIX],
            proof: &self.bytes[proof..proof + PROOF],
            body: &self.bytes[..auth],
            attestations: &self.bytes[auth..],
            withdrawal: (self.action == Action::Withdraw).then(|| {
                let start = proof + PROOF;
                (
                    &self.bytes[start..start + 32],
                    &self.bytes[start + 32..auth],
                )
            }),
        }
    }
}

pub(crate) struct Spend<'a> {
    pub digest: &'a [u8],
    pub serials: &'a [u8],
    pub proof: &'a [u8],
    pub body: &'a [u8],
    pub attestations: &'a [u8],
    pub withdrawal: Option<(&'a [u8], &'a [u8])>,
}
