//! Nonce ordering for one proposal. Only adjacent compact spends from
//! the same sender may change places. Admission and budgets live in the host.
use crate::live_admission::validate_nonce;
use std::cmp::Ordering;
use std::collections::{hash_map::Entry, BTreeMap, HashMap};

/// Whether a candidate may skip nonces after its sender's previous one.
/// Proposal policy only: block validation still permits any bounded jump.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gap {
    Allow,
    /// Wait for the missing nonce; a sender's first nonce is zero.
    Hold,
}

impl Gap {
    fn permits(self, nonce: u64, previous: Option<u64>) -> bool {
        match (self, previous) {
            (Gap::Allow, _) => true,
            (Gap::Hold, None) => nonce == 0,
            (Gap::Hold, Some(previous)) => nonce.checked_sub(1) == Some(previous),
        }
    }
}

/// Owns the original transactions, without cloning or re-encoding them.
pub struct ProposalOrder<Raw> {
    latest: HashMap<String, Option<u64>>,
    sender: Option<String>,
    spends: BTreeMap<u64, Raw>,
    selected: Vec<Raw>,
}

impl<Raw> Default for ProposalOrder<Raw> {
    fn default() -> Self {
        Self {
            latest: HashMap::new(),
            sender: None,
            spends: BTreeMap::new(),
            selected: Vec::new(),
        }
    }
}

impl<Raw> ProposalOrder<Raw> {
    /// Call after static, authority and budget checks. Different senders
    /// and non-compact calls close a run even when their nonce is refused.
    /// Read the committed nonce at most once per sender on a successful pass.
    pub fn try_include<E>(
        &mut self,
        sender: &str,
        nonce: u64,
        compact: bool,
        gap: Gap,
        raw: Raw,
        get_nonce: impl FnOnce(&str) -> Result<Option<u64>, E>,
    ) -> Result<bool, E> {
        if !compact || self.sender.as_deref() != Some(sender) {
            self.flush();
        }
        let latest = match self.latest.entry(sender.to_owned()) {
            Entry::Occupied(slot) => slot.into_mut(),
            Entry::Vacant(slot) => slot.insert(get_nonce(sender)?),
        };
        if !compact {
            if validate_nonce(nonce, *latest).is_err() || !gap.permits(nonce, *latest) {
                return Ok(false);
            }
            *latest = Some(nonce);
            self.selected.push(raw);
        } else {
            let committed = *latest;
            if !self.can_insert(committed, nonce, gap) {
                return Ok(false);
            }
            self.sender.get_or_insert_with(|| sender.to_owned());
            self.spends.insert(nonce, raw);
        }
        Ok(true)
    }

    fn can_insert(&self, latest: Option<u64>, nonce: u64, gap: Gap) -> bool {
        let Some((&highest, _)) = self.spends.last_key_value() else {
            return validate_nonce(nonce, latest).is_ok() && gap.permits(nonce, latest);
        };
        match nonce.cmp(&highest) {
            Ordering::Greater => {
                validate_nonce(nonce, Some(highest)).is_ok() && gap.permits(nonce, Some(highest))
            }
            Ordering::Equal => false,
            // Inserting between validated endpoints only shortens jumps.
            Ordering::Less => latest.is_none_or(|n| nonce > n) && !self.spends.contains_key(&nonce),
        }
    }

    fn flush(&mut self) {
        if let Some(sender) = self.sender.take() {
            let highest = self.spends.last_key_value().map(|(nonce, _)| *nonce);
            self.latest.insert(sender, highest);
            self.selected
                .extend(std::mem::take(&mut self.spends).into_values());
        }
    }

    /// Return the selected wire transactions, including any final spend run.
    pub fn finish(mut self) -> Vec<Raw> {
        self.flush();
        self.selected
    }
}

#[cfg(test)]
mod tests;
