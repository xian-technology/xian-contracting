//! Protocols: the numbered bundles of consensus rules this build implements,
//! and the schedule in state that says from which height each is in force
//! (height-indexed upgrades, Phase A).
//!
//! Glossary:
//! - protocol P: a number naming one bundle of component revisions
//!   (`Components`) and the `Rules` that implement them. Launch is P = 1.
//! - schedule: the value of `__execution_policy`: entries
//!   `(from_height, protocol, components)` with strictly increasing heights
//!   and protocols. Block h runs entirely under the last entry whose
//!   `from_height <= h`; the genesis (height 0) runs under the first.
//! - committed height c: the last block in state. Everything that targets
//!   c + 1 (admission, proposals, finalize, simulations) runs under the
//!   protocol of c + 1.
//! - upcoming entry: one whose `from_height` is above c; at most one exists.
//! - supported: this build's table holds the protocol with exactly the
//!   entry's components. A node whose next height's protocol is not
//!   supported stops after committing c, with `PROTOCOL_STOP_EXIT_CODE`.
//!
//! What `admit` and `cancel` accept never depends on which protocols a build
//! supports, so builds with different tables write the same state; support
//! only decides whether a build may execute a height.
use serde::{Deserialize, Serialize};
use std::fmt;

/// The state key of the schedule (contracts and patches cannot write it).
pub const EXECUTION_POLICY_KEY: &str = "__execution_policy";
/// The format of the schedule value.
pub const SCHEDULE_VERSION: u64 = 1;
/// The exit code of a node that stops because it cannot run the next height.
/// Supervisors must not restart a node that exits with it.
pub const PROTOCOL_STOP_EXIT_CODE: i32 = 86;
/// The minimum lead of a public network's genesis schedule (decision D3).
pub const PUBLIC_MIN_LEAD_BLOCKS: u64 = 10_000;
/// The cancel cutoff of a public network's genesis schedule.
pub const PUBLIC_CANCEL_CUTOFF_BLOCKS: u64 = 1_000;
/// The account authorization protocol vm-core verifies (`signature_components`).
const ACCOUNT_AUTHORIZATION_REVISION: &str = "xian-account-authorization-3";
/// Schedule numbers stay plain JSON numbers in the stored encoding.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_COMPONENT_LEN: usize = 64;

/// What differs between protocols. Each consensus change is a field read at
/// the one place the change happens; pruning a protocol removes the fields
/// that became equal in every remaining one.
#[derive(Debug, PartialEq, Eq)]
pub struct Rules {
    /// Chi every metered transaction pays on top of its measured work.
    pub transaction_base_chi: u64,
}

/// The component revisions a protocol bundles, as the schedule records them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Components<S = String> {
    pub execution_revision: S,
    pub gas_schedule: S,
    pub bytecode_version: S,
    pub set_codec: S,
    pub compiler_admission_revision: S,
    pub tx_admission_revision: S,
    pub account_authorization_revision: S,
    pub state_root: S,
}

impl<S: AsRef<str>> Components<S> {
    fn fields(&self) -> [(&'static str, &str); 8] {
        [
            ("execution_revision", self.execution_revision.as_ref()),
            ("gas_schedule", self.gas_schedule.as_ref()),
            ("bytecode_version", self.bytecode_version.as_ref()),
            ("set_codec", self.set_codec.as_ref()),
            (
                "compiler_admission_revision",
                self.compiler_admission_revision.as_ref(),
            ),
            ("tx_admission_revision", self.tx_admission_revision.as_ref()),
            (
                "account_authorization_revision",
                self.account_authorization_revision.as_ref(),
            ),
            ("state_root", self.state_root.as_ref()),
        ]
    }

    fn same<T: AsRef<str>>(&self, other: &Components<T>) -> bool {
        self.fields() == other.fields()
    }

    /// The components as owned text.
    pub fn owned(&self) -> Components {
        let [a, b, c, d, e, f, g, h] = self.fields().map(|(_, value)| value.to_owned());
        Components {
            execution_revision: a,
            gas_schedule: b,
            bytecode_version: c,
            set_codec: d,
            compiler_admission_revision: e,
            tx_admission_revision: f,
            account_authorization_revision: g,
            state_root: h,
        }
    }

    fn check(&self) -> Result<(), ScheduleError> {
        let valid = |value: &str| {
            (1..=MAX_COMPONENT_LEN).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
        };
        match self.fields().into_iter().find(|(_, value)| !valid(value)) {
            Some((name, _)) => Err(error(format!("invalid schedule component {name}"))),
            None => Ok(()),
        }
    }
}

/// A protocol this build implements.
#[derive(Debug)]
pub struct Protocol {
    pub id: u32,
    pub components: Components<&'static str>,
    pub rules: Rules,
    /// Built only with the `test-protocols` feature, never released.
    pub test: bool,
}

const P1_COMPONENTS: Components<&'static str> = Components {
    execution_revision: crate::XIAN_VM_EXECUTION_REVISION,
    gas_schedule: crate::XIAN_VM_SUPPORTED_GAS_SCHEDULES[0],
    bytecode_version: crate::XIAN_VM_SUPPORTED_BYTECODE_VERSIONS[0],
    set_codec: crate::XIAN_VM_SET_CODEC,
    compiler_admission_revision: xian_compiler_core::XIAN_VM_V2_ADMISSION_REVISION,
    tx_admission_revision: xian_fastpath_core::ADMISSION_REVISION,
    account_authorization_revision: ACCOUNT_AUTHORIZATION_REVISION,
    state_root: crate::state_root::STATE_ROOT_FORMAT,
};

/// The launch protocol.
pub static P1: Protocol = Protocol {
    id: 1,
    components: P1_COMPONENTS,
    rules: Rules {
        transaction_base_chi: 5,
    },
    test: false,
};

/// A test-only protocol: protocol 1 with one more base chi per transaction,
/// so tests can cross a protocol boundary before a real second protocol
/// exists. When a real protocol 2 is added, this one moves to the next free
/// number.
#[cfg(any(test, feature = "test-protocols"))]
pub static TEST_P2: Protocol = Protocol {
    id: 2,
    components: Components {
        gas_schedule: "xvm-gas-8-test-2",
        ..P1_COMPONENTS
    },
    rules: Rules {
        transaction_base_chi: 6,
    },
    test: true,
};

/// The protocols this build implements, by increasing number. The first is
/// the build's replay floor.
#[cfg(not(feature = "test-protocols"))]
pub static PROTOCOLS: &[&Protocol] = &[&P1];
#[cfg(feature = "test-protocols")]
pub static PROTOCOLS: &[&Protocol] = &[&P1, &TEST_P2];

/// The protocol `id` when this build implements it.
pub fn protocol(id: u32) -> Option<&'static Protocol> {
    PROTOCOLS.iter().copied().find(|protocol| protocol.id == id)
}

/// The newest released protocol this build implements: the one a new chain
/// starts with and local tools run.
pub fn newest_release() -> &'static Protocol {
    PROTOCOLS
        .iter()
        .copied()
        .rfind(|protocol| !protocol.test)
        .expect("a build implements a released protocol")
}

/// A refused schedule, entry or height; the text says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleError(String);

impl fmt::Display for ScheduleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ScheduleError {}

fn error(message: impl Into<String>) -> ScheduleError {
    ScheduleError(message.into())
}

/// One schedule entry: from `from_height` on, blocks run under `protocol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub from_height: u64,
    pub protocol: u32,
    pub components: Components,
    /// The governance proposal that scheduled it (none for the genesis entry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<u64>,
}

impl Entry {
    fn check(&self) -> Result<(), ScheduleError> {
        if self.protocol == 0 {
            return Err(error("protocol numbers start at 1"));
        }
        let numbers = [self.from_height, self.proposal_id.unwrap_or(0)];
        if numbers.iter().any(|number| *number > MAX_SAFE_INTEGER) {
            return Err(error("schedule numbers must be at most 2^53-1"));
        }
        self.components.check()
    }

    fn supported_in(&self, table: &[&'static Protocol]) -> Option<&'static Protocol> {
        table.iter().copied().find(|protocol| {
            protocol.id == self.protocol && self.components.same(&protocol.components)
        })
    }
}

/// The schedule of protocols (`__execution_policy`). Its stored value is its
/// canonical text: compact JSON, fields in declaration order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    version: u64,
    /// The fewest blocks between an upgrade's approval and its height.
    min_lead_blocks: u64,
    /// The fewest blocks before its height an upgrade may still be cancelled.
    cancel_cutoff_blocks: u64,
    entries: Vec<Entry>,
}

/// The next upgrade a status reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Upgrade {
    pub from_height: u64,
    pub protocol: u32,
    pub supported: bool,
    pub proposal_id: Option<u64>,
}

/// What a node with committed height `committed_height` must do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Status {
    pub committed_height: u64,
    pub next_height: u64,
    /// The protocol of the next height.
    pub protocol: u32,
    /// Whether this build implements it.
    pub supported: bool,
    /// The upcoming entry, if any (it may start at the next height).
    pub next_upgrade: Option<Upgrade>,
    /// An upcoming entry this build does not implement.
    pub upgrade_required: bool,
    /// Why the node must stop now; none while it may run the next height.
    pub stop: Option<String>,
    /// The protocols this build implements.
    pub supported_protocols: Vec<u32>,
}

fn supported_list(table: &[&'static Protocol]) -> String {
    table
        .iter()
        .map(|protocol| protocol.id.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The numbers of the protocols this build implements that match `filter`.
pub fn protocol_ids(filter: impl Fn(&Protocol) -> bool) -> Vec<u32> {
    ids_in(PROTOCOLS, filter)
}

fn ids_in(table: &[&'static Protocol], filter: impl Fn(&Protocol) -> bool) -> Vec<u32> {
    table
        .iter()
        .filter(|protocol| filter(protocol))
        .map(|protocol| protocol.id)
        .collect()
}

impl Schedule {
    /// A new chain's schedule: `protocol` from height 1.
    pub fn genesis(
        protocol: &Protocol,
        min_lead_blocks: u64,
        cancel_cutoff_blocks: u64,
    ) -> Result<Self, ScheduleError> {
        let schedule = Self {
            version: SCHEDULE_VERSION,
            min_lead_blocks,
            cancel_cutoff_blocks,
            entries: vec![Entry {
                from_height: 1,
                protocol: protocol.id,
                components: protocol.components.owned(),
                proposal_id: None,
            }],
        };
        schedule.check()?;
        Ok(schedule)
    }

    /// The schedule stored as `stored`, which must be its canonical text.
    pub fn parse(stored: &str) -> Result<Self, ScheduleError> {
        let schedule: Self = serde_json::from_str(stored)
            .map_err(|reason| error(format!("invalid execution schedule: {reason}")))?;
        schedule.check()?;
        if schedule.encode() != stored {
            return Err(error("execution schedule is not in canonical form"));
        }
        Ok(schedule)
    }

    /// The canonical text, which is also the stored value's bytes.
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("a schedule serializes")
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn check(&self) -> Result<(), ScheduleError> {
        self.check_header()?;
        self.check_entries()
    }

    fn check_header(&self) -> Result<(), ScheduleError> {
        if self.version != SCHEDULE_VERSION {
            return Err(error(format!(
                "unsupported execution schedule version {}",
                self.version
            )));
        }
        if self.min_lead_blocks > MAX_SAFE_INTEGER {
            return Err(error("schedule numbers must be at most 2^53-1"));
        }
        if !(1..self.min_lead_blocks).contains(&self.cancel_cutoff_blocks) {
            return Err(error(
                "the cancel cutoff must be at least 1 block and below the minimum lead",
            ));
        }
        Ok(())
    }

    fn check_entries(&self) -> Result<(), ScheduleError> {
        let first = self
            .entries
            .first()
            .ok_or_else(|| error("the execution schedule has no entries"))?;
        if first.from_height != 1 {
            return Err(error("the first schedule entry must start at height 1"));
        }
        self.entries.iter().try_for_each(Entry::check)?;
        for pair in self.entries.windows(2) {
            if pair[1].from_height <= pair[0].from_height {
                return Err(error("schedule heights must strictly increase"));
            }
            if pair[1].protocol <= pair[0].protocol {
                return Err(error("schedule protocols must strictly increase"));
            }
        }
        Ok(())
    }

    /// The entry block `height` runs under.
    pub fn entry_at(&self, height: u64) -> &Entry {
        self.entries
            .iter()
            .rfind(|entry| entry.from_height <= height)
            .unwrap_or(&self.entries[0])
    }

    /// The protocol block `height` runs under, supported or not.
    pub fn protocol_at(&self, height: u64) -> u32 {
        self.entry_at(height).protocol
    }

    /// The entry above the committed height, if any.
    pub fn upcoming(&self, committed_height: u64) -> Option<&Entry> {
        self.entries
            .last()
            .filter(|entry| entry.from_height > committed_height)
    }

    /// The protocol block `height` runs under when this build implements it;
    /// otherwise the reason this node must not run it.
    pub fn protocol_for(&self, height: u64) -> Result<&'static Protocol, ScheduleError> {
        self.protocol_in(height, PROTOCOLS)
    }

    pub(crate) fn protocol_in(
        &self,
        height: u64,
        table: &[&'static Protocol],
    ) -> Result<&'static Protocol, ScheduleError> {
        let entry = self.entry_at(height);
        if let Some(protocol) = entry.supported_in(table) {
            return Ok(protocol);
        }
        let (protocol, supported) = (entry.protocol, supported_list(table));
        let floor = table.first().map_or(u32::MAX, |first| first.id);
        Err(error(if protocol < floor {
            format!(
                "the chain runs protocol {protocol} at height {height}, below this build's \
                 replay floor; this build supports protocols {supported}; restore a certified \
                 snapshot taken at protocol {floor} or later, or use a release that supports \
                 protocol {protocol}"
            )
        } else if table.iter().any(|known| known.id == protocol) {
            format!(
                "the chain runs protocol {protocol} from height {} with components this build \
                 does not implement; this build has its own components for protocols \
                 {supported}; install the release this chain was made for",
                entry.from_height
            )
        } else {
            format!(
                "the chain runs protocol {protocol} from height {}; this build supports \
                 protocols {supported}; install a release that supports protocol {protocol}",
                entry.from_height
            )
        }))
    }

    /// What a node of this build with committed height `committed_height`
    /// must do: run the next height, or stop.
    pub fn status(&self, committed_height: u64) -> Status {
        self.status_in(committed_height, PROTOCOLS)
    }

    pub(crate) fn status_in(&self, committed_height: u64, table: &[&'static Protocol]) -> Status {
        let next_height = committed_height.saturating_add(1);
        let next = self.protocol_in(next_height, table);
        let next_upgrade = self.upcoming(committed_height).map(|entry| Upgrade {
            from_height: entry.from_height,
            protocol: entry.protocol,
            supported: entry.supported_in(table).is_some(),
            proposal_id: entry.proposal_id,
        });
        Status {
            committed_height,
            next_height,
            protocol: self.protocol_at(next_height),
            supported: next.is_ok(),
            upgrade_required: next_upgrade.as_ref().is_some_and(|up| !up.supported),
            next_upgrade,
            stop: next.err().map(|reason| reason.to_string()),
            supported_protocols: ids_in(table, |_| true),
        }
    }

    /// Check a genesis schedule: a new chain (not a `checkpoint` restart)
    /// starts with exactly one entry, which this build implements.
    pub fn check_genesis(&self, checkpoint: bool) -> Result<(), ScheduleError> {
        self.check_genesis_in(checkpoint, PROTOCOLS)
    }

    pub(crate) fn check_genesis_in(
        &self,
        checkpoint: bool,
        table: &[&'static Protocol],
    ) -> Result<(), ScheduleError> {
        if checkpoint {
            return Ok(());
        }
        if self.entries.len() != 1 {
            return Err(error(
                "a new chain's execution schedule must have exactly one entry",
            ));
        }
        self.protocol_in(1, table).map(|_| ())
    }

    /// The schedule after admitting `entry`, approved in block `height`
    /// (written at the end of that block).
    pub fn admit(&self, height: u64, entry: Entry) -> Result<Self, ScheduleError> {
        entry.check()?;
        if entry.proposal_id.is_none() {
            return Err(error("a governed schedule entry needs its proposal id"));
        }
        if let Some(waiting) = self.upcoming(height) {
            return Err(error(format!(
                "an upgrade to protocol {} is already scheduled at height {}",
                waiting.protocol, waiting.from_height
            )));
        }
        let current = self.protocol_at(height);
        if entry.protocol <= current {
            return Err(error(format!(
                "protocol {} must be above protocol {current} that runs now",
                entry.protocol
            )));
        }
        let lead = entry.from_height.saturating_sub(height);
        if lead < self.min_lead_blocks {
            return Err(error(format!(
                "protocol {} would activate {lead} blocks after its approval at height \
                 {height}; the minimum lead is {} blocks",
                entry.protocol, self.min_lead_blocks
            )));
        }
        let mut admitted = self.clone();
        admitted.entries.push(entry);
        Ok(admitted)
    }

    /// The schedule without the upcoming upgrade to `protocol`, cancelled in
    /// block `height`, and the entry it removed.
    pub fn cancel(&self, height: u64, protocol: u32) -> Result<(Self, Entry), ScheduleError> {
        let Some(waiting) = self
            .upcoming(height)
            .filter(|entry| entry.protocol == protocol && self.entries.len() > 1)
        else {
            return Err(error(format!(
                "no upgrade to protocol {protocol} is scheduled"
            )));
        };
        let cutoff = waiting.from_height - self.cancel_cutoff_blocks;
        if height > cutoff {
            return Err(error(format!(
                "the upgrade to protocol {protocol} at height {} can no longer be cancelled \
                 after height {cutoff}",
                waiting.from_height
            )));
        }
        let mut cancelled = self.clone();
        let removed = cancelled.entries.pop().expect("the upcoming entry");
        Ok((cancelled, removed))
    }
}

/// The governance proposal kind that schedules an upgrade.
pub const UPGRADE_KIND: &str = "protocol_upgrade";
/// The governance proposal kind that cancels the upcoming upgrade.
pub const CANCEL_KIND: &str = "protocol_cancel";
/// The status the node gives an approved upgrade it wrote into the schedule.
pub const STATUS_SCHEDULED: &str = "scheduled";
/// The status the node gives an approved cancel it carried out.
pub const STATUS_APPLIED: &str = "applied";
/// The status the node gives the upgrade a cancel removed.
pub const STATUS_CANCELLED: &str = "cancelled";
/// The status the node gives an approved record the schedule rules refuse.
pub const STATUS_REFUSED: &str = "refused";

/// The schedule after the approved protocol proposals of one block, and the
/// proposal statuses the node writes (`governance.proposals:<id>:status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Governed {
    pub schedule: Schedule,
    /// `(proposal id, status)` in the order to write them.
    pub statuses: Vec<(u64, String)>,
    /// `(proposal id, reason)` of each refused record, for the log only.
    pub refusals: Vec<(u64, String)>,
}

#[derive(Deserialize)]
struct UpgradeRecord {
    protocol: u32,
    activation_height: u64,
    components: Components,
}

#[derive(Deserialize)]
struct CancelRecord {
    protocol: u32,
}

fn record<T: serde::de::DeserializeOwned>(
    kind: &str,
    value: serde_json::Value,
) -> Result<T, ScheduleError> {
    serde_json::from_value(value)
        .map_err(|reason| error(format!("invalid {kind} record: {reason}")))
}

impl Schedule {
    /// Apply the protocol proposals governance marked in block `height`:
    /// `records` are `(proposal id, record)` with the record's `kind`,
    /// `status`, `protocol`, `activation_height` and `components` as stored.
    /// Approved records run in increasing proposal id, each seeing the ones
    /// before; others are skipped. A record the rules refuse is marked
    /// refused and changes nothing, so governance can never halt the chain.
    pub fn apply_governance(
        &self,
        height: u64,
        mut records: Vec<(u64, serde_json::Value)>,
    ) -> Governed {
        records.sort_by_key(|(id, _)| *id);
        records.dedup_by_key(|(id, _)| *id);
        let mut governed = Governed {
            schedule: self.clone(),
            statuses: Vec::new(),
            refusals: Vec::new(),
        };
        for (id, value) in records {
            if value["status"] != "approved" {
                continue;
            }
            let outcome = match value["kind"].as_str() {
                Some(UPGRADE_KIND) => governed.schedule.upgrade(height, id, value),
                Some(CANCEL_KIND) => governed.schedule.cancelled(height, value),
                _ => continue,
            };
            match outcome {
                Ok((schedule, status, cancelled)) => {
                    governed.schedule = schedule;
                    governed.statuses.push((id, status.to_owned()));
                    governed
                        .statuses
                        .extend(cancelled.map(|upgrade| (upgrade, STATUS_CANCELLED.to_owned())));
                }
                Err(reason) => {
                    governed.statuses.push((id, STATUS_REFUSED.to_owned()));
                    governed.refusals.push((id, reason.to_string()));
                }
            }
        }
        governed
    }

    fn upgrade(
        &self,
        height: u64,
        id: u64,
        value: serde_json::Value,
    ) -> Result<(Self, &'static str, Option<u64>), ScheduleError> {
        let upgrade: UpgradeRecord = record(UPGRADE_KIND, value)?;
        let entry = Entry {
            from_height: upgrade.activation_height,
            protocol: upgrade.protocol,
            components: upgrade.components,
            proposal_id: Some(id),
        };
        Ok((self.admit(height, entry)?, STATUS_SCHEDULED, None))
    }

    fn cancelled(
        &self,
        height: u64,
        value: serde_json::Value,
    ) -> Result<(Self, &'static str, Option<u64>), ScheduleError> {
        let cancel: CancelRecord = record(CANCEL_KIND, value)?;
        let (schedule, removed) = self.cancel(height, cancel.protocol)?;
        Ok((schedule, STATUS_APPLIED, removed.proposal_id))
    }
}

#[cfg(any(feature = "engine", test))]
impl Schedule {
    /// The schedule stored as `value`.
    pub fn from_value(value: &crate::VmValue) -> Result<Self, ScheduleError> {
        let stored = crate::stored_value_encoder::encode_stored_value(value)
            .map_err(|reason| error(format!("invalid execution schedule: {reason}")))?;
        Self::parse(std::str::from_utf8(&stored).expect("stored values are text"))
    }

    /// The value to store: its stored bytes are the canonical text.
    pub fn to_value(&self) -> crate::VmValue {
        crate::stored_value::decode_stored_value(self.encode().as_bytes())
            .expect("a schedule is a stored value")
    }
}

#[cfg(test)]
mod tests;
