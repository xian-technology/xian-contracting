#![cfg_attr(not(feature = "python-extension"), allow(dead_code))]

use crate::protocols::Rules;
use crate::{VmExecutionError, VmValue};
use num_traits::ToPrimitive;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

pub(crate) const VM_READ_COST_PER_BYTE: u64 = 2;
const VM_WRITE_COST_PER_BYTE: u64 = 25;
const VM_TRANSACTION_BYTES_COST_PER_BYTE: u64 = 1;
/// Absolute chi ceiling of one transaction (`xvm-execution-11`). Node fee
/// policies cap transactions at or below it; execution never exceeds it.
pub const XIAN_VM_MAX_TRANSACTION_CHI: u64 = 1_000_000;
const VM_WRITE_MAX_BYTES: usize = 1024 * 128;
/// The receipt carries the entry's return value as it carries the state
/// writes (revision 14): a return value is priced and capped like a write,
/// so no block's receipts outgrow what its chi pays for.
const VM_RETURN_VALUE_COST_PER_BYTE: u64 = VM_WRITE_COST_PER_BYTE;
const VM_RETURN_VALUE_MAX_BYTES: usize = VM_WRITE_MAX_BYTES;

/// Raw chi for each entry a whole-hash scan (`all`, `clear`, `clone_from`)
/// visits, on top of the per-byte read charge (`xvm-gas-5`). Scanning one
/// entry takes about as much host work as two keyed storage reads.
pub(crate) const VM_GAS_HASH_SCAN_ENTRY: u64 = 2_560;

pub(crate) const VM_GAS_CROSS_CONTRACT_CALL_BASE: u64 = 10_000;

pub(crate) const VM_GAS_CROSS_CONTRACT_CALL_REPEAT: u64 = 0;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmMeterConfig {
    pub enabled: bool,
    pub transaction_size_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmExecutionStats {
    pub raw_cost: u64,
    pub chi_used: u64,
    pub contract_costs: HashMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContractMeterFrame {
    contract: String,
    start_cost: u64,
    child_cost: u64,
}

/// One budget spans every executor and host operation in a transaction.
///
/// A V2 transaction's fixed base chi (its protocol's `Rules`) counts against
/// it (revision 14): the work may cost at most what makes the chi used
/// (`raw / 1000 + base`) the budget, so a transaction never uses more chi
/// than it supplies.
#[derive(Debug, Clone)]
pub(crate) struct VmBudget {
    raw_cost: Arc<AtomicU64>,
    written_bytes: Arc<AtomicUsize>,
    limit: u64,
    rules: &'static Rules,
    pub(crate) execution_stack: crate::execution_stack::ExecutionStack,
}

impl VmBudget {
    /// The budget of a transaction under `rules`. A zero budget means the
    /// ceiling; larger budgets are capped.
    pub(crate) fn new(chi_budget_raw: u64, rules: &'static Rules) -> Self {
        let ceiling = XIAN_VM_MAX_TRANSACTION_CHI * 1_000;
        Self {
            raw_cost: Arc::new(AtomicU64::new(0)),
            written_bytes: Arc::new(AtomicUsize::new(0)),
            execution_stack: crate::execution_stack::ExecutionStack::default(),
            limit: match chi_budget_raw {
                0 => ceiling,
                budget => budget.min(ceiling),
            },
            rules,
        }
    }

    pub(crate) fn limit(&self) -> u64 {
        self.limit
    }

    /// The fixed chi every metered transaction pays on top of its work.
    pub(crate) fn base_chi(&self) -> u64 {
        self.rules.transaction_base_chi
    }

    /// Whether `raw_cost` of work leaves the budget: the chi it makes with
    /// the base charge (`raw / 1000 + base`, as the chi used is computed)
    /// compared to the budget's chi.
    fn exceeded(&self, raw_cost: u64) -> bool {
        raw_cost / 1_000 + self.base_chi() > self.limit / 1_000
    }

    /// Whether `cost` more raw chi on top of the costs charged so far stay
    /// within the budget: the check `charge` makes, without charging.
    pub(crate) fn covers(&self, cost: u64) -> bool {
        !self.exceeded(self.raw_cost.load(Ordering::Relaxed).saturating_add(cost))
    }

    /// Constructor executors have their own cost attribution, but share
    /// the transaction's capacity for storage writes and event fields.
    fn record_write(&self, bytes: usize) -> Result<(), VmExecutionError> {
        self.written_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |written| {
                written
                    .checked_add(bytes)
                    .filter(|total| *total < VM_WRITE_MAX_BYTES)
            })
            .map(|_| ())
            .map_err(|_| {
                VmExecutionError::new(
                    "You have exceeded the maximum write capacity per transaction!",
                )
            })
    }

    pub(crate) fn charge(&self, cost: u64) -> Result<(), VmExecutionError> {
        let previous = self
            .raw_cost
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |raw| {
                raw.checked_add(cost)
            })
            .map_err(|_| VmExecutionError::new("chi metering overflow"))?;
        if self.exceeded(previous + cost) {
            return Err(VmExecutionError::new("Out of chi."));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct VmMeter {
    enabled: bool,
    budget: VmBudget,
    transaction_size_bytes: usize,
    raw_cost: u64,
    contract_meter_frames: Vec<ContractMeterFrame>,
    contract_meter_markers: Vec<bool>,
    contract_costs: HashMap<String, u64>,
}

impl VmMeter {
    #[cfg(test)]
    pub(crate) fn new(config: VmMeterConfig) -> Self {
        let budget = VmBudget::new(0, &crate::protocols::P1.rules);
        Self::with_budget(config, budget)
    }

    pub(crate) fn with_budget(config: VmMeterConfig, budget: VmBudget) -> Self {
        Self {
            enabled: config.enabled,
            budget,
            transaction_size_bytes: config.transaction_size_bytes,
            raw_cost: 0,
            contract_meter_frames: Vec::new(),
            contract_meter_markers: Vec::new(),
            contract_costs: HashMap::new(),
        }
    }

    /// The budget element work counts against before it is charged; none
    /// when metering is off.
    pub(crate) fn work_budget(&self) -> Option<VmBudget> {
        self.enabled.then(|| self.budget.clone())
    }

    pub(crate) fn charge_transaction_bytes(&mut self) -> Result<(), VmExecutionError> {
        if !self.enabled || self.transaction_size_bytes == 0 {
            return Ok(());
        }
        self.charge(self.transaction_size_bytes as u64 * VM_TRANSACTION_BYTES_COST_PER_BYTE)
    }

    pub(crate) fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        self.charge(cost)
    }

    fn metered_entry_bytes(&self, key: &str, value: &VmValue) -> Result<usize, VmExecutionError> {
        if !self.enabled {
            return Ok(0);
        }
        Ok(key.len() + encode_vm_value(value)?.len())
    }

    pub(crate) fn charge_read(
        &mut self,
        key: &str,
        value: &VmValue,
    ) -> Result<(), VmExecutionError> {
        self.charge(self.metered_entry_bytes(key, value)? as u64 * VM_READ_COST_PER_BYTE)
    }

    pub(crate) fn charge_scan_entry(
        &mut self,
        key: &str,
        value: &VmValue,
    ) -> Result<(), VmExecutionError> {
        self.charge_read(key, value)?;
        if self.enabled {
            self.charge(VM_GAS_HASH_SCAN_ENTRY)?;
        }
        Ok(())
    }

    pub(crate) fn charge_write(
        &mut self,
        key: &str,
        value: &VmValue,
    ) -> Result<(), VmExecutionError> {
        let written = self.metered_entry_bytes(key, value)?;
        self.budget.record_write(written)?;
        self.charge((written as u64) * VM_WRITE_COST_PER_BYTE)
    }

    pub(crate) fn charge_return_value(&mut self, value: &VmValue) -> Result<(), VmExecutionError> {
        if !self.enabled {
            return Ok(());
        }
        let encoded = encode_vm_value(value)?;
        if encoded.len() >= VM_RETURN_VALUE_MAX_BYTES {
            return Err(VmExecutionError::new(
                "You have exceeded the maximum return value size per transaction!",
            ));
        }
        self.charge((encoded.len() as u64) * VM_RETURN_VALUE_COST_PER_BYTE)
    }

    pub(crate) fn begin_contract_metering(&mut self, contract: &str) {
        if !self.enabled {
            return;
        }
        self.contract_meter_frames = vec![ContractMeterFrame {
            contract: contract.to_owned(),
            start_cost: self.raw_cost,
            child_cost: 0,
        }];
        self.contract_meter_markers.clear();
        self.contract_costs.clear();
    }

    pub(crate) fn enter_contract_metering(&mut self, contract: &str) {
        if !self.enabled {
            return;
        }
        if self.contract_meter_frames.is_empty() {
            self.contract_meter_frames.push(ContractMeterFrame {
                contract: contract.to_owned(),
                start_cost: self.raw_cost,
                child_cost: 0,
            });
            self.contract_meter_markers.push(true);
            return;
        }

        let pushed = self
            .contract_meter_frames
            .last()
            .map(|frame| frame.contract != contract)
            .unwrap_or(true);
        if pushed {
            self.contract_meter_frames.push(ContractMeterFrame {
                contract: contract.to_owned(),
                start_cost: self.raw_cost,
                child_cost: 0,
            });
        }
        self.contract_meter_markers.push(pushed);
    }

    pub(crate) fn exit_contract_metering(&mut self) {
        if !self.enabled {
            return;
        }
        if self.contract_meter_markers.pop().unwrap_or(false) {
            self.finalize_contract_meter_frame();
        }
    }

    pub(crate) fn finalize_contracts(
        &mut self,
        fixed_overhead_contract: Option<&str>,
    ) -> HashMap<String, u64> {
        while !self.contract_meter_frames.is_empty() {
            self.finalize_contract_meter_frame();
        }
        if let Some(contract) = fixed_overhead_contract {
            *self.contract_costs.entry(contract.to_owned()).or_insert(0) +=
                self.budget.base_chi() * 1_000;
        }
        let result = self.contract_costs.clone();
        self.contract_meter_markers.clear();
        self.contract_costs.clear();
        result
    }

    pub(crate) fn execution_stats(&self, contract_costs: HashMap<String, u64>) -> VmExecutionStats {
        let chi_used =
            ((self.raw_cost / 1_000) + self.budget.base_chi()).min(self.budget.limit() / 1_000);
        VmExecutionStats {
            raw_cost: self.raw_cost,
            chi_used,
            contract_costs,
        }
    }

    fn charge(&mut self, cost: u64) -> Result<(), VmExecutionError> {
        if !self.enabled || cost == 0 {
            return Ok(());
        }
        self.raw_cost = self
            .raw_cost
            .checked_add(cost)
            .ok_or_else(|| VmExecutionError::new("chi metering overflow"))?;
        self.budget.charge(cost)
    }

    fn finalize_contract_meter_frame(&mut self) {
        let Some(frame) = self.contract_meter_frames.pop() else {
            return;
        };
        // Credit this contract only for its own work. Its caller must exclude
        // the entire call, including work already credited to descendants.
        let inclusive = self.raw_cost.saturating_sub(frame.start_cost);
        let exclusive = inclusive.saturating_sub(frame.child_cost);
        *self.contract_costs.entry(frame.contract).or_insert(0) += exclusive;
        if let Some(parent) = self.contract_meter_frames.last_mut() {
            parent.child_cost = parent.child_cost.saturating_add(inclusive);
        }
    }
}

pub(crate) fn encode_vm_value(value: &VmValue) -> Result<Vec<u8>, VmExecutionError> {
    serde_json::to_vec(&vm_value_to_json(value)?)
        .map_err(|error| VmExecutionError::new(error.to_string()))
}

fn vm_value_to_json(value: &VmValue) -> Result<Value, VmExecutionError> {
    if matches!(value, VmValue::Reference(_)) {
        return vm_value_to_json(&value.detached()?);
    }
    Ok(match value {
        VmValue::None => Value::Null,
        VmValue::Bool(value) => Value::Bool(*value),
        VmValue::Int(value) => {
            if let Some(number) = value.to_i64().filter(|_| value.bits() <= 53) {
                Value::Number(number.into())
            } else {
                let mut object = Map::new();
                object.insert("__big_int__".to_owned(), Value::String(value.to_string()));
                Value::Object(object)
            }
        }
        VmValue::Decimal(value) => {
            let mut object = Map::new();
            object.insert("__fixed__".to_owned(), Value::String(value.to_string()));
            Value::Object(object)
        }
        VmValue::DateTime(value) => {
            let mut object = Map::new();
            object.insert(
                "__time__".to_owned(),
                Value::Array(vec![
                    Value::Number(value.year().into()),
                    Value::Number(value.month().into()),
                    Value::Number(value.day().into()),
                    Value::Number(value.hour().into()),
                    Value::Number(value.minute().into()),
                    Value::Number(value.second().into()),
                    Value::Number(value.microsecond().into()),
                ]),
            );
            Value::Object(object)
        }
        VmValue::TimeDelta(value) => {
            let (days, seconds) = python_timedelta_parts(value.seconds());
            let mut object = Map::new();
            object.insert(
                "__delta__".to_owned(),
                Value::Array(vec![
                    Value::Number(days.into()),
                    Value::Number(seconds.into()),
                ]),
            );
            Value::Object(object)
        }
        VmValue::String(value) => Value::String(value.clone()),
        VmValue::Bytes(value) => {
            let mut object = Map::new();
            object.insert("__bytes__".to_owned(), Value::String(hex::encode(value)));
            Value::Object(object)
        }
        VmValue::ByteArray(value) => {
            let mut object = Map::new();
            object.insert(
                "__bytearray__".to_owned(),
                Value::String(hex::encode(value)),
            );
            Value::Object(object)
        }
        VmValue::Set(_) | VmValue::FrozenSet(_) => {
            crate::set_member_codec::encode_set_value(value)?
        }
        VmValue::List(values) | VmValue::Tuple(values) => Value::Array(
            values
                .iter()
                .map(vm_value_to_json)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        VmValue::Dict(entries) => {
            let mut object = Map::new();
            for (key, value) in entries {
                object.insert(vm_json_object_key(key)?, vm_value_to_json(value)?);
            }
            Value::Object(object)
        }
        other => {
            return Err(VmExecutionError::new(format!(
                "unsupported metering encode value '{}'",
                other.type_name()
            )))
        }
    })
}

fn vm_json_object_key(value: &VmValue) -> Result<String, VmExecutionError> {
    let value = &value.snapshot();
    Ok(match value {
        VmValue::String(value) => value.clone(),
        VmValue::Bool(value) => {
            if *value {
                "true".to_owned()
            } else {
                "false".to_owned()
            }
        }
        VmValue::None => "null".to_owned(),
        VmValue::Int(value) => value.to_string(),
        VmValue::Decimal(value) => value.to_string(),
        VmValue::DateTime(value) => value.to_string(),
        VmValue::TimeDelta(value) => value.to_string(),
        other => other.python_repr(),
    })
}

fn python_timedelta_parts(raw_seconds: i64) -> (i64, i64) {
    let days = raw_seconds.div_euclid(86_400);
    let seconds = raw_seconds.rem_euclid(86_400);
    (days, seconds)
}

#[cfg(test)]
mod tests {
    use super::{
        VmBudget, VmMeter, VmMeterConfig, VM_GAS_CROSS_CONTRACT_CALL_BASE,
        VM_GAS_CROSS_CONTRACT_CALL_REPEAT,
    };
    use crate::protocols::{P1, TEST_P2};

    const VM_TRANSACTION_BASE_CHI: u64 = 5;
    const VM_TRANSACTION_BASE_CHI_RAW: u64 = VM_TRANSACTION_BASE_CHI * 1_000;

    fn launch(chi_budget_raw: u64) -> VmBudget {
        VmBudget::new(chi_budget_raw, &P1.rules)
    }

    #[test]
    fn set_metering_uses_lossless_typed_members_and_utf8_bytes() {
        use crate::{VmDecimal, VmValue};
        let value = VmValue::Set(vec![VmValue::Tuple(vec![
            VmValue::String("雪".into()),
            VmValue::Decimal(VmDecimal::from_str_literal("1.23").unwrap()),
        ])]);
        let encoded = super::encode_vm_value(&value).unwrap();
        let expected = serde_json::json!({"__set__": {
            "codec": "xian-set-1",
            "items": [["tuple", [["str", "雪"], ["fixed", "1230000000000000000000000000000"]]]]
        }});
        assert_eq!(encoded, serde_json::to_vec(&expected).unwrap());
        assert!(encoded
            .windows("雪".len())
            .any(|bytes| bytes == "雪".as_bytes()));
        // Non-set serialization retains the existing wire shape.
        assert_eq!(
            super::encode_vm_value(&VmValue::Tuple(vec![VmValue::Int(3.into())])).unwrap(),
            b"[3]"
        );
    }

    #[test]
    fn disabled_meter_still_reports_base_chi_and_fixed_overhead() {
        let mut meter = VmMeter::new(VmMeterConfig {
            enabled: false,
            transaction_size_bytes: 0,
        });

        let contract_costs = meter.finalize_contracts(Some("currency"));
        let stats = meter.execution_stats(contract_costs.clone());

        assert_eq!(stats.raw_cost, 0);
        assert_eq!(stats.chi_used, VM_TRANSACTION_BASE_CHI);
        assert_eq!(
            contract_costs.get("currency"),
            Some(&VM_TRANSACTION_BASE_CHI_RAW)
        );
        assert_eq!(
            stats.contract_costs.get("currency"),
            Some(&VM_TRANSACTION_BASE_CHI_RAW)
        );
    }

    #[test]
    fn cross_contract_dispatch_keeps_fixed_cost_without_repeat_surcharge() {
        assert_eq!(VM_GAS_CROSS_CONTRACT_CALL_BASE, 10_000);
        assert_eq!(VM_GAS_CROSS_CONTRACT_CALL_REPEAT, 0);
    }

    #[test]
    fn zero_and_oversized_budgets_enforce_the_ceiling() {
        let ceiling = 1_000_000;
        assert_eq!(super::XIAN_VM_MAX_TRANSACTION_CHI, ceiling);
        // Work may cost what makes the chi used (with the base) the ceiling.
        let work = (ceiling - VM_TRANSACTION_BASE_CHI) * 1_000 + 999;
        for supplied in [0, ceiling * 2_000] {
            let budget = launch(supplied);
            assert_eq!(budget.limit(), ceiling * 1_000);
            assert!(budget.charge(work).is_ok());
            assert!(budget.charge(1).is_err());
        }
    }

    #[test]
    fn the_v2_base_chi_counts_against_the_supplied_chi() {
        // 20 chi supplied: the chi used (raw / 1000 + 5) may reach 20.
        let budget = launch(20_000);
        assert!(budget.charge(14_000).is_ok());
        assert!(budget.charge(1_999).is_ok());
        assert_eq!(budget.charge(1).unwrap_err().to_string(), "Out of chi.");
        // Below the base charge no work fits.
        let tiny = launch(5_000);
        assert!(tiny.charge(999).is_ok());
        assert!(tiny.charge(1).is_err());
        let none = launch(4_000);
        assert!(none.charge(1).is_err());
    }

    #[test]
    fn the_base_chi_is_the_protocols() {
        assert_eq!(P1.rules.transaction_base_chi, VM_TRANSACTION_BASE_CHI);
        // 20 chi supplied under a base of 6: the work may cost 14 chi.
        let budget = VmBudget::new(20_000, &TEST_P2.rules);
        assert!(budget.charge(14_999).is_ok());
        assert!(budget.charge(1).is_err());
        let mut meter = VmMeter::with_budget(VmMeterConfig::default(), budget);
        let costs = meter.finalize_contracts(Some("currency"));
        assert_eq!(costs["currency"], 6_000);
        assert_eq!(meter.execution_stats(costs).chi_used, 6);
    }

    #[test]
    fn scanned_entries_pay_a_fixed_cost_on_top_of_their_bytes() {
        let meter = || {
            VmMeter::new(VmMeterConfig {
                enabled: true,
                transaction_size_bytes: 0,
            })
        };
        let value = crate::VmValue::Int(1.into());
        let (mut read, mut scanned) = (meter(), meter());
        read.charge_read("con.h:k", &value).unwrap();
        scanned.charge_scan_entry("con.h:k", &value).unwrap();
        assert!(read.raw_cost > 0);
        assert_eq!(
            scanned.raw_cost,
            read.raw_cost + super::VM_GAS_HASH_SCAN_ENTRY
        );
    }

    #[test]
    fn nested_calls_credit_only_their_own_work() {
        let mut meter = VmMeter::new(VmMeterConfig {
            enabled: true,
            ..VmMeterConfig::default()
        });
        meter.begin_contract_metering("a");
        meter.charge_execution_cost(100).unwrap();
        for _ in 0..2 {
            meter.enter_contract_metering("b");
            meter.charge_execution_cost(20).unwrap();
            meter.enter_contract_metering("c");
            meter.charge_execution_cost(3).unwrap();
            meter.exit_contract_metering();
            meter.charge_execution_cost(5).unwrap();
            meter.exit_contract_metering();
        }
        let costs = meter.finalize_contracts(None);
        assert_eq!(costs["a"], 100);
        assert_eq!(costs["b"], 50);
        assert_eq!(costs["c"], 6);
        assert_eq!(costs.values().sum::<u64>(), meter.raw_cost);
    }

    #[test]
    fn nested_meters_and_host_costs_share_one_budget() {
        let budget = launch(25_000);
        let config = VmMeterConfig {
            enabled: true,
            transaction_size_bytes: 0,
        };
        let mut parent = VmMeter::with_budget(config.clone(), budget.clone());
        let mut child = VmMeter::with_budget(config, budget.clone());
        parent.charge(10_000).unwrap();
        child.charge(10_000).unwrap();
        // 20 chi of work and the 5 base chi fill the 25 chi budget.
        budget.charge(999).unwrap();
        assert!(parent.charge(1).is_err());
        assert_eq!(parent.raw_cost, 10_001);
        assert_eq!(child.raw_cost, 10_000);
    }

    #[test]
    fn contract_writes_use_one_byte_budget_across_executors() {
        let config = VmMeterConfig {
            enabled: true,
            ..VmMeterConfig::default()
        };
        let budget = launch(0);
        let mut parent = VmMeter::with_budget(config.clone(), budget.clone());
        let mut child = VmMeter::with_budget(config, budget);
        // Two quotes, the key and a final one-byte integer fit below the limit.
        let text = crate::VmValue::String("x".repeat(super::VM_WRITE_MAX_BYTES - 6));
        parent.charge_write("k", &text).unwrap();
        child
            .charge_write("k", &crate::VmValue::Int(1.into()))
            .unwrap();
        // Even the smallest key-value charge now reaches the exclusive cap.
        assert!(parent
            .charge_write("", &crate::VmValue::Int(1.into()))
            .is_err());
    }

    #[test]
    fn a_return_value_is_priced_and_capped_like_a_write() {
        let meter = || {
            VmMeter::new(VmMeterConfig {
                enabled: true,
                transaction_size_bytes: 0,
            })
        };
        // The receipt carries the return value as the state carries a write.
        let value = crate::VmValue::String("r".repeat(1_000));
        let mut returned = meter();
        returned.charge_return_value(&value).unwrap();
        assert_eq!(returned.raw_cost, 1_002 * super::VM_WRITE_COST_PER_BYTE);
        // The cap counts the encoded bytes (the text and its two quotes).
        let largest = crate::VmValue::String("r".repeat(super::VM_WRITE_MAX_BYTES - 3));
        assert!(meter().charge_return_value(&largest).is_ok());
        let oversized = crate::VmValue::String("r".repeat(super::VM_WRITE_MAX_BYTES - 2));
        let mut refused = meter();
        assert_eq!(
            refused
                .charge_return_value(&oversized)
                .unwrap_err()
                .to_string(),
            "You have exceeded the maximum return value size per transaction!"
        );
        assert_eq!(refused.raw_cost, 0);
    }

    #[test]
    fn budget_overflow_is_rejected() {
        let budget = launch(0);
        assert!(budget.charge(u64::MAX).is_err());
        assert_eq!(
            budget.charge(1).unwrap_err().to_string(),
            "chi metering overflow"
        );
    }
}
