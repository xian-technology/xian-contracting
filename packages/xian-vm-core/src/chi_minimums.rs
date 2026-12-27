//! The chain's metered chi minimum (`__chi_minimums`): a flat floor and a
//! charge per signed wire byte. Node admission, block preparation and
//! simulation all apply this one rule.
use crate::{VmValue, XIAN_VM_MAX_TRANSACTION_CHI};
use num_traits::ToPrimitive;

pub const CHI_MINIMUMS_KEY: &str = "__chi_minimums";
/// One chi then covers a whole block's worth of signed bytes.
pub const MAX_BYTES_PER_CHI: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChiMinimums {
    min_tx_chi: u64,
    bytes_per_chi: u64,
}

impl ChiMinimums {
    pub fn new(min_tx_chi: u64, bytes_per_chi: u64) -> Result<Self, String> {
        if !(1..=XIAN_VM_MAX_TRANSACTION_CHI).contains(&min_tx_chi) {
            return Err(format!(
                "min_tx_chi must be an integer from 1 to {XIAN_VM_MAX_TRANSACTION_CHI}"
            ));
        }
        if !(1..=MAX_BYTES_PER_CHI).contains(&bytes_per_chi) {
            return Err(format!(
                "bytes_per_chi must be an integer from 1 to {MAX_BYTES_PER_CHI}"
            ));
        }
        Ok(Self {
            min_tx_chi,
            bytes_per_chi,
        })
    }

    /// Read the stored record: exactly these two integer fields.
    pub fn parse(value: &VmValue) -> Result<Self, String> {
        let invalid = || format!("invalid chain chi minimums ({CHI_MINIMUMS_KEY})");
        let VmValue::Dict(entries) = value else {
            return Err(invalid());
        };
        let field = |name: &str| {
            entries.iter().find_map(|(key, value)| {
                matches!(key, VmValue::String(key) if key == name).then_some(value)
            })
        };
        let (Some(min_tx_chi), Some(bytes_per_chi), 2) =
            (field("min_tx_chi"), field("bytes_per_chi"), entries.len())
        else {
            return Err(invalid());
        };
        Self::new(count(min_tx_chi), count(bytes_per_chi))
    }

    /// The floor must fit the chain's per-transaction cap.
    pub fn check_cap(&self, max_tx_chi: u64) -> Result<(), String> {
        if self.min_tx_chi > max_tx_chi {
            return Err("min_tx_chi exceeds max_tx_chi".into());
        }
        Ok(())
    }

    /// The chi a transaction of `wire_len` charged bytes must supply (the wire
    /// without the keys of an opening, see `compact_account::charged_bytes`).
    pub fn required(&self, wire_len: usize) -> u64 {
        self.min_tx_chi
            .max((wire_len as u64).div_ceil(self.bytes_per_chi))
    }

    pub fn fields(&self) -> (u64, u64) {
        (self.min_tx_chi, self.bytes_per_chi)
    }
}

/// Any value that is not a `u64` integer is out of range (zero).
fn count(value: &VmValue) -> u64 {
    match value {
        VmValue::Int(number) => number.to_u64().unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigInt;

    fn record(fields: &[(&str, VmValue)]) -> VmValue {
        VmValue::Dict(
            fields
                .iter()
                .map(|(key, value)| (VmValue::String((*key).into()), value.clone()))
                .collect(),
        )
    }

    fn int(value: i128) -> VmValue {
        VmValue::Int(BigInt::from(value))
    }

    #[test]
    fn accepts_the_inclusive_bounds_and_computes_the_signed_byte_charge() {
        let largest = ChiMinimums::new(XIAN_VM_MAX_TRANSACTION_CHI, MAX_BYTES_PER_CHI).unwrap();
        assert_eq!(largest.required(0), XIAN_VM_MAX_TRANSACTION_CHI);
        let byte = ChiMinimums::new(1, 1).unwrap();
        assert_eq!([0, 1, 2].map(|n| byte.required(n)), [1, 1, 2]);
        let usual = ChiMinimums::new(250, 16).unwrap();
        assert_eq!(
            [4000, 4001, 4016, 4017].map(|n| usual.required(n)),
            [250, 251, 251, 252]
        );
        let wide = ChiMinimums::new(1, MAX_BYTES_PER_CHI).unwrap();
        assert_eq!(wide.required(8_388_609), 2);
        assert_eq!(wide.fields(), (1, MAX_BYTES_PER_CHI));
        usual.check_cap(250).unwrap();
        assert_eq!(
            usual.check_cap(249).unwrap_err(),
            "min_tx_chi exceeds max_tx_chi"
        );
    }

    #[test]
    fn refuses_values_outside_either_range() {
        for (floor, per_chi, field) in [
            (0, 16, "min_tx_chi"),
            (XIAN_VM_MAX_TRANSACTION_CHI + 1, 16, "min_tx_chi"),
            (250, 0, "bytes_per_chi"),
            (250, MAX_BYTES_PER_CHI + 1, "bytes_per_chi"),
        ] {
            let error = ChiMinimums::new(floor, per_chi).unwrap_err();
            assert!(error.starts_with(field), "{error}");
        }
    }

    #[test]
    fn parses_exactly_the_two_integer_fields() {
        let (floor, per_chi) = (("min_tx_chi", int(250)), ("bytes_per_chi", int(16)));
        let parsed = ChiMinimums::parse(&record(&[per_chi.clone(), floor.clone()])).unwrap();
        assert_eq!(parsed, ChiMinimums::new(250, 16).unwrap());
        let shape = "invalid chain chi minimums (__chi_minimums)";
        for value in [
            VmValue::None,
            VmValue::List(vec![int(250), int(16)]),
            record(std::slice::from_ref(&floor)),
            record(&[floor.clone(), floor.clone()]),
            record(&[floor.clone(), per_chi.clone(), ("extra", int(0))]),
        ] {
            assert_eq!(ChiMinimums::parse(&value).unwrap_err(), shape);
        }
        for (name, value) in [
            ("min_tx_chi", VmValue::Bool(true)),
            ("min_tx_chi", int(-1)),
            ("min_tx_chi", int(1 << 64)),
            ("min_tx_chi", VmValue::String("250".into())),
            ("bytes_per_chi", int((1 << 64) + 16)),
        ] {
            let fields = [floor.clone(), per_chi.clone()]
                .map(|(key, old)| (key, if key == name { value.clone() } else { old }));
            let error = ChiMinimums::parse(&record(&fields)).unwrap_err();
            assert!(error.starts_with(name), "{error}");
        }
    }
}
