//! Read-only CheckTx admission against one committed LMDB transaction.
use crate::lmdb_env::{LmdbEnv, LmdbError, Txn};
use crate::settlement::{fixed_int, Balance};
use crate::stored_value::decode_stored_value;
use crate::tx_rewards::{valid_chi_rate, CHI_RATE_KEY};
use crate::values::{decimal_scale_factor, VmDecimal, VmValue};
use num_bigint::BigInt;
use num_traits::ToPrimitive;
use serde_json::Value;

type Decision = Result<(), String>;

/// An ambiguous stored value or amount is left to the application, which
/// defines how to report irregular state and non-numeric inputs.
pub(crate) fn check(
    payload: &Value,
    expected_authority: Option<(&[u8], &[u8])>,
    environment: &LmdbEnv,
    min_chi: u64,
    max_chi: Option<u64>,
    require_balance: bool,
    check_transfer_amount: bool,
) -> Option<Decision> {
    let sender = payload["sender"].as_str()?;
    let nonce = payload["nonce"].as_u64()?;
    let supplied = payload["chi_supplied"].as_u64()?;
    environment
        .read(|state| {
            let policy = state.get(crate::account_policy::POLICY_KEY.as_bytes())?;
            let record = state.get(crate::account_policy::record_key(sender).as_bytes())?;
            if let Some((expected_record, expected_policy)) = expected_authority {
                // One snapshot covers authority, nonce, budget and fee inputs.
                if record != Some(expected_record) || policy != Some(expected_policy) {
                    return Ok(None);
                }
            } else if record.is_some() || !legacy_policy(policy) {
                return Ok(Some(Err(
                    "Account authorization requires hybrid signatures".into(),
                )));
            }
            let Some(nonce_check) = check_nonce(state, sender, nonce)? else {
                return Ok(None);
            };
            let eligibility = nonce_check.and_then(|()| check_chi(supplied, min_chi, max_chi));
            if eligibility.is_err() || !require_balance {
                return Ok(Some(eligibility));
            }
            let balance = read_value(state, &format!("currency.balances:{sender}"))?;
            let rate = read_value(state, CHI_RATE_KEY)?;
            Ok(check_affordability(
                payload,
                balance,
                rate,
                supplied,
                check_transfer_amount,
            ))
        })
        .ok()
        .flatten()
}

fn legacy_policy(raw: Option<&[u8]>) -> bool {
    raw.is_none_or(|bytes| {
        decode_stored_value(bytes)
            .is_ok_and(|value| crate::account_policy::allows_classical(Some(&value)))
    })
}

fn read_value(state: &Txn<'_>, key: &str) -> Result<Option<VmValue>, LmdbError> {
    Ok(match state.get(key.as_bytes())? {
        Some(raw) => decode_stored_value(raw).ok(),
        None => Some(VmValue::None),
    })
}

pub(crate) fn nonce_key(sender: &str) -> String {
    format!("__n.{sender}:")
}

fn check_nonce(state: &Txn<'_>, sender: &str, nonce: u64) -> Result<Option<Decision>, LmdbError> {
    // This is the committed key written by ABCI NonceStorage.key.
    Ok(match read_value(state, &nonce_key(sender))? {
        Some(VmValue::None) => Some(validate_nonce(nonce, None)),
        Some(VmValue::Int(latest)) => latest.to_u64().map(|n| validate_nonce(nonce, Some(n))),
        _ => None,
    })
}

const MAX_NONCE_JUMP: u64 = 1024;

/// Shared by committed-state admission and ABCI's ordered block checks.
/// A fresh sender has the same number of choices, beginning at zero.
pub(crate) fn validate_nonce(nonce: u64, latest: Option<u64>) -> Decision {
    let limit = match latest {
        Some(n) if nonce <= n => {
            return Err(format!(
                "Transaction nonce is invalid. Must be greater than {n}, got {nonce}"
            ));
        }
        Some(n) => n.saturating_add(MAX_NONCE_JUMP),
        None => MAX_NONCE_JUMP - 1,
    };
    if nonce > limit {
        return Err(format!(
            "Transaction nonce is invalid. Must be at most {limit}, got {nonce}"
        ));
    }
    Ok(())
}

fn check_chi(supplied: u64, min_chi: u64, max_chi: Option<u64>) -> Decision {
    let Some(limit) = max_chi else {
        return Ok(());
    };
    if supplied == 0 {
        return Err("Transaction chi_supplied must be greater than zero".into());
    }
    if supplied < min_chi {
        return Err(format!(
            "Transaction chi_supplied {supplied} is below the minimum of {min_chi} chi"
        ));
    }
    if supplied > limit {
        return Err(format!(
            "Transaction chi_supplied {supplied} exceeds the chain's per-transaction limit of {limit} chi"
        ));
    }
    Ok(())
}

fn check_affordability(
    payload: &Value,
    balance: Option<VmValue>,
    rate: Option<VmValue>,
    supplied: u64,
    check_transfer_amount: bool,
) -> Option<Decision> {
    let balance = Balance::of(Some(&balance?)).ok()?;
    let rate = valid_chi_rate(rate?)?;
    let transfer = if check_transfer_amount {
        amount_to_check(payload)?
    } else {
        None
    };
    check_payment(balance, &rate, &BigInt::from(supplied), transfer)
}

fn amount_to_check(payload: &Value) -> Option<Option<Balance>> {
    let is_transfer = payload["contract"] == "currency" && payload["function"] == "transfer";
    let amount = &payload["kwargs"]["amount"];
    if is_transfer {
        transfer_amount(amount).map(Some)
    } else if amount.is_object() {
        // The reference path decodes wrapped amount values for other calls too.
        None
    } else {
        Some(None)
    }
}

fn check_payment(
    balance: Balance,
    rate: &BigInt,
    supplied: &BigInt,
    transfer: Option<Balance>,
) -> Option<Decision> {
    if !can_pay(&balance, rate, supplied)? {
        return Some(Err(
            "Transaction sender's balance cannot cover the chi_supplied fee reservation".into(),
        ));
    }
    if let Some(amount) = transfer {
        let remaining = subtract(balance, amount)?;
        if !can_pay(&remaining, rate, supplied)? {
            return Some(Err(
                "currency.transfer amount plus the chi_supplied fee reservation exceeds the sender's balance"
                    .into(),
            ));
        }
    }
    Some(Ok(()))
}

fn transfer_amount(value: &Value) -> Option<Balance> {
    if value.is_null() {
        return Some(Balance::Int(BigInt::ZERO));
    }
    if let Some(integer) = value.as_i64() {
        return Some(Balance::Int(BigInt::from(integer)));
    }
    let wire = serde_json::to_vec(value).ok()?;
    let decoded = decode_stored_value(&wire).ok()?;
    Balance::of(Some(&decoded)).ok()
}

fn can_pay(balance: &Balance, rate: &BigInt, supplied: &BigInt) -> Option<bool> {
    match balance {
        Balance::Int(balance) => Some(balance * rate >= *supplied),
        Balance::Fixed(balance) => {
            let priced = VmDecimal::from_scaled(&balance.scaled * rate).ok()?;
            Some(priced.scaled >= supplied * decimal_scale_factor())
        }
    }
}

fn subtract(balance: Balance, amount: Balance) -> Option<Balance> {
    let remaining = match (balance, amount) {
        (Balance::Int(balance), Balance::Int(amount)) => {
            return Some(Balance::Int(balance - amount));
        }
        (balance, Balance::Int(amount)) => balance.minus(&fixed_int(&amount).ok()?),
        (balance, Balance::Fixed(amount)) => balance.minus(&amount),
    };
    remaining.ok().map(Balance::Fixed)
}
