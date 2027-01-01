//! A block transaction's execution inputs, read from its wire bytes.
//!
//! The node admitted the bytes (`transaction_admission`); this reads what
//! execution needs from them, as the Python node built it per transaction:
//! the call (`payload`), the keyword arguments as the VM receives them
//! (`coerce_call_kwargs(decode_wire_numbers(kwargs))`, i.e. the stored-value
//! reader over their canonical JSON), the transaction context
//! (`TxProcessor.get_environment` and `_vm_context`: `__input_hash` is
//! SHA3-256 of the block nanoseconds followed by the signature, `now` the
//! block time at microsecond precision) and the canonical size
//! (`canonical_transaction_size_bytes`: the document's JSON with every
//! character outside `' '..='~'` escaped).
//!
//! `None` means bytes admission refuses (the node runs only admitted
//! transactions).
// The browser build runs single transactions: block-only parts are unused there.
#![cfg_attr(not(feature = "python-extension"), allow(dead_code))]
use crate::stored_value::decode_stored_value;
use crate::{VmDateTime, VmExecutionContext, VmValue};
use num_bigint::BigInt;
use sad_chrono::{DateTime, Datelike, Timelike};
use serde_json::{Map, Value};
use sha3::{Digest, Sha3_256};
use xian_fastpath_core::{canonical_json, compact_account, decode_transaction};

const NANOS_PER_SECOND: i64 = 1_000_000_000;

/// One transaction's inputs, as the Python node converted them.
pub struct PreparedTx {
    pub(crate) private_frame: Option<Box<[u8]>>,
    pub(crate) sender: String,
    pub(crate) contract: String,
    pub(crate) function: String,
    pub(crate) kwargs: Vec<(String, VmValue)>,
    /// signer, caller, this, entry, submission name and block context; the
    /// owner is read by the executor.
    pub(crate) context: VmExecutionContext,
    pub(crate) minimum_chi: u64,
    pub(crate) chi_budget: BigInt,
    pub(crate) size_bytes: usize,
    /// Set only by the node's dedicated, authenticated lifecycle entry point.
    pub(crate) transition_chi: Option<u64>,
    /// The record of the keys that an opening carries. The chain stores it once
    /// the fee is paid, whatever the call does.
    pub(crate) opening: Option<VmValue>,
}

/// What every transaction of a block shares (`current_block_meta`).
#[derive(Clone, Debug)]
pub struct BlockMeta {
    /// The block time in nanoseconds since the epoch.
    pub nanos: i64,
    pub height: VmValue,
    pub hash: VmValue,
    pub chain_id: VmValue,
}

/// The transaction `raw` as the block executor runs it, or `None` for bytes
/// admission refuses.
pub fn prepared_tx(raw: &[u8], meta: &BlockMeta) -> Option<PreparedTx> {
    if compact_account::is_compact(raw) {
        let compact = compact_account::decode(raw).ok()?;
        let tx = prepare(
            compact.payload.as_object()?,
            &hex::encode(compact.signature),
            compact_account::charged_bytes(raw),
            meta,
            None,
        )?;
        return Some(tx.carrying_keys(raw));
    }
    let decoded = decode_transaction(raw).ok()?;
    prepare_document(&decoded.document, ascii_json_size(&decoded.text), meta)
}

/// A structural cache hit for these exact bytes avoids a second JSON parse.
/// The legacy metered size counts ASCII escapes, the compact size counts the
/// wire without the keys of an opening.
#[cfg(any(feature = "python-extension", feature = "validator"))]
pub fn prepared_cached_tx(raw: &[u8], document: &Value, meta: &BlockMeta) -> Option<PreparedTx> {
    let size = if compact_account::is_compact(raw) {
        compact_account::charged_bytes(raw)
    } else {
        ascii_json_size(std::str::from_utf8(&hex::decode(raw).ok()?).ok()?)
    };
    Some(prepare_document(document, size, meta)?.carrying_keys(raw))
}

fn prepare_document(document: &Value, size: usize, meta: &BlockMeta) -> Option<PreparedTx> {
    if document["payload"]["contract"] == "_accounts" {
        return None;
    }
    let (payload, signature) = sections(document)?;
    prepare(payload, signature, size, meta, None)
}

/// ABCI has authenticated the lifecycle proofs and the policy fee. Derive the
/// recipient and replacement record from the same signed bytes as the proofs.
pub fn prepared_transition(raw: &[u8], meta: &BlockMeta, chi: u64) -> Option<PreparedTx> {
    let decoded = decode_transaction(raw).ok()?;
    let doc = &decoded.document;
    let VmValue::String(chain_id) = &meta.chain_id else {
        return None;
    };
    xian_fastpath_core::validate_account_candidate(doc, chain_id).ok()?;
    let payload = &doc["payload"];
    if payload["contract"] != "_accounts"
        || chi == 0
        || payload["chi_supplied"].as_u64()? < chi
        || !matches!(
            payload["function"].as_str()?,
            "enroll" | "rotate" | "recover"
        )
        || payload["kwargs"].as_object()?.len() != 1
        || !payload["kwargs"]["record"].is_object()
    {
        return None;
    }
    let (payload, signature) = sections(&decoded.document)?;
    prepare(
        payload,
        signature,
        ascii_json_size(&decoded.text),
        meta,
        Some(chi),
    )
}

fn prepare(
    payload: &Map<String, Value>,
    signature: &str,
    size_bytes: usize,
    meta: &BlockMeta,
    transition_chi: Option<u64>,
) -> Option<PreparedTx> {
    let text = |key: &str| payload.get(key)?.as_str().map(str::to_owned);
    let call = ExternalCall {
        sender: text("sender")?,
        contract: text("contract")?,
        function: text("function")?,
        kwargs: call_kwargs(payload.get("kwargs")?)?,
        input_hash: input_hash(meta.nanos, signature),
    };
    call.prepare(
        meta,
        integer(payload.get("chi_supplied")?)?,
        size_bytes,
        transition_chi,
    )
}

/// The payload and signature of a document holding exactly the two.
fn sections(document: &Value) -> Option<(&Map<String, Value>, &str)> {
    let document = document
        .as_object()
        .filter(|document| document.len() == 2)?;
    let payload = document.get("payload")?.as_object()?;
    let metadata = document.get("metadata")?.as_object()?;
    let signature = match metadata.get("tx_format") {
        None if metadata.len() == 1 => metadata.get("signature")?,
        Some(format) if format == xian_fastpath_core::ACCOUNT_TX_FORMAT && metadata.len() == 2 => {
            metadata.get("auth")?.get("signature")?
        }
        _ => return None,
    }
    .as_str()?;
    Some((payload, signature))
}

/// An external entry point and the host's input hash for this execution.
#[derive(Clone)]
pub struct ExternalCall {
    pub sender: String,
    pub contract: String,
    pub function: String,
    pub kwargs: Vec<(String, VmValue)>,
    pub input_hash: String,
}

impl ExternalCall {
    pub(crate) fn prepare(
        self,
        meta: &BlockMeta,
        chi_budget: BigInt,
        size_bytes: usize,
        transition_chi: Option<u64>,
    ) -> Option<PreparedTx> {
        let context = VmExecutionContext {
            this: Some(self.contract.clone()),
            caller: Some(self.sender.clone()),
            signer: Some(self.sender.clone()),
            owner: None,
            entry: Some((self.contract.clone(), self.function.clone())),
            submission_name: submission_name(&self.contract, &self.kwargs),
            now: block_time(meta.nanos)?,
            block_num: meta.height.clone(),
            block_hash: meta.hash.clone(),
            chain_id: meta.chain_id.clone(),
            input_hash: VmValue::String(self.input_hash),
        };
        Some(PreparedTx {
            size_bytes,
            transition_chi,
            opening: None,
            private_frame: None,
            sender: self.sender,
            contract: self.contract,
            function: self.function,
            kwargs: self.kwargs,
            minimum_chi: 0,
            chi_budget,
            context,
        })
    }
}

/// A JSON integer (the budget of a node-built transaction may be any).
fn integer(value: &Value) -> Option<BigInt> {
    let number = value.as_number()?;
    number
        .as_i64()
        .map(BigInt::from)
        .or_else(|| number.as_u64().map(BigInt::from))
}

/// The keyword arguments as the VM receives them, in their JSON key order.
pub fn call_kwargs(kwargs: &Value) -> Option<Vec<(String, VmValue)>> {
    // A lone string record is already scalar text. It cannot contain a
    // typed envelope, so avoid serializing and parsing the entire record again.
    if let Some(Value::String(record)) = kwargs
        .as_object()
        .filter(|fields| fields.len() == 1)
        .and_then(|fields| fields.get("record"))
    {
        return Some(vec![("record".into(), VmValue::String(record.clone()))]);
    }
    let json = canonical_json(kwargs).ok()?;
    let VmValue::Dict(entries) = decode_stored_value(json.as_bytes()).ok()? else {
        return None;
    };
    entries
        .into_iter()
        .map(|(key, value)| match key {
            VmValue::String(key) => Some((key, value)),
            _ => None,
        })
        .collect()
}

/// The `name` argument of a call to the submission contract, when it is
/// text (revision 14: a name of another type is no submission name; the
/// deployment then refuses it).
pub(crate) fn submission_name(contract: &str, kwargs: &[(String, VmValue)]) -> Option<String> {
    if contract != "submission" {
        return None;
    }
    match kwargs.iter().find(|(key, _)| key == "name") {
        Some((_, VmValue::String(name))) => Some(name.clone()),
        _ => None,
    }
}

/// `nanoseconds_to_utc_datetime`: whole seconds in UTC, microseconds
/// truncated.
fn block_time(nanos: i64) -> Option<VmValue> {
    let seconds = nanos.div_euclid(NANOS_PER_SECOND);
    let micros = nanos.rem_euclid(NANOS_PER_SECOND) / 1_000;
    let time = DateTime::from_timestamp(seconds, 0)?.naive_utc();
    VmDateTime::new(
        i64::from(time.year()),
        i64::from(time.month()),
        i64::from(time.day()),
        i64::from(time.hour()),
        i64::from(time.minute()),
        i64::from(time.second()),
        micros,
    )
    .ok()
    .map(VmValue::DateTime)
}

/// `TxProcessor.get_timestamp_hash_from_tx`.
fn input_hash(nanos: i64, signature: &str) -> String {
    hex::encode(Sha3_256::digest(format!("{nanos}{signature}").as_bytes()))
}

/// The length of the canonical text with Python's ASCII escaping: a
/// character outside `' '..='~'` takes `\uXXXX` (two of them beyond the
/// basic plane). The canonical text has no raw control characters.
pub fn ascii_json_size(text: &str) -> usize {
    text.chars()
        .map(|character| match u32::from(character) {
            0..=0x7e => 1,
            0x7f..=0xffff => 6,
            _ => 12,
        })
        .sum()
}

#[cfg(test)]
mod tests;

impl PreparedTx {
    fn carrying_keys(mut self, raw: &[u8]) -> Self {
        self.opening =
            compact_account::opening_keys(raw).map(crate::account_policy::opening_record);
        self
    }

    /// The account whose nonce should be staged after admission.
    #[cfg(feature = "validator")]
    pub fn sender(&self) -> &str {
        &self.sender
    }

    pub fn with_minimum(mut self, minimum: u64) -> Result<Self, &'static str> {
        if minimum > 0 && self.chi_budget < BigInt::from(minimum) {
            return Err("Transaction chi_supplied is below the minimum");
        }
        self.minimum_chi = minimum;
        Ok(self)
    }
}
