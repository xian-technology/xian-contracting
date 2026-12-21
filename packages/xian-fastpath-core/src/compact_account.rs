//! Strict spends carry a tag, authorization frame, optional native pay record
//! and canonical JSON header. ABCI verifies the reconstructed payload.
use crate::{canonical_json, AdmissionError, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

pub const TAG: &[u8] = b"XIAN\x01";
pub const MAX_PAYLOAD_BYTES: usize = 131_072;
pub const FRAME_BYTES: usize = 3401;
/// The hybrid account frame: this tag, a u64 epoch and both signatures.
pub const FRAME_TAG: &[u8] = b"XIAN-ACCOUNT-AUTH\0\x01\x01";

pub struct CompactAccount<'a> {
    pub payload: Value,
    pub header_bytes: &'a [u8],
    pub signature: &'a [u8],
}

impl CompactAccount<'_> {
    pub fn into_document(self) -> Value {
        json!({"payload": self.payload, "metadata": {
            "tx_format": crate::ACCOUNT_TX_FORMAT,
            "auth": {"scheme": "ed25519_ml_dsa_65_v1", "signature": hex::encode(self.signature)}
        }})
    }
}

pub const PAY_MAGIC: &[u8] = b"XMP1\x02";
pub const PAY_BYTES: usize = 97_241;

// The fixed-size record precedes a small canonical JSON header. A payment
// has exactly one wire representation. Restore its signed argument for
// account verification and execution without changing the contract ABI.
fn decode_payload(body: &[u8]) -> Result<(Value, &[u8])> {
    let (record, header) = if body.starts_with(PAY_MAGIC) {
        body.split_at_checked(PAY_BYTES)
            .ok_or_else(|| AdmissionError::new("Truncated private payment"))?
    } else {
        (&[][..], body)
    };
    let mut payload: Value = serde_json::from_slice(header).map_err(crate::json_parse_error)?;
    if canonical_json(&payload)?.as_bytes() != header {
        return Err(AdmissionError::new("Transaction bytes are not canonical"));
    }
    let pay = payload["contract"] == "con_native_shielded_pool" && payload["function"] == "pay";
    if pay {
        restore_payment(&mut payload, header.len(), record)?;
    } else if !record.is_empty() {
        return Err(AdmissionError::new("Unexpected private payment record"));
    }
    Ok((payload, header))
}

fn restore_payment(payload: &mut Value, header_len: usize, record: &[u8]) -> Result<()> {
    if record.is_empty() || header_len + PAY_BYTES.div_ceil(3) * 4 > MAX_PAYLOAD_BYTES {
        return Err(AdmissionError::new("Invalid binary payment length"));
    }
    let args = payload["kwargs"]
        .as_object_mut()
        .filter(|args| args.len() == 1 && args.get("record").and_then(Value::as_str) == Some(""))
        .ok_or_else(|| AdmissionError::new("Invalid private payment arguments"))?;
    args.insert("record".into(), Value::String(STANDARD.encode(record)));
    Ok(())
}

pub fn decode(raw: &[u8]) -> Result<CompactAccount<'_>> {
    let body = raw
        .strip_prefix(TAG)
        .ok_or_else(|| AdmissionError::new("Invalid account wire tag"))?;
    if !(FRAME_BYTES + 1..=FRAME_BYTES + MAX_PAYLOAD_BYTES).contains(&body.len()) {
        return Err(AdmissionError::new(
            "Invalid compact account transaction length",
        ));
    }
    let (signature, header_bytes) = body.split_at(FRAME_BYTES);
    if !signature.starts_with(FRAME_TAG) {
        return Err(AdmissionError::new("Invalid account signature frame"));
    }
    let (payload, header_bytes) = decode_payload(header_bytes)?;
    if payload["contract"] == "_accounts" {
        return Err(AdmissionError::new(
            "Account transitions require lifecycle encoding",
        ));
    }
    Ok(CompactAccount {
        payload,
        header_bytes,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payment_has_one_encoding_bound_to_the_native_pay_call() {
        let mut frame = [TAG, FRAME_TAG].concat();
        frame.resize(TAG.len() + FRAME_BYTES, 0);
        let mut record = b"XMP1\x02".to_vec();
        record.resize(97_241, 0xff);
        let header =
            br#"{"contract":"con_native_shielded_pool","function":"pay","kwargs":{"record":""}}"#;
        let wire = [&frame[..], &record, header].concat();
        let payment = decode(&wire).expect("binary payment");
        let text = payment.payload["kwargs"]["record"].as_str().unwrap();
        assert_eq!(text.len(), 129_656);
        assert!(text.starts_with("WE1QMQ"));
        let signed = canonical_json(&payment.payload).unwrap();
        assert!(decode(&[&frame[..], signed.as_bytes()].concat()).is_err());
        for malformed in [
            [&frame[..], &record[..97_240], header].concat(),
            [&frame[..], &record, br#"{"contract":"other","function":"pay","kwargs":{"record":""}}"#].concat(),
            [&frame[..], &record, br#"{"contract":"con_native_shielded_pool","function":"pay","kwargs":{"record":"x"}}"#].concat(),
            [&wire[..], b" "].concat(),
        ] {
            assert!(decode(&malformed).is_err());
        }
    }
}
