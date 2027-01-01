//! Strict spends carry a tag, authorization frame, optional native pool record
//! and canonical JSON header. The first spend of an account also carries its
//! public keys. ABCI verifies the reconstructed payload.
use crate::{canonical_json, AdmissionError, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

/// A spend by an account whose keys the chain knows.
pub const TAG: &[u8] = b"XIAN\x01";
/// An opening: the first spend of an account. It carries the public keys that
/// its sender address commits to, between the frame and the body.
pub const OPENING_TAG: &[u8] = b"XIAN\x02";
pub const MAX_PAYLOAD_BYTES: usize = 131_072;
pub const FRAME_BYTES: usize = 3401;
/// The hybrid account frame: this tag, a u64 epoch and both signatures.
pub const FRAME_TAG: &[u8] = b"XIAN-ACCOUNT-AUTH\0\x01\x01";

pub const OPENING_SCHEME: &str = "xian_account_opening_v1";
/// One hybrid pair: an Ed25519 key, then an ML-DSA-65 key.
pub const PAIR_BYTES: usize = 32 + 1952;
/// The active pair, then the recovery pair.
pub const OPENING_KEY_BYTES: usize = 2 * PAIR_BYTES;

/// Whether `raw` is an opening or an ordinary compact spend.
pub fn is_compact(raw: &[u8]) -> bool {
    raw.starts_with(TAG) || raw.starts_with(OPENING_TAG)
}

/// The public keys an opening carries, by their fixed place alone. Only
/// [`decode`] ties them to the sender.
pub fn opening_keys(raw: &[u8]) -> Option<&[u8; OPENING_KEY_BYTES]> {
    raw.strip_prefix(OPENING_TAG)?
        .get(FRAME_BYTES..)?
        .first_chunk()
}

/// The transaction bytes a sender pays for. The keys of an opening are free,
/// so a first transaction costs what every later one costs.
pub fn charged_bytes(raw: &[u8]) -> usize {
    raw.len() - opening_keys(raw).map_or(0, |keys| keys.len())
}

/// The self-certifying address of a new account.
pub fn account_address(keys: &[u8; OPENING_KEY_BYTES]) -> String {
    let mut hash = Sha3_256::new();
    hash.update(b"XIAN_ACCOUNT_ADDRESS_V1\0");
    hash.update(keys);
    hex::encode(hash.finalize())
}

pub struct CompactAccount<'a> {
    pub payload: Value,
    pub header_bytes: &'a [u8],
    pub signature: &'a [u8],
    opening: bool,
}

impl CompactAccount<'_> {
    /// The scheme names the signing role. The document leaves out the keys of
    /// an opening: the chain state holds them.
    pub fn into_document(self) -> Value {
        let scheme = if self.opening {
            OPENING_SCHEME
        } else {
            "ed25519_ml_dsa_65_v1"
        };
        json!({"payload": self.payload, "metadata": {
            "tx_format": crate::ACCOUNT_TX_FORMAT,
            "auth": {"scheme": scheme, "signature": hex::encode(self.signature)}
        }})
    }
}

pub const PAY_MAGIC: &[u8] = b"XMP1\x02";
pub const PAY_BYTES: usize = 97_241;
const RECORDS: [(&str, &[u8], usize); 3] = [
    ("deposit", b"XMP1\x01", 20_281),
    ("pay", PAY_MAGIC, PAY_BYTES),
    ("withdraw", b"XMP1\x03", 97_742),
];

/// Strict pool calls have a single binary representation, also used to price simulation.
pub fn pool_record(contract: &str, function: &str) -> Option<(&'static [u8], usize)> {
    if contract != "con_native_shielded_pool" {
        return None;
    }
    RECORDS.iter().find(|r| r.0 == function).map(|r| (r.1, r.2))
}

// The fixed-size record precedes a small canonical JSON header. A payment
// has exactly one wire representation. Restore its signed argument for
// account verification and execution without changing the contract ABI.
fn decode_payload(body: &[u8]) -> Result<(Value, &[u8])> {
    let (record, header) =
        if let Some((_, _, size)) = RECORDS.iter().find(|r| body.starts_with(r.1)) {
            body.split_at_checked(*size)
                .ok_or_else(|| AdmissionError::new("Truncated private payment"))?
        } else {
            (&[][..], body)
        };
    let mut payload: Value = serde_json::from_slice(header).map_err(crate::json_parse_error)?;
    if canonical_json(&payload)?.as_bytes() != header {
        return Err(AdmissionError::new("Transaction bytes are not canonical"));
    }
    if let Some((magic, _)) = pool_record(
        payload["contract"].as_str().unwrap_or_default(),
        payload["function"].as_str().unwrap_or_default(),
    ) {
        if !record.starts_with(magic) {
            return Err(AdmissionError::new("Invalid binary payment length"));
        }
        restore_payment(&mut payload, header.len(), record)?;
    } else if !record.is_empty() {
        return Err(AdmissionError::new("Unexpected private payment record"));
    }
    Ok((payload, header))
}

fn restore_payment(payload: &mut Value, header_len: usize, record: &[u8]) -> Result<()> {
    if header_len + record.len().div_ceil(3) * 4 > MAX_PAYLOAD_BYTES {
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
    if !is_compact(raw) {
        return Err(AdmissionError::new("Invalid account wire tag"));
    }
    let opening = raw.starts_with(OPENING_TAG);
    let body = &raw[TAG.len()..];
    let key_bytes = if opening { OPENING_KEY_BYTES } else { 0 };
    if !(FRAME_BYTES + 1..=FRAME_BYTES + MAX_PAYLOAD_BYTES)
        .contains(&body.len().saturating_sub(key_bytes))
    {
        return Err(AdmissionError::new(
            "Invalid compact account transaction length",
        ));
    }
    let (signature, rest) = body.split_at(FRAME_BYTES);
    if !signature.starts_with(FRAME_TAG) {
        return Err(AdmissionError::new("Invalid account signature frame"));
    }
    let (payload, header_bytes) = decode_payload(&rest[key_bytes..])?;
    if payload["contract"] == "_accounts" {
        return Err(AdmissionError::new(
            "Account transitions require lifecycle encoding",
        ));
    }
    if let Some(keys) = opening_keys(raw) {
        require_own_keys(&payload, keys)?;
    }
    Ok(CompactAccount {
        payload,
        header_bytes,
        signature,
        opening,
    })
}

/// Nobody can open an address with keys it does not commit to. A listed old
/// address is itself a key, so no keys open it either.
fn require_own_keys(payload: &Value, keys: &[u8; OPENING_KEY_BYTES]) -> Result<()> {
    if payload["sender"] != account_address(keys) {
        return Err(AdmissionError::new(
            "The sender is not the address of the carried account keys",
        ));
    }
    let (active, recovery) = keys.split_at(PAIR_BYTES);
    if active[..32] == recovery[..32] || active[32..] == recovery[32..] {
        return Err(AdmissionError::new(
            "Active and recovery keys must be distinct",
        ));
    }
    Ok(())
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

    #[test]
    fn rejects_other_operations_and_json_aliases_for_every_binary_pool_record() {
        let mut frame = [TAG, FRAME_TAG].concat();
        frame.resize(TAG.len() + FRAME_BYTES, 0);
        for (function, magic, size) in RECORDS {
            let mut raw = magic.to_vec();
            raw.resize(size, 1);
            for (method, _, _) in RECORDS {
                let call = json!({"contract":"con_native_shielded_pool","function":method,"kwargs":{"record":""}});
                let header = canonical_json(&call).unwrap();
                let wire = [&frame[..], &raw, header.as_bytes()].concat();
                if method != function {
                    assert!(decode(&wire).is_err());
                    continue;
                }
                let restored = decode(&wire).unwrap().payload;
                assert_eq!(restored["kwargs"]["record"], STANDARD.encode(&raw));
                let alias = canonical_json(&restored).unwrap();
                assert!(decode(&[&frame[..], alias.as_bytes()].concat()).is_err());
            }
        }
    }

    /// The keys of a test account: every key filled with its own byte.
    fn keys(fill: [u8; 4]) -> [u8; OPENING_KEY_BYTES] {
        let sizes = [32, 1952, 32, 1952];
        let bytes: Vec<u8> = fill
            .iter()
            .zip(sizes)
            .flat_map(|(byte, size)| vec![*byte; size])
            .collect();
        bytes.try_into().unwrap()
    }

    fn opening(keys: &[u8], sender: &str, contract: &str) -> Vec<u8> {
        let mut raw = [OPENING_TAG, FRAME_TAG].concat();
        raw.resize(TAG.len() + FRAME_BYTES, 0);
        raw.extend_from_slice(keys);
        let payload = json!({"contract": contract, "sender": sender});
        raw.extend_from_slice(canonical_json(&payload).unwrap().as_bytes());
        raw
    }

    fn refusal(raw: &[u8]) -> String {
        decode(raw).err().expect("a refusal").message().to_owned()
    }

    #[test]
    fn an_opening_belongs_to_the_address_of_its_keys() {
        let keys = keys([1, 3, 2, 4]);
        let sender = account_address(&keys);
        let raw = opening(&keys, &sender, "currency");
        let document = decode(&raw).unwrap().into_document();
        assert_eq!(document["payload"]["sender"], sender);
        assert_eq!(document["metadata"]["auth"]["scheme"], OPENING_SCHEME);
        assert_eq!(opening_keys(&raw), Some(&keys));
        let foreign = "The sender is not the address of the carried account keys";
        assert_eq!(
            refusal(&opening(&keys, &"ab".repeat(32), "currency")),
            foreign
        );
        let mut changed = raw.clone();
        changed[TAG.len() + FRAME_BYTES + OPENING_KEY_BYTES - 1] ^= 1;
        assert_eq!(refusal(&changed), foreign);
        assert_eq!(
            refusal(&opening(&keys, &sender, "_accounts")),
            "Account transitions require lifecycle encoding"
        );
    }

    #[test]
    fn an_opening_needs_two_different_pairs() {
        for fill in [[1, 3, 1, 4], [1, 3, 2, 3]] {
            let keys = keys(fill);
            assert_eq!(
                refusal(&opening(&keys, &account_address(&keys), "currency")),
                "Active and recovery keys must be distinct"
            );
        }
    }

    #[test]
    fn the_keys_of_an_opening_are_free_and_part_of_no_other_wire() {
        let keys = keys([1, 3, 2, 4]);
        let raw = opening(&keys, &account_address(&keys), "currency");
        let start = TAG.len() + FRAME_BYTES;
        let body = &raw[start + OPENING_KEY_BYTES..];
        let later = [TAG, &raw[TAG.len()..start], body].concat();
        assert_eq!(charged_bytes(&raw), later.len());
        assert_eq!(charged_bytes(&later), later.len());
        assert!(decode(&later).is_ok());
        assert_eq!(opening_keys(&later), None);
        // Neither tag reads the other's bytes.
        assert!(decode(&[OPENING_TAG, &later[TAG.len()..]].concat()).is_err());
        assert!(decode(&[TAG, &raw[TAG.len()..]].concat()).is_err());
        // Every truncation is refused, also inside the keys.
        for end in [
            0,
            4,
            5,
            start,
            start + 1,
            raw.len() - body.len(),
            raw.len() - 1,
        ] {
            assert!(decode(&raw[..end]).is_err(), "{end}");
        }
    }

    #[test]
    fn the_payload_limit_does_not_count_the_keys() {
        let keys = keys([1, 3, 2, 4]);
        let sender = account_address(&keys);
        let fits = |extra: usize| {
            let empty = json!({"contract": "currency", "sender": sender, "x": ""});
            let fill = MAX_PAYLOAD_BYTES + extra - canonical_json(&empty).unwrap().len();
            let payload = json!({"contract": "currency", "sender": sender, "x": "a".repeat(fill)});
            let mut raw = opening(&keys, &sender, "currency");
            raw.truncate(TAG.len() + FRAME_BYTES + OPENING_KEY_BYTES);
            raw.extend_from_slice(canonical_json(&payload).unwrap().as_bytes());
            decode(&raw).is_ok()
        };
        assert!(fits(0));
        assert!(!fits(1));
    }
}
