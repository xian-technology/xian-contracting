//! JSON documents that contain V2 values alongside ordinary metadata.
use super::{corrupt, Decoder, Parser, Result, VmValue};
use std::borrow::Cow;

/// Read a wire JSON file with V2 number grammar and Python object ordering.
/// Preserve tags for canonical hashing. Decode each actual state value with
/// `decode_stored_value` before applying a change.
pub fn parse_wire_json(data: &[u8]) -> Result<VmValue> {
    let text = file_text(data)?;
    let document = Parser::new(text.strip_prefix('\u{feff}').unwrap_or(&text)).document()?;
    Decoder::<false>::default().value(&document)
}

// json.loads(bytes) detects UTF-16/32 from a BOM or the zero bytes in the
// initial ASCII JSON token. Only file input has this rule. LMDB stays UTF-8.
fn file_text(data: &[u8]) -> Result<Cow<'_, str>> {
    let decoded = match data {
        [0, 0, _, _, ..] => utf32(data, u32::from_be_bytes),
        [0xff, 0xfe, 0, 0, ..] | [_, 0, 0, 0, ..] => utf32(data, u32::from_le_bytes),
        [0xfe, 0xff, ..] | [0, _, ..] => utf16(data, u16::from_be_bytes),
        [0xff, 0xfe, ..] | [_, 0, ..] => utf16(data, u16::from_le_bytes),
        _ => {
            return std::str::from_utf8(data)
                .map(Cow::Borrowed)
                .map_err(|_| corrupt("invalid UTF-8 in wire JSON"))
        }
    }?;
    Ok(Cow::Owned(decoded))
}

fn units<const N: usize>(data: &[u8]) -> Result<&[[u8; N]]> {
    let (chunks, rest) = data.as_chunks::<N>();
    if !rest.is_empty() {
        return Err(corrupt("incomplete code unit in wire JSON"));
    }
    Ok(chunks)
}

fn utf16(data: &[u8], read: fn([u8; 2]) -> u16) -> Result<String> {
    char::decode_utf16(units(data)?.iter().copied().map(read))
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| corrupt("invalid UTF-16 in wire JSON"))
}

fn utf32(data: &[u8], read: fn([u8; 4]) -> u32) -> Result<String> {
    units(data)?
        .iter()
        .copied()
        .map(read)
        .map(char::from_u32)
        .collect::<Option<_>>()
        .ok_or_else(|| corrupt("invalid UTF-32 in wire JSON"))
}
