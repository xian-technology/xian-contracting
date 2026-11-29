use base64::{engine::general_purpose::STANDARD, Engine};
use xian_matrict::references;

fn wire(op: u8, size: usize) -> Vec<u8> {
    let mut data = vec![0; size];
    data[..4].copy_from_slice(b"XMP1");
    data[4] = op;
    data
}

#[test]
fn canonical_deposit_has_no_input_refs() {
    let record = STANDARD.encode(wire(1, 20281));
    assert_eq!(references("deposit", &record).unwrap(), Vec::<u32>::new());
    assert!(references("withdraw", &record).is_err());
    assert!(references("deposit", record.trim_end_matches('=')).is_err());
}

#[test]
fn private_spend_requires_100_distinct_funded_indices_in_order() {
    let mut data = wire(2, 97241);
    assert!(references("pay", &STANDARD.encode(&data)).is_err());
    let indices: Vec<u32> = (0..100).map(|n| 200 - n).collect();
    for (chunk, index) in data[53..453]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(&indices)
    {
        chunk.copy_from_slice(&index.to_le_bytes());
    }
    assert_eq!(references("pay", &STANDARD.encode(&data)).unwrap(), indices);
    data.push(0);
    assert!(references("pay", &STANDARD.encode(data)).is_err());
}
