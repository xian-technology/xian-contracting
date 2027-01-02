use xian_matrict::{Error, PrivateFee, MAX_PUBLIC_ATOMS};

#[test]
fn no_partial_or_ordinary_frame_is_a_private_fee_spend() {
    for len in [0, 4, 12, 97754, 194995, 194996] {
        let mut frame = vec![0; len];
        assert!(PrivateFee::decode(&frame).is_err());
        if len >= 12 {
            frame[..4].copy_from_slice(b"XPF1");
            frame[4] = 1;
            assert!(PrivateFee::decode(&frame).is_err());
        }
    }
}

// Structurally valid XPF2 layout only. The zero-filled payment has no authority.
fn single_payment(fee: u64) -> Vec<u8> {
    let mut raw = vec![0; 97_253];
    raw[..4].copy_from_slice(b"XPF2");
    raw[4..12].copy_from_slice(&fee.to_le_bytes());
    raw[12..17].copy_from_slice(b"XMP1\x02");
    raw
}

#[test]
fn single_payment_preserves_the_full_fee_at_a_fixed_budget() {
    for fee in [1, 9_000_000_000, MAX_PUBLIC_ATOMS] {
        let frame = PrivateFee::decode(&single_payment(fee)).unwrap();
        assert!(frame.single_payment());
        assert_eq!(frame.operation(), "pay");
        assert_eq!(frame.fee_atoms(), fee);
        assert_eq!(frame.chi(), 45_000);
        assert!(frame.authorize("lab", &[1; 32]).is_err());
    }
    for fee in [0, MAX_PUBLIC_ATOMS + 1] {
        assert!(matches!(
            PrivateFee::decode(&single_payment(fee)),
            Err(Error::Amount)
        ));
    }
}

#[test]
fn single_payment_requires_exactly_one_complete_payment_record() {
    let invalid = |raw: &[u8]| assert!(matches!(PrivateFee::decode(raw), Err(Error::Format)));
    let raw = single_payment(1);
    for len in [97_252, 97_254, 97_754, 194_995] {
        let mut other = raw.clone();
        other.resize(len, 0);
        invalid(&other);
    }
    for (offset, value) in [(3, b'1'), (15, b'2'), (16, 1), (16, 3)] {
        let mut other = raw.clone();
        other[offset] = value;
        invalid(&other);
    }
}
