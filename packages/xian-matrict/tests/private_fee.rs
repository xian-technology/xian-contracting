use xian_matrict::PrivateFee;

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

#[test]
fn single_proof_has_a_distinct_denomination_and_frame() {
    let mut raw = vec![0; 97253];
    raw[..4].copy_from_slice(b"XPF2");
    raw[4] = 1;
    raw[12..17].copy_from_slice(b"XMP1\x02");
    let frame = PrivateFee::decode(&raw).expect("single-proof envelope");
    assert_eq!(frame.operation(), "pay");
    assert_eq!(frame.chi(), 45_000);
    assert!(frame.authorize("lab", &[1; 32]).is_err());
    raw[3] = b'1';
    assert!(PrivateFee::decode(&raw).is_err());
    raw[3] = b'2';
    raw[16] = 3;
    assert!(PrivateFee::decode(&raw).is_err());
    raw[16] = 2;
    raw.push(0);
    assert!(PrivateFee::decode(&raw).is_err());
}
