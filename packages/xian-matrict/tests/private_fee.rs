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
