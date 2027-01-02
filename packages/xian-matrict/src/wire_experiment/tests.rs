use super::*;

#[test]
fn rejects_aliases_and_wrong_shape() {
    let mut frame = vec![0; 11193];
    frame[..5].copy_from_slice(b"XPR2\x01");
    assert_eq!(expand(&frame).unwrap().len(), 20281);
    assert_eq!(expand(&frame[1..]), Err(Error::Format));
    frame.push(0);
    assert_eq!(expand(&frame), Err(Error::Format));
    frame.pop();
    frame[5..12].fill(0xff);
    assert_eq!(expand(&frame), Err(Error::Format));
    frame[4] = 4;
    assert_eq!(expand(&frame), Err(Error::Format));
}

#[test]
fn only_canonical_codewords_are_accepted() {
    for spec in [Q, SHIFTED, TERNARY, SMALL] {
        let mut bytes = vec![0; spec.bits];
        let max = spec.radix.pow(spec.group as u32);
        bytes[..8].copy_from_slice(&(max - 1).to_le_bytes());
        let mut raw = Vec::new();
        spec.decode(&mut bytes.as_slice(), 8 * spec.group, &mut raw)
            .unwrap();
        assert_eq!(raw.len(), spec.group * spec.width);
        bytes[..8].copy_from_slice(&max.to_le_bytes());
        assert_eq!(
            spec.decode(&mut bytes.as_slice(), 8 * spec.group, &mut Vec::new()),
            Err(Error::Format)
        );
    }
}

#[test]
fn rejects_every_record_length_except_the_selected_one() {
    for (tag, size) in [(1, 11193), (2, 94869), (3, 89365)] {
        let mut frame = vec![0; size + 1];
        frame[..5].copy_from_slice(&[b'X', b'P', b'R', b'2', tag]);
        assert_eq!(expand(&frame), Err(Error::Format));
        assert_eq!(expand(&frame[..size - 1]), Err(Error::Format));
        assert!(expand(&frame[..size]).is_ok());
        frame[0] = 0;
        assert_eq!(expand(&frame[..size]), Err(Error::Format));
    }
}

#[test]
fn response_groups_reject_an_excess_high_nibble_in_either_half() {
    for top in [0xf0, 0x0f] {
        let mut pair = [0; 520];
        pair[0] = top;
        assert_eq!(
            responses(&mut pair.as_slice(), 1, &mut Vec::new()),
            Err(Error::Format)
        );
    }
}

#[test]
fn public_openings_must_be_valid_before_reconstruction() {
    let mut packet = vec![0; 11193];
    packet[..5].copy_from_slice(b"XPR2\x01");
    let last = packet.len() - 1;
    packet[last] = 255;
    assert_eq!(expand(&packet), Err(Error::Opening));
}
