//! The compiler and the VM resolve RustPython separately. Both must recognize
//! exactly the same characters as the original UNIC 0.9.0 lexer.
use sha2::{Digest, Sha256};

#[test]
fn lexer_character_classes_are_stable() {
    // One byte per scalar in ascending order, skipping UTF-16 surrogates.
    let classes: Vec<u8> = (char::MIN..=char::MAX)
        .map(|c| {
            u8::from(unic_ucd_ident::is_xid_start(c))
                | (u8::from(unic_ucd_ident::is_xid_continue(c)) << 1)
                | (u8::from(unic_emoji_char::is_emoji_presentation(c)) << 2)
        })
        .collect();
    let expected: [u8; 32] = [
        0x6b, 0x24, 0x86, 0xc, 0xdb, 0xec, 0x9c, 0x5c, 0x70, 0xfd, 0x7b, 0xf7, 0x24, 0x70, 0x7d,
        0x2, 0xc9, 0x28, 0x6e, 0x6c, 0x73, 0x2, 0x62, 0x6c, 0xa9, 0xca, 0x67, 0x33, 0xca, 0xe7,
        0x29, 0x1d,
    ];
    assert_eq!(Sha256::digest(classes).as_slice(), expected);
}
