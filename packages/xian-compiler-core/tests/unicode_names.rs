//! `\N{NAME}` escapes must name exactly the characters `unicode_names2` 1.3.0
//! (Unicode 16.0) names. The digests were recorded with that crate. The
//! compiler and the VM resolve RustPython separately, so both run this test.
use sha2::{Digest, Sha256};
use unicode_names2::{character, listed_names};

fn digest(lines: impl Iterator<Item = String>) -> String {
    let mut hash = Sha256::new();
    lines.for_each(|line| hash.update(line));
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_listed_names_are_those_of_unicode_16() {
    let mut names: Vec<_> = listed_names().map(|(name, c)| (c as u32, name)).collect();
    names.sort();
    assert_eq!(names.len(), 40_490);
    assert_eq!(
        digest(
            names
                .iter()
                .map(|(code, name)| format!("{code:X} {name}\n"))
        ),
        "8552af70c01562aa66d6aceb5b585bc68aeecf0d190ec44aa4e11edb05eecabd"
    );
}

#[test]
fn every_listed_name_finds_its_character_in_any_case() {
    for (name, c) in listed_names() {
        assert_eq!(character(&name), Some(c), "{name}");
        assert_eq!(character(&name.to_ascii_lowercase()), Some(c), "{name}");
    }
}

#[test]
fn exactly_the_unified_ideographs_have_code_point_names() {
    let named = (char::MIN..=char::MAX).filter(|&c| {
        let found = character(&format!("CJK UNIFIED IDEOGRAPH-{:X}", c as u32));
        assert!(found.is_none() || found == Some(c));
        found.is_some()
    });
    assert_eq!(
        digest(named.map(|c| format!("{:X}\n", c as u32))),
        "cf3496272bc89f9ac52f997458f3474c002e37f3aa4cb873972fa4c2b84be16d"
    );
    assert_eq!(character("cjk unified ideograph-04e00"), Some('\u{4e00}'));
    for digits in ["", "004E00", "+4E00", "4E0G", "4E00 ", "110000"] {
        assert_eq!(character(&format!("CJK UNIFIED IDEOGRAPH-{digits}")), None);
    }
}

#[test]
fn every_hangul_syllable_is_named_by_its_parts() {
    // The short names of the jamo (Unicode 16.0, Jamo.txt).
    let leads = "G GG N D DD R M B BB S SS - J JJ C K T P H";
    let vowels = "A AE YA YAE EO E YEO YE O WA WAE OE YO U WEO WE WI YU EU YI I";
    let tails = "- G GG GS N NJ NH D L LG LM LB LS LT LP LH M B BS S SS NG J C K T P H";
    let mut syllables = '\u{ac00}'..='\u{d7a3}';
    for lead in leads.split(' ') {
        for vowel in vowels.split(' ') {
            for tail in tails.split(' ') {
                let name = format!("HANGUL SYLLABLE {lead}{vowel}{tail}").replace('-', "");
                assert_eq!(character(&name), syllables.next(), "{name}");
            }
        }
    }
    assert_eq!(syllables.next(), None);
    assert_eq!(character("hangul syllable han"), Some('\u{d55c}'));
    for parts in ["", "G", "X", "HANX", "HA N", "NGA"] {
        assert_eq!(character(&format!("HANGUL SYLLABLE {parts}")), None);
    }
}

/// The original accepts a name followed by other text when both hash to one
/// slot. Contracts that deploy because of it have to stay valid.
#[test]
fn the_same_misspelled_names_are_accepted() {
    assert_eq!(character("YI SYLLABLE JIETTER NYA"), Some('\u{a3e2}'));
    let accepted: Vec<_> = listed_names()
        .take(40_013) // without the aliases
        .flat_map(|(name, c)| ('A'..='Z').map(move |letter| (format!("{name}{letter}"), c)))
        .filter(|(text, c)| character(text) == Some(*c))
        .map(|(text, _)| text + "\n")
        .collect();
    assert_eq!(accepted.len(), 25);
    assert_eq!(
        digest(accepted.into_iter()),
        "d90fda8b228044bd63758ee62beafb957fe2ff02a9a8db7e3a913b738e1fd18e"
    );
}

#[test]
fn other_text_names_nothing() {
    let long = "X".repeat(1_000);
    for name in [
        "",
        " ",
        "SPAACE",
        "LATIN SMALL LETTER",
        "SPACE ",
        " SPACE",
        "\u{f6}",
        &long,
    ] {
        assert_eq!(character(name), None, "{name:?}");
    }
}
