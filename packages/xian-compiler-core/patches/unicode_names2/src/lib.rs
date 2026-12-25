//! RustPython 0.4 `\N{NAME}` escapes. See patches/README.md for data provenance.
#![forbid(unsafe_code)]

mod displacements;

use displacements::DISPLACEMENTS;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Written by scripts/generate-unicode-names.py, which describes the format.
const NAMES: &str = include_str!("names.txt");
const ALIASES: &str = include_str!("aliases.txt");

/// The other parameters of the perfect hash behind `DISPLACEMENTS`.
const HASH_SEED: u64 = 16_693_546_314_645_435_226;
const FACTOR: u32 = 34_243;

/// The CJK unified ideographs of Unicode 16.0.
const IDEOGRAPHS: [(char, char); 10] = [
    ('\u{3400}', '\u{4dbf}'),
    ('\u{4e00}', '\u{9fff}'),
    ('\u{20000}', '\u{2a6df}'),
    ('\u{2a700}', '\u{2b739}'),
    ('\u{2b740}', '\u{2b81d}'),
    ('\u{2b820}', '\u{2cea1}'),
    ('\u{2ceb0}', '\u{2ebe0}'),
    ('\u{2ebf0}', '\u{2ee5d}'),
    ('\u{30000}', '\u{3134a}'),
    ('\u{31350}', '\u{323af}'),
];

/// The short names of the jamo, in the order they number the syllables.
const LEADS: [&str; 19] = [
    "G", "GG", "N", "D", "DD", "R", "M", "B", "BB", "S", "SS", "", "J", "JJ", "C", "K", "T", "P",
    "H",
];
const VOWELS: [&str; 21] = [
    "A", "AE", "YA", "YAE", "EO", "E", "YEO", "YE", "O", "WA", "WAE", "OE", "YO", "U", "WEO", "WE",
    "WI", "YU", "EU", "YI", "I",
];
const TAILS: [&str; 28] = [
    "", "G", "GG", "GS", "N", "NJ", "NH", "D", "L", "LG", "LM", "LB", "LS", "LT", "LP", "LH", "M",
    "B", "BS", "S", "SS", "NG", "J", "C", "K", "T", "P", "H",
];

/// The character called `name`, in any ASCII case.
pub fn character(name: &str) -> Option<char> {
    let name = name.to_ascii_uppercase();
    if let Some(digits) = name.strip_prefix("CJK UNIFIED IDEOGRAPH-") {
        ideograph(digits)
    } else if let Some(parts) = name.strip_prefix("HANGUL SYLLABLE ") {
        syllable(parts)
    } else {
        // Unpacked by the first escape a process compiles. Finding a name in
        // the packed text instead would make a source full of escapes slow.
        static LISTED: OnceLock<Listed> = OnceLock::new();
        LISTED.get_or_init(Listed::unpack).find(&name)
    }
}

/// The listed names, with the lookup of `unicode_names2` 1.3.0.
struct Listed {
    /// Each name at the slot its perfect hash gives.
    names: Vec<(String, char)>,
    aliases: HashMap<String, char>,
}

impl Listed {
    fn unpack() -> Self {
        let mut names: Vec<_> = unpacked(NAMES).collect();
        let slots = names.len();
        names.sort_by_cached_key(|(name, _)| slot(name, slots));
        Self {
            names,
            aliases: unpacked(ALIASES).collect(),
        }
    }

    /// Contracts depend on a flaw of the original: text after a name goes
    /// unnoticed when it hashes to the slot of that name (one in 40,000 does).
    fn find(&self, text: &str) -> Option<char> {
        let (name, c) = &self.names[slot(text, self.names.len())];
        if text.starts_with(name.as_str()) {
            Some(*c)
        } else {
            self.aliases.get(text).copied()
        }
    }
}

/// The perfect hash: FNV-1a, split in three parts of 21 bits.
fn slot(text: &str, slots: usize) -> usize {
    let hash = text
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325 ^ HASH_SEED, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    let part = |index: u32| (hash >> (21 * index)) as u32 & 0x1f_ffff;
    let displacement = DISPLACEMENTS[part(0) as usize % DISPLACEMENTS.len()];
    let index = part(1)
        .wrapping_mul(FACTOR)
        .wrapping_add(u32::from(displacement))
        .wrapping_add(part(2));
    index as usize % slots
}

fn ideograph(digits: &str) -> Option<char> {
    if digits.len() > 5 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let c = char::from_u32(u32::from_str_radix(digits, 16).ok()?)?;
    let unified = IDEOGRAPHS
        .iter()
        .any(|(first, last)| (first..=last).contains(&&c));
    unified.then_some(c)
}

fn syllable(parts: &str) -> Option<char> {
    let split = |lead: usize, vowel: usize| {
        let tail = parts
            .strip_prefix(LEADS[lead])?
            .strip_prefix(VOWELS[vowel])?;
        let tail = TAILS.iter().position(|name| *name == tail)?;
        char::from_u32(0xac00 + ((lead * VOWELS.len() + vowel) * TAILS.len() + tail) as u32)
    };
    (0..LEADS.len()).find_map(|lead| (0..VOWELS.len()).find_map(|vowel| split(lead, vowel)))
}

/// Every name and alias but those of ideographs and syllables, which follow a
/// rule, with its character.
pub fn listed_names() -> impl Iterator<Item = (String, char)> {
    unpacked(NAMES).chain(unpacked(ALIASES))
}

fn unpacked(packed: &str) -> impl Iterator<Item = (String, char)> + '_ {
    let mut name = String::new();
    let mut next = 0;
    packed.lines().map(move |line| {
        let (shared, rest) = line.split_at(1);
        let (rest, jump) = rest.split_once('\t').unwrap_or((rest, ""));
        name.truncate(usize::from(shared.as_bytes()[0] - b' '));
        name.push_str(rest);
        let code = u32::from_str_radix(jump, 16).unwrap_or(next);
        next = code + 1;
        (name.clone(), char::from_u32(code).expect("a listed scalar"))
    })
}
