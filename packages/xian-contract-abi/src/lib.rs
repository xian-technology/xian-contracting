//! Names that Xian transactions carry for contracts, functions and arguments.

/// A wire identifier starts with an ASCII letter and continues with ASCII
/// letters, digits or underscores.
pub fn is_wire_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}
