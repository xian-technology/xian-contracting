pub const COMPILER_FIXTURE_SCHEMA_V1: &str = "xian.compiler_fixture.v1";
pub const CONTRACT_ARTIFACT_FORMAT_V1: &str = "xian_contract_artifact_v1";
pub const XIAN_IR_V1: &str = "xian_ir_v1";
pub const XIAN_VM_HOST_CATALOG_V1: &str = "xian_vm_v1_host_v1";
pub const XIAN_VM_V1_PROFILE: &str = "xian_vm_v1";
pub const XIAN_VM_V2_PROFILE: &str = "xian_vm_v2";

pub const DEFAULT_VM_PROFILE: &str = XIAN_VM_V2_PROFILE;
pub const SUPPORTED_VM_PROFILES: [&str; 2] = [XIAN_VM_V1_PROFILE, XIAN_VM_V2_PROFILE];

// Bump source admission when accepted contracts, canonical artifacts or
// serialized deployment diagnostics change. Nodes fence on this revision.
// V1 is archival and keeps its original rules.
pub const XIAN_VM_V1_ADMISSION_REVISION: &str = "xian-admission-1";
pub const XIAN_VM_V2_ADMISSION_REVISION: &str = "xian-admission-10";

// The longest storage key a node stores: LMDB 0.9's 511 bytes, the same value as
// xian-vm-core's MAX_STORAGE_KEY_BYTES (a contracting test pins that they
// agree). V2 admission rejects a storage declaration whose
// key could not fit under the longest contract name, so the verdict does not
// depend on the name a contract is deployed under. It also counts an f-string's
// characters as tokens of its logical line, so expressions inside f-strings
// cannot nest past the token limit (a deeper syntax tree overflowed the stack).
pub const MAX_STORAGE_KEY_BYTES: usize = 511;
pub const MAX_CONTRACT_NAME_BYTES: usize = 64;

/// A name a contract can be deployed under: `[a-z][a-z0-9_]{0,63}`
/// (Python callers use it as `contracting.names.is_safe_contract_name`).
pub fn is_safe_contract_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= MAX_CONTRACT_NAME_BYTES
        && chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && chars.all(|char| char.is_ascii_lowercase() || char.is_ascii_digit() || char == '_')
}

/// Declares the builtin list and its matcher from one list of names.
macro_rules! vm_builtin_callables {
    ($($name:literal),+ $(,)?) => {
        /// Builtins the V2 interpreter resolves directly as callable values.
        pub const VM_BUILTIN_CALLABLES: &[&str] = &[$($name),+];

        /// Whether the V2 interpreter resolves `name` as a callable builtin
        /// (a member of [`VM_BUILTIN_CALLABLES`]).
        #[inline]
        pub fn is_vm_builtin_callable(name: &str) -> bool {
            matches!(name, $($name)|+)
        }
    };
}

vm_builtin_callables!(
    "len",
    "range",
    "str",
    "bool",
    "int",
    "bytes",
    "bytearray",
    "dict",
    "list",
    "tuple",
    "set",
    "frozenset",
    "isinstance",
    "issubclass",
    "sorted",
    "sum",
    "min",
    "max",
    "all",
    "any",
    "map",
    "filter",
    "reversed",
    "zip",
    "pow",
    "format",
    "ord",
    "abs",
    "ascii",
    "bin",
    "hex",
    "oct",
    "chr",
    "divmod",
    "round",
    "quantize",
    "sqrt",
    "mul_div_floor",
    "mul_div_ceil",
    "Exception"
);

pub(crate) fn validate_profile(profile: &str) -> Result<(), crate::ValidationError> {
    if SUPPORTED_VM_PROFILES.contains(&profile) {
        return Ok(());
    }
    Err(crate::ValidationError::field(
        "vm_profile",
        format!("unsupported profile '{profile}'"),
    ))
}
