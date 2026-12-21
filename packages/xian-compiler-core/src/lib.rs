pub mod artifact;
pub mod compiler;
pub mod constants;
pub mod diagnostic;
pub mod error;
pub mod fixture;
pub mod frontend;
mod handle_inference;
pub mod hashing;
pub mod ir;
pub mod limits;
pub mod lint;
pub mod normalize;
#[cfg(feature = "python-extension")]
mod python_bindings;
pub mod source;
mod source_map;
pub mod syntax;
#[cfg(feature = "wasm")]
pub mod wasm_bindings;

pub use artifact::{
    build_contract_artifact, validate_contract_artifact, ArtifactHashes, ContractArtifact,
    ValidatedArtifact,
};
pub use compiler::{compiler_version, diagnose_contract, CompileOptions, CompilerVersion};
pub use constants::{
    is_vm_builtin_callable, COMPILER_FIXTURE_SCHEMA_V1, CONTRACT_ARTIFACT_FORMAT_V1,
    DEFAULT_VM_PROFILE, SUPPORTED_VM_PROFILES, VM_BUILTIN_CALLABLES, XIAN_IR_V1,
    XIAN_VM_HOST_CATALOG_V1, XIAN_VM_V1_ADMISSION_REVISION, XIAN_VM_V1_PROFILE,
    XIAN_VM_V2_ADMISSION_REVISION, XIAN_VM_V2_PROFILE,
};
pub use diagnostic::{compiler_error_message, CompilerDiagnostic, DiagnosticSeverity, SourceRange};
pub use error::ValidationError;
pub use fixture::{
    parse_compiler_fixture_json, CompilerFixture, FixtureExpectation, FixtureGenerator,
};
pub use frontend::{parse_diagnostics, parse_source, ParsedModule};
pub use ir::{
    compile_contract_artifact, compile_contract_source, describe_vm_host_surface,
    lower_source_to_ir, lower_source_to_ir_json, lower_syntax_to_ir, CompiledSource, HostBinding,
    IrLoweringError, HOST_BINDINGS,
};
pub use limits::{
    compiler_limits, CompilerLimits, MAX_LOGICAL_LINE_TOKENS, MAX_SOURCE_BYTES, MAX_SYNTAX_DEPTH,
    MAX_SYNTAX_NODES, MAX_TOKENS,
};
pub use lint::{allowed_annotation_types, lint_syntax, SyntaxLinter};
pub use normalize::{normalize_source, normalize_syntax};
pub use source::SourceUnit;
pub use syntax::{
    build_syntax_tree, parse_to_syntax, SyntaxExpression, SyntaxModule, SyntaxStatement,
};
