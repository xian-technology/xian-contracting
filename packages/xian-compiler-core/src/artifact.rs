use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::compiler::CompileOptions;
use crate::constants::{validate_profile, CONTRACT_ARTIFACT_FORMAT_V1, XIAN_IR_V1};
use crate::error::{ensure_eq, ensure_non_empty, ensure_sha256_hex, ValidationError};
use crate::hashing::sha256_hex;
use crate::ir::lower_source_to_ir_json;
use crate::normalize::normalize_source;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactHashes {
    pub input_source_sha256: String,
    pub source_sha256: String,
    pub vm_ir_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContractArtifact {
    pub format: String,
    pub module_name: String,
    pub vm_profile: String,
    pub source: String,
    pub vm_ir_json: String,
    pub hashes: ArtifactHashes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedArtifact {
    pub module_name: String,
    pub source: String,
    pub vm_ir: Value,
}

pub fn build_contract_artifact(
    module_name: &str,
    input_source: &str,
    normalized_source: &str,
    vm_ir_json: &str,
) -> Result<ContractArtifact, ValidationError> {
    ensure_non_empty("module_name", module_name)?;
    ensure_non_empty("input_source", input_source)?;
    ensure_non_empty("normalized_source", normalized_source)?;
    ensure_non_empty("vm_ir_json", vm_ir_json)?;
    let vm_ir = parse_vm_ir_json(vm_ir_json)?;
    let vm_profile = required_ir_str(&vm_ir, "vm_profile")?;
    validate_profile(vm_profile)?;
    let artifact = ContractArtifact {
        format: CONTRACT_ARTIFACT_FORMAT_V1.to_string(),
        module_name: module_name.to_string(),
        vm_profile: vm_profile.to_owned(),
        source: normalized_source.to_string(),
        vm_ir_json: vm_ir_json.to_string(),
        hashes: ArtifactHashes {
            input_source_sha256: sha256_hex(input_source),
            source_sha256: sha256_hex(normalized_source),
            vm_ir_sha256: sha256_hex(vm_ir_json),
        },
    };
    validate_ir_identity(&vm_ir, &artifact)?;
    Ok(artifact)
}

/// Check an artifact against the module it deploys as and, when given, the
/// execution profile it must target: its shape, hashes, IR identity and that
/// the compiler re-lowers its source to exactly its IR. If supplied, the
/// author's original input must normalize to the artifact's source.
pub fn validate_contract_artifact(
    artifact: &ContractArtifact,
    expected_module_name: &str,
    input_source: Option<&str>,
    expected_vm_profile: Option<&str>,
) -> Result<ValidatedArtifact, ValidationError> {
    validate_artifact_target(artifact, expected_module_name, expected_vm_profile)?;
    validate_artifact_hashes(artifact, input_source)?;
    let vm_ir = parse_vm_ir_json(&artifact.vm_ir_json)?;
    validate_ir_identity(&vm_ir, artifact)?;
    validate_canonical_compiler_output(artifact, input_source)?;

    Ok(ValidatedArtifact {
        module_name: artifact.module_name.clone(),
        source: artifact.source.clone(),
        vm_ir,
    })
}

/// The artifact's format, profile, module and non-empty payloads.
fn validate_artifact_target(
    artifact: &ContractArtifact,
    expected_module_name: &str,
    expected_vm_profile: Option<&str>,
) -> Result<(), ValidationError> {
    ensure_eq(
        "artifact.format",
        &artifact.format,
        CONTRACT_ARTIFACT_FORMAT_V1,
    )?;
    validate_profile(&artifact.vm_profile)?;
    if let Some(expected_vm_profile) = expected_vm_profile {
        ensure_eq(
            "artifact.vm_profile",
            &artifact.vm_profile,
            expected_vm_profile,
        )?;
    }
    ensure_eq(
        "artifact.module_name",
        &artifact.module_name,
        expected_module_name,
    )?;
    ensure_non_empty("artifact.source", &artifact.source)?;
    ensure_non_empty("artifact.vm_ir_json", &artifact.vm_ir_json)
}

/// The recorded hashes against the source, the IR and the given input source.
fn validate_artifact_hashes(
    artifact: &ContractArtifact,
    input_source: Option<&str>,
) -> Result<(), ValidationError> {
    ensure_eq(
        "artifact.hashes.source_sha256",
        &artifact.hashes.source_sha256,
        &sha256_hex(&artifact.source),
    )?;
    ensure_eq(
        "artifact.hashes.vm_ir_sha256",
        &artifact.hashes.vm_ir_sha256,
        &sha256_hex(&artifact.vm_ir_json),
    )?;
    match input_source {
        Some(input_source) => ensure_eq(
            "artifact.hashes.input_source_sha256",
            &artifact.hashes.input_source_sha256,
            &sha256_hex(input_source),
        ),
        None => ensure_sha256_hex(
            "artifact.hashes.input_source_sha256",
            &artifact.hashes.input_source_sha256,
        ),
    }
}

fn validate_canonical_compiler_output(
    artifact: &ContractArtifact,
    input_source: Option<&str>,
) -> Result<(), ValidationError> {
    let options = CompileOptions {
        vm_profile: artifact.vm_profile.clone(),
    };
    if let Some(input) = input_source {
        let normalized = normalize_source(&artifact.module_name, input, &options)
            .map_err(|_| ValidationError::field("input_source", "could not normalize input"))?;
        if normalized != artifact.source {
            return Err(ValidationError::field(
                "artifact.source",
                "does not match the normalized input source",
            ));
        }
    }
    let canonical_vm_ir_json =
        lower_source_to_ir_json(&artifact.module_name, &artifact.source, &options).map_err(
            |diagnostics| {
                let message = diagnostics
                    .into_iter()
                    .map(|diagnostic| diagnostic.message)
                    .collect::<Vec<_>>()
                    .join("; ");
                ValidationError::field(
                    "artifact.source",
                    format!("could not compile canonical source: {message}"),
                )
            },
        )?;
    ensure_eq(
        "artifact.vm_ir_json",
        &artifact.vm_ir_json,
        &canonical_vm_ir_json,
    )
}

fn parse_vm_ir_json(raw: &str) -> Result<Value, ValidationError> {
    serde_json::from_str(raw).map_err(|error| {
        ValidationError::field("artifact.vm_ir_json", format!("invalid JSON: {error}"))
    })
}

fn validate_ir_identity(vm_ir: &Value, artifact: &ContractArtifact) -> Result<(), ValidationError> {
    ensure_eq(
        "artifact.vm_ir.ir_version",
        required_ir_str(vm_ir, "ir_version")?,
        XIAN_IR_V1,
    )?;
    ensure_eq(
        "artifact.vm_ir.module_name",
        required_ir_str(vm_ir, "module_name")?,
        &artifact.module_name,
    )?;
    ensure_eq(
        "artifact.vm_ir.vm_profile",
        required_ir_str(vm_ir, "vm_profile")?,
        &artifact.vm_profile,
    )?;
    let source_hash = required_ir_str(vm_ir, "source_hash")?;
    ensure_sha256_hex("artifact.vm_ir.source_hash", source_hash)?;
    ensure_eq(
        "artifact.vm_ir.source_hash",
        source_hash,
        &artifact.hashes.source_sha256,
    )?;
    Ok(())
}

fn required_ir_str<'a>(vm_ir: &'a Value, field: &str) -> Result<&'a str, ValidationError> {
    vm_ir.get(field).and_then(Value::as_str).ok_or_else(|| {
        let field_name = format!("artifact.vm_ir.{field}");
        ValidationError::field(&field_name, "is required")
    })
}

#[cfg(test)]
mod tests {
    use super::{build_contract_artifact, validate_contract_artifact};
    use crate::compiler::CompileOptions;
    use crate::ir::compile_contract_artifact;

    #[test]
    fn build_contract_artifact_records_stable_hashes() {
        let source_hash = crate::hashing::sha256_hex("value = 1");
        let vm_ir_json = format!(
            r#"{{"ir_version":"xian_ir_v1","module_name":"con_counter","vm_profile":"xian_vm_v1","source_hash":"{source_hash}"}}"#
        );
        let artifact =
            build_contract_artifact("con_counter", "value = 1\n", "value = 1", &vm_ir_json)
                .expect("artifact should build");

        assert_eq!(artifact.format, "xian_contract_artifact_v1");
        assert_eq!(artifact.vm_profile, "xian_vm_v1");
        assert_ne!(
            artifact.hashes.input_source_sha256,
            artifact.hashes.source_sha256
        );
    }

    #[test]
    fn validate_contract_artifact_rejects_hash_mismatch() {
        let source = "@export\ndef read():\n    return 1\n";
        let mut artifact =
            compile_contract_artifact("con_counter", source, &CompileOptions::default())
                .expect("artifact should build");
        artifact.hashes.source_sha256 = "bad".to_string();

        let error = validate_contract_artifact(&artifact, "con_counter", Some(source), None)
            .expect_err("artifact should fail validation");
        assert!(error.to_string().contains("artifact.hashes.source_sha256"));
    }

    #[test]
    fn supplied_input_must_compile_to_the_artifact() {
        let options = CompileOptions::default();
        let original = "# approved rate\n@export\ndef rate():\n    return 1\n";
        let other = "@export\ndef rate():\n    return 2\n";
        let expected = compile_contract_artifact("con_rate", original, &options).unwrap();
        validate_contract_artifact(&expected, "con_rate", Some(original), None).unwrap();

        // A packaging mix-up can pair one input with another build's output.
        let other_build = compile_contract_artifact("con_rate", other, &options).unwrap();
        let mixed = build_contract_artifact(
            "con_rate",
            original,
            &other_build.source,
            &other_build.vm_ir_json,
        )
        .unwrap();
        let error = validate_contract_artifact(&mixed, "con_rate", Some(original), None)
            .expect_err("the supplied input must produce this build");
        assert!(error.to_string().contains("artifact.source"));
    }

    #[test]
    fn validate_contract_artifact_rejects_an_unexpected_profile() {
        let source = "@export\ndef read():\n    return 1\n";
        let artifact = compile_contract_artifact("con_counter", source, &CompileOptions::default())
            .expect("artifact should build");

        validate_contract_artifact(&artifact, "con_counter", None, Some("xian_vm_v2"))
            .expect("the artifact's own profile is accepted");
        let error = validate_contract_artifact(&artifact, "con_counter", None, Some("xian_vm_v1"))
            .expect_err("another execution profile must be rejected");
        assert!(error.to_string().contains("artifact.vm_profile"));
    }

    #[test]
    fn validate_contract_artifact_rejects_non_canonical_source() {
        let mut artifact = compile_contract_artifact(
            "con_counter",
            "@export\ndef read():\n    return 1\n",
            &CompileOptions::default(),
        )
        .expect("artifact should build");
        let canonical_hash = artifact.hashes.source_sha256.clone();
        artifact.source = format!("{}\n\n", artifact.source);
        artifact.hashes.source_sha256 = crate::hashing::sha256_hex(&artifact.source);
        artifact.vm_ir_json = artifact
            .vm_ir_json
            .replace(&canonical_hash, &artifact.hashes.source_sha256);
        artifact.hashes.vm_ir_sha256 = crate::hashing::sha256_hex(&artifact.vm_ir_json);

        let error = validate_contract_artifact(&artifact, "con_counter", None, None)
            .expect_err("non-canonical source must fail validation");
        assert!(error.to_string().contains("artifact.vm_ir_json"));
    }

    #[test]
    fn validate_contract_artifact_rejects_forged_canonical_ir() {
        let mut artifact = compile_contract_artifact(
            "con_counter",
            "@export\ndef read():\n    return 1\n",
            &CompileOptions::default(),
        )
        .expect("artifact should build");
        artifact.vm_ir_json = artifact
            .vm_ir_json
            .replace(r#""value": 1"#, r#""value": 999"#);
        artifact.hashes.vm_ir_sha256 = crate::hashing::sha256_hex(&artifact.vm_ir_json);

        let error = validate_contract_artifact(&artifact, "con_counter", None, None)
            .expect_err("forged artifact should fail validation");
        assert!(error.to_string().contains("artifact.vm_ir_json"));
    }
}
