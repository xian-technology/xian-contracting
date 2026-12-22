use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::constants::{
    COMPILER_FIXTURE_SCHEMA_V1, CONTRACT_ARTIFACT_FORMAT_V1, DEFAULT_VM_PROFILE,
    SUPPORTED_VM_PROFILES, XIAN_VM_HOST_CATALOG_V1, XIAN_VM_V1_ADMISSION_REVISION,
    XIAN_VM_V1_PROFILE, XIAN_VM_V2_ADMISSION_REVISION, XIAN_VM_V2_PROFILE,
};
use crate::diagnostic::CompilerDiagnostic;
use crate::ir::compile_artifact_from_syntax;
use crate::limits::{compiler_limits, CompilerLimits};
use crate::lint::undefined_standalone_names;
use crate::normalize::lint_source_to_syntax;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompileOptions {
    pub vm_profile: String,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            vm_profile: DEFAULT_VM_PROFILE.to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompilerVersion {
    pub package: String,
    pub version: String,
    pub artifact_format: String,
    pub fixture_schema: String,
    pub vm_profile: String,
    pub supported_vm_profiles: Vec<String>,
    pub host_catalog_version: String,
    pub admission_revisions: BTreeMap<String, String>,
    pub limits: CompilerLimits,
}

pub fn diagnose_contract(
    module_name: &str,
    source: &str,
    options: &CompileOptions,
) -> Vec<CompilerDiagnostic> {
    let authored = match lint_source_to_syntax(module_name, source, options) {
        Ok(authored) => authored,
        Err(diagnostics) => return diagnostics,
    };
    match compile_artifact_from_syntax(module_name, source, &authored, options) {
        Ok(_) if options.vm_profile == XIAN_VM_V2_PROFILE => undefined_standalone_names(&authored),
        Ok(_) => Vec::new(),
        Err(diagnostics) => diagnostics,
    }
}

pub fn compiler_version() -> CompilerVersion {
    CompilerVersion {
        package: env!("CARGO_PKG_NAME").to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        artifact_format: CONTRACT_ARTIFACT_FORMAT_V1.to_string(),
        fixture_schema: COMPILER_FIXTURE_SCHEMA_V1.to_string(),
        vm_profile: DEFAULT_VM_PROFILE.to_owned(),
        supported_vm_profiles: SUPPORTED_VM_PROFILES.map(str::to_owned).to_vec(),
        host_catalog_version: XIAN_VM_HOST_CATALOG_V1.to_string(),
        admission_revisions: BTreeMap::from([
            (
                XIAN_VM_V1_PROFILE.to_owned(),
                XIAN_VM_V1_ADMISSION_REVISION.to_owned(),
            ),
            (
                XIAN_VM_V2_PROFILE.to_owned(),
                XIAN_VM_V2_ADMISSION_REVISION.to_owned(),
            ),
        ]),
        limits: compiler_limits(),
    }
}

#[cfg(test)]
mod tests {
    use super::{compiler_version, diagnose_contract, CompileOptions};
    use crate::{
        compile_contract_artifact, compile_contract_source, DiagnosticSeverity, SourceRange,
    };

    #[test]
    fn diagnose_contract_reports_an_undefined_name_at_its_authored_location() {
        let source = "@construct\ndef seed():\n    # Stray text during editing\n    s\n\n@export\ndef read(s: int):\n    return s\n";
        let options = CompileOptions::default();
        let diagnostics = diagnose_contract("con_example", source, &options);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, DiagnosticSeverity::Error);
        assert_eq!(diagnostics[0].code, "xian.lint.undefined_name");
        assert!(diagnostics[0].message.contains("'s'"));
        assert_eq!(
            diagnostics[0].range,
            Some(SourceRange {
                start_line: 4,
                start_column: 4,
                end_line: 4,
                end_column: 5,
            })
        );
        assert!(compile_contract_artifact("con_example", source, &options).is_ok());
        assert!(compile_contract_source("con_example", source, &options).is_ok());
    }

    #[test]
    fn diagnose_contract_resolves_standalone_function_local_import_and_runtime_names() {
        let source = "import currency as coin\nvalue = Variable()\n\n@construct\ndef seed():\n    seed\n    value\n    coin\n    len\n    now\n    Contract\n    s = 1\n    s\n\n@export\ndef read(arg: int):\n    arg\n    for item in [arg]:\n        item\n    return value.get()\n";
        assert!(diagnose_contract("con_example", source, &CompileOptions::default()).is_empty());
    }

    #[test]
    fn diagnose_contract_ignores_names_used_in_calls_assignments_and_returns() {
        let source = "value = Variable()\n\n@construct\ndef seed():\n    \"\"\"Initialize state.\"\"\"\n    s = 1\n    value.set(s)\n\n@export\ndef read():\n    return value.get()\n";
        assert!(diagnose_contract("con_example", source, &CompileOptions::default()).is_empty());
    }

    #[test]
    fn diagnose_contract_reports_invalid_source_unit() {
        let diagnostics = diagnose_contract("con_empty", "", &CompileOptions::default());

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "xian.source.invalid");
    }

    #[test]
    fn diagnose_contract_reports_syntax_errors() {
        let diagnostics =
            diagnose_contract("con_bad", "def broken(:\n", &CompileOptions::default());

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "xian.syntax.parse_error");
    }

    #[test]
    fn diagnose_contract_reports_unsupported_syntax_tree_nodes() {
        let diagnostics = diagnose_contract(
            "con_bad",
            "class Bad:\n    pass\n",
            &CompileOptions::default(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].code,
            "xian.syntax.unsupported_statement.class_def"
        );
    }

    #[test]
    fn public_v2_exports_and_named_arguments_follow_the_wire_identifier_rules() {
        for (source, name) in [
            ("@export\ndef _total():\n    return 1\n", "_total"),
            (
                "@export\ndef total(_amount: int):\n    return 1\n",
                "_amount",
            ),
            (
                "@export\ndef total(*, _amount: int = 0):\n    return 1\n",
                "_amount",
            ),
        ] {
            let diagnostics = diagnose_contract("con_receipt", source, &CompileOptions::default());
            let [diagnostic] = diagnostics.as_slice() else {
                panic!("expected one ABI diagnostic for {source}: {diagnostics:?}");
            };
            assert_eq!(diagnostic.code, "xian.lint.E025");
            assert!(diagnostic.message.contains(name), "{diagnostic:?}");
            assert!(diagnostic.range.is_some());
        }
    }

    #[test]
    fn wire_identifier_checks_do_not_change_archival_or_non_abi_names() {
        let historical = "@export\ndef _total(_amount: int):\n    return 1\n";
        let archival = CompileOptions {
            vm_profile: "xian_vm_v1".to_owned(),
        };
        assert!(diagnose_contract("con_receipt", historical, &archival).is_empty());

        let current = "def _helper():\n    return 1\n\n@construct\ndef _seed():\n    pass\n\n@export\ndef Total_2_(value_1_: int, *_args: int, **_kwargs: int):\n    return 1\n";
        let diagnostics = diagnose_contract("con_receipt", current, &CompileOptions::default());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    #[test]
    fn compile_options_reject_unknown_fields_such_as_lint() {
        let error = serde_json::from_str::<CompileOptions>(r#"{"lint":true}"#)
            .expect_err("lint is not a compile option");
        assert!(error.to_string().contains("unknown field `lint`"));
        assert_eq!(
            serde_json::from_str::<CompileOptions>(r#"{"vm_profile":"xian_vm_v1"}"#)
                .expect("vm_profile is the only option")
                .vm_profile,
            "xian_vm_v1"
        );
    }

    #[test]
    fn compiler_version_reports_stable_contracts() {
        let version = compiler_version();

        assert_eq!(version.artifact_format, "xian_contract_artifact_v1");
        assert_eq!(version.fixture_schema, "xian.compiler_fixture.v1");
        assert_eq!(version.vm_profile, "xian_vm_v2");
        assert_eq!(version.supported_vm_profiles, ["xian_vm_v1", "xian_vm_v2"]);
        assert_eq!(version.host_catalog_version, "xian_vm_v1_host_v1");
        assert_eq!(
            version.admission_revisions["xian_vm_v1"],
            "xian-admission-1"
        );
        assert_eq!(
            version.admission_revisions["xian_vm_v2"],
            "xian-admission-11"
        );
        assert_eq!(version.limits.max_source_bytes, 131_072);
        assert_eq!(version.limits.max_syntax_nodes, 50_000);
        assert_eq!(version.limits.max_syntax_depth, 64);
        assert_eq!(version.limits.max_tokens, 100_000);
        assert_eq!(version.limits.max_logical_line_tokens, 4_096);
        assert_eq!(version.limits.max_ir_json_bytes, 1_048_576);
        assert_eq!(version.limits.max_contract_handle_inference_passes, 512);
    }
}
