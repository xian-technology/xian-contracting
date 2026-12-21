//! Admission (xian_vm_v2) refuses imports no call could ever resolve: a
//! contract importing itself (every call would fail with an import cycle) and
//! a name no contract can be deployed under. The archival V1 profile keeps
//! its original rules.
use xian_compiler_core::{diagnose_contract, CompileOptions, XIAN_VM_V1_PROFILE};

fn diagnostics(module_name: &str, source: &str, profile: Option<&str>) -> Vec<(String, String)> {
    let options = profile.map_or_else(CompileOptions::default, |profile| CompileOptions {
        vm_profile: profile.to_owned(),
    });
    diagnose_contract(module_name, source, &options)
        .into_iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.message))
        .collect()
}

fn source(import: &str) -> String {
    format!("import {import}\n\n@export\ndef f():\n    return 1\n")
}

#[test]
fn a_contract_cannot_import_itself() {
    assert_eq!(
        diagnostics("con_self", &source("con_self"), None),
        [(
            "xian.lint.E027".to_owned(),
            "Contract 'con_self' cannot import itself".to_owned()
        )]
    );
    assert!(diagnostics("con_other", &source("con_self"), None).is_empty());
    assert!(diagnostics("con_self", &source("con_self"), Some(XIAN_VM_V1_PROFILE)).is_empty());
}

#[test]
fn imports_must_name_a_deployable_contract() {
    let too_long = format!("c{}", "x".repeat(64));
    for name in ["Con_X", "_con", "con_a.b", "conX", too_long.as_str()] {
        assert_eq!(
            diagnostics("con_importer", &source(name), None),
            [(
                "xian.lint.E026".to_owned(),
                format!(
                    "Cannot import '{name}': contract names are 1 to 64 lowercase ASCII \
                     letters, digits or underscores and start with a letter"
                )
            )],
            "{name}"
        );
        assert!(
            diagnostics("con_importer", &source(name), Some(XIAN_VM_V1_PROFILE))
                .iter()
                .all(|(code, _)| code != "xian.lint.E026"),
            "{name}"
        );
    }
    let longest = format!("c{}", "x".repeat(63));
    for name in ["currency", "con_a1_b", "con__", "a", longest.as_str()] {
        assert!(
            diagnostics("con_importer", &source(name), None).is_empty(),
            "{name}"
        );
    }
}

#[test]
fn stdlib_imports_keep_their_own_error() {
    assert_eq!(
        diagnostics("con_importer", &source("json"), None),
        [(
            "xian.lint.E005".to_owned(),
            "Cannot import stdlib module 'json'".to_owned()
        )]
    );
}
