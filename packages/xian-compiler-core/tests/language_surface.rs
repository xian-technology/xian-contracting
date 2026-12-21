//! The contract-language lists other packages read instead of keeping copies.

use xian_compiler_core::{
    allowed_annotation_types, diagnose_contract, is_vm_builtin_callable, CompileOptions,
    VM_BUILTIN_CALLABLES, XIAN_VM_V1_PROFILE, XIAN_VM_V2_PROFILE,
};

#[test]
fn the_callable_builtin_list_is_what_the_vm_resolves() {
    for name in VM_BUILTIN_CALLABLES {
        assert!(is_vm_builtin_callable(name), "{name}");
    }
    for name in ["float", "print", "True", "import", "Len", ""] {
        assert!(!is_vm_builtin_callable(name), "{name}");
    }
    let mut unique = VM_BUILTIN_CALLABLES.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), VM_BUILTIN_CALLABLES.len());
    for name in [
        "len",
        "Exception",
        "sqrt",
        "quantize",
        "mul_div_floor",
        "mul_div_ceil",
    ] {
        assert!(VM_BUILTIN_CALLABLES.contains(&name), "{name}");
    }
}

#[test]
fn annotation_types_add_the_profile_number_type() {
    let v2 = allowed_annotation_types(XIAN_VM_V2_PROFILE).unwrap();
    assert!(v2.contains(&"decimal") && !v2.contains(&"float"));
    let v1 = allowed_annotation_types(XIAN_VM_V1_PROFILE).unwrap();
    assert!(v1.contains(&"float") && !v1.contains(&"decimal"));
    assert!(v2.is_sorted() && v1.is_sorted());
    assert_eq!(
        allowed_annotation_types("xian_vm_v9")
            .unwrap_err()
            .to_string(),
        "vm_profile: unsupported profile 'xian_vm_v9'"
    );

    let options = CompileOptions {
        vm_profile: XIAN_VM_V2_PROFILE.to_owned(),
    };
    let source = "@export\ndef f(value: object):\n    return 1\n";
    let message = &diagnose_contract("con_types", source, &options)[0].message;
    assert_eq!(
        message,
        &format!(
            "Type annotation 'object' is not allowed; use one of: {}",
            v2.join(", ")
        )
    );
}
