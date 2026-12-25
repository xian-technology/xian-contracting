//! Admission (xian_vm_v2) refuses statements that do not stand where the
//! source shows them, and jumps and targets Python itself does not compile.
//! The archival V1 profile keeps its original rules.
use xian_compiler_core::{
    compile_contract_source, diagnose_contract, CompileOptions, SourceRange, XIAN_VM_V1_PROFILE,
};

fn codes(source: &str, profile: Option<&str>) -> Vec<String> {
    let options = profile.map_or_else(CompileOptions::default, |profile| CompileOptions {
        vm_profile: profile.to_owned(),
    });
    diagnose_contract("con_layout", source, &options)
        .into_iter()
        .map(|diagnostic| diagnostic.code)
        .collect()
}

/// A withdrawal whose check after the effect starts with `gap`.
fn withdraw(gap: &str) -> String {
    format!(
        "pot = Variable(default_value=0)\n\n@export\ndef withdraw(amount: int):\n    \
         pot.set(pot.get() - amount)\n{gap}assert pot.get() >= 0\n"
    )
}

#[test]
fn a_statement_cannot_hide_its_indentation() {
    for gap in [
        "\\\n    ",
        "\\\r\n    ",
        "\\\r    ",
        "    \\\n    ",
        "\\\n\\\n    ",
        "\x0c\\\n    ",
        "    \x0c",
        "    \x0c    ",
        "\x0c    ",
    ] {
        assert_eq!(codes(&withdraw(gap), None), ["xian.lint.E028"], "{gap:?}");
        let options = CompileOptions::default();
        assert!(compile_contract_source("con_layout", &withdraw(gap), &options).is_err());
    }
    // Read by the V1 lexer as it always was: the check is a module statement.
    for gap in ["\\\n    ", "    \x0c"] {
        assert!(codes(&withdraw(gap), Some(XIAN_VM_V1_PROFILE)).is_empty());
    }
}

#[test]
fn a_hidden_indentation_is_reported_where_the_statement_starts() {
    let source = withdraw("\\\n    ");
    let diagnostics = diagnose_contract("con_layout", &source, &CompileOptions::default());
    assert_eq!(
        diagnostics[0].range,
        Some(SourceRange {
            start_line: 7,
            start_column: 0,
            end_line: 7,
            end_column: 4,
        })
    );
}

#[test]
fn ordinary_continuations_and_page_breaks_stay_valid() {
    for source in [
        withdraw("    "),
        withdraw("\x0c\n    "),
        withdraw("    # note \\\n    "),
        "@export\ndef f():\n    x = 1 + \\\n        2\n    return x\n".to_owned(),
        "@export\ndef f():\n    x = 1 + \\\n\\\n        2\n    return x\n".to_owned(),
        "@export\ndef f():\n    x = [\n\\\n    1]\n    return x\n".to_owned(),
        "@export\ndef f():\n    x = '''\n\\\n    a'''\n    return x\n".to_owned(),
        "@export\ndef f():\n    x =\x0c1; y = 2\n    return x + y\n".to_owned(),
        "@export\r\ndef f():\r\n\treturn 1\r\n".to_owned(),
    ] {
        assert!(codes(&source, None).is_empty(), "{source:?}");
    }
}

fn function(body: &str) -> String {
    format!("@export\ndef f(a: int):\n{body}    return a\n")
}

#[test]
fn jumps_and_augmented_targets_python_refuses_are_refused() {
    let module = "x = 1\n\n@export\ndef f():\n    return x\n";
    for source in [
        function("    if a > 5:\n        break\n"),
        function("    if a > 5:\n        continue\n"),
        function("    for i in [a]:\n        pass\n    else:\n        break\n"),
        function("    while a > 5:\n        a -= 1\n    else:\n        continue\n"),
        function("    b = 1\n    a, b += 1\n"),
        function("    [a] += [1]\n"),
        format!("return\n{module}"),
        format!("break\n{module}"),
        format!("if True:\n    return 1\n{module}"),
        format!("for i in [1]:\n    return i\n{module}"),
    ] {
        assert_eq!(codes(&source, None), ["xian.lint.E029"], "{source}");
        assert!(
            codes(&source, Some(XIAN_VM_V1_PROFILE)).is_empty(),
            "{source}"
        );
    }
    // A loop around a function is not a loop around the function's statements.
    let nested = "for i in [1]:\n    @export\n    def f():\n        break\n";
    assert_eq!(codes(nested, None), ["xian.lint.E029"]);
}

#[test]
fn jumps_inside_loops_stay_valid() {
    for source in [
        function("    for i in [a]:\n        if i:\n            break\n        continue\n"),
        function("    for i in [a]:\n        for j in [a]:\n            pass\n        else:\n            break\n"),
        function("    while a > 5:\n        a -= 1\n        if a:\n            return a\n"),
        function("    (a) += 1\n"),
        format!("for i in [1]:\n    break\n{}", function("")),
    ] {
        assert!(codes(&source, None).is_empty(), "{source}");
    }
}

#[test]
fn a_function_with_type_parameters_is_refused_instead_of_losing_them() {
    // The stored source and the IR have no place for them: `[int]` renames
    // the annotation in Python, while the VM would still check an int.
    for parameters in ["[T]", "[int]", "[T: int]", "[*Ts]", "[**P]"] {
        let source = format!("@export\ndef f{parameters}(a: int):\n    return a\n");
        assert_eq!(
            codes(&source, None),
            ["xian.syntax.unsupported_statement.type_params"],
            "{parameters}"
        );
        assert!(codes(&source, Some(XIAN_VM_V1_PROFILE)).is_empty());
    }
}
