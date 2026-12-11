use xian_compiler_core::{
    compile_contract_artifact, compile_contract_source, diagnose_contract, lower_source_to_ir,
    lower_source_to_ir_json, CompileOptions, CompilerDiagnostic, SourceRange,
};

const MODULE: &str = "con_locations";

fn expect_position(source: &str, code: &str, range: SourceRange) {
    let options = CompileOptions::default();
    let diagnostics = diagnose_contract(MODULE, source, &options);
    let [diagnostic]: &[CompilerDiagnostic] = diagnostics.as_slice() else {
        panic!("expected one diagnostic: {diagnostics:?}");
    };
    assert_eq!(diagnostic.code, code);
    assert_eq!(diagnostic.range, Some(range));
    assert_eq!(
        compile_contract_artifact(MODULE, source, &options).unwrap_err(),
        diagnostics
    );
    assert_eq!(
        compile_contract_source(MODULE, source, &options).unwrap_err(),
        diagnostics
    );
    assert_eq!(
        lower_source_to_ir(MODULE, source, &options).unwrap_err(),
        diagnostics
    );
    assert_eq!(
        lower_source_to_ir_json(MODULE, source, &options).unwrap_err(),
        diagnostics
    );
}

#[test]
fn lint_diagnostics_keep_authored_lines_and_columns() {
    expect_position(
        "# Header\r\n\r\n@export\r\ndef report():\r\n  return ('雪', open('item'))\r\n",
        "xian.lint.E014",
        SourceRange {
            start_line: 5,
            start_column: 15,
            end_line: 5,
            end_column: 27,
        },
    );
}

#[test]
fn parse_diagnostics_keep_authored_lines() {
    expect_position(
        "# Header\n\n@export\ndef report(:\n",
        "xian.syntax.parse_error",
        SourceRange {
            start_line: 4,
            start_column: 11,
            end_line: 4,
            end_column: 12,
        },
    );
}

#[test]
fn parse_diagnostics_at_eof_are_points_in_authored_source() {
    for (source, line, column) in [("x = (", 1, 5), ("雪 = (", 1, 5), ("x = (\r\n", 2, 0)] {
        expect_position(
            source,
            "xian.syntax.parse_error",
            SourceRange {
                start_line: line,
                start_column: column,
                end_line: line,
                end_column: column,
            },
        );
    }
}

#[test]
fn lowering_diagnostics_report_the_authored_parameter() {
    expect_position(
        "# Header\r\n\r\n@export\r\ndef report(\r\n  amount  : int, /,\r\n):\r\n  return amount\r\n",
        "xian.ir.lowering_error",
        SourceRange {
            start_line: 5,
            start_column: 2,
            end_line: 5,
            end_column: 15,
        },
    );
}

#[test]
fn lowering_diagnostics_keep_authored_import_alias_positions() {
    expect_position(
        "# Rates\nimport currency as rates\n\n# Duplicate\nimport oracle   as   rates\n\n@export\ndef report():\n    return 1\n",
        "xian.ir.lowering_error",
        SourceRange {
            start_line: 5,
            start_column: 7,
            end_line: 5,
            end_column: 26,
        },
    );
}

#[test]
fn lowering_diagnostics_inside_fstrings_use_authored_unicode_columns() {
    expect_position(
        "# Header\n\n@export\ndef report():\n  return f\"😀{[item async for item in entries]}\"\n",
        "xian.ir.lowering_error",
        SourceRange {
            start_line: 5,
            start_column: 13,
            end_line: 5,
            end_column: 45,
        },
    );
}
