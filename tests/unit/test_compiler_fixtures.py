from __future__ import annotations

import json

from contracting.artifacts import validate_contract_artifacts
from contracting.compiler.fixtures import (
    COMPILER_FIXTURE_SCHEMA_V1,
    build_compiler_fixture,
    build_compiler_fixture_from_path,
    fixture_name_for_module,
)


def test_fixture_validates_against_the_original_source_file(tmp_path):
    source = "@export\r\ndef quote():\r\n    return '€'\r\n"
    path = tmp_path / "con_quote.s.py"
    path.write_bytes(source.encode("utf-8"))
    fixture = build_compiler_fixture_from_path(path)

    validate_contract_artifacts(
        module_name="con_quote", artifacts=fixture["artifact"], input_source=source
    )
    assert fixture["input_source"] == source


def test_build_compiler_fixture_records_artifact_contract() -> None:
    source = """
counter = Variable()

@export
def get():
    return counter.get()
"""

    fixture = build_compiler_fixture(
        module_name="con_counter",
        source=source,
    )

    assert fixture["schema"] == COMPILER_FIXTURE_SCHEMA_V1
    assert fixture["expected"] == {"accepted": True}
    assert fixture["module_name"] == "con_counter"
    assert fixture["normalized_source"] == fixture["artifact"]["source"]
    assert fixture["artifact"]["module_name"] == "con_counter"
    assert fixture["artifact"]["vm_profile"] == "xian_vm_v2"
    assert fixture["artifact"]["hashes"]["source_sha256"]
    assert fixture["artifact"]["hashes"]["vm_ir_sha256"]
    assert json.loads(fixture["artifact"]["vm_ir_json"]) == fixture["vm_ir"]


def test_build_compiler_fixture_records_rejection() -> None:
    fixture = build_compiler_fixture(
        module_name="con_bad",
        source="def broken(:\n",
    )

    assert fixture["expected"] == {"accepted": False}
    assert fixture["diagnostics"][0]["severity"] == "error"
    assert fixture["diagnostics"][0]["code"] == "xian.syntax.parse_error"
    assert "artifact" not in fixture


def test_fixture_name_for_module_is_filesystem_safe() -> None:
    assert fixture_name_for_module("con-demo.contract") == "con_demo_contract"
