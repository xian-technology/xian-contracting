from unittest import TestCase

from contracting.compilation.compiler import ContractingCompiler
from contracting.compilation.vm import (
    XIAN_VM_V1_PROFILE,
    XIAN_VM_V2_PROFILE,
    VmCompatibilityChecker,
)


class TestVmCompatibilityChecker(TestCase):
    def setUp(self):
        self.checker = VmCompatibilityChecker()

    def test_vm_profile_accepts_basic_contract(self):
        source = """
values = Hash(default_value=0)

@export
def total(items: list[int]) -> int:
    running = 0
    for index in range(0, len(items)):
        running += items[index]
    values["count"] = len(items)
    return running
"""

        report = self.checker.check(source, profile=XIAN_VM_V1_PROFILE)

        self.assertTrue(report.compatible)
        self.assertEqual(report.feature_counts["range_calls"], 1)
        self.assertEqual(report.feature_counts["len_calls"], 2)

    def test_any_valid_contract_import_is_compatible(self):
        source = "import con_check\n\n@export\ndef f():\n    return con_check.g()\n"

        self.assertTrue(self.checker.check(source).compatible)

    def test_feature_counts_survive_a_byte_order_mark_or_literal_null(self):
        for profile in (XIAN_VM_V1_PROFILE, XIAN_VM_V2_PROFILE):
            for source in (
                "\ufeff@export\ndef f():\n    return len(['x'])",
                "@export\ndef f():\n    return len(['\x00'])",
            ):
                with self.subTest(profile=profile, source=source):
                    report = self.checker.check(source, profile=profile)
                    self.assertTrue(report.compatible)
                    self.assertEqual(report.feature_counts, {"len_calls": 1, "list_literals": 1})

    def test_vm_profile_accepts_while_loops(self):
        source = """
@export
def countdown(value: int):
    while value > 0:
        value -= 1
    return value
"""

        report = self.checker.check(source, profile=XIAN_VM_V1_PROFILE)

        self.assertTrue(report.compatible)
        self.assertEqual(report.feature_counts["while_loops"], 1)

    def test_vm_profile_accepts_list_comprehensions(self):
        source = """
@export
def compact(items: list[int]) -> list[int]:
    return [item for item in items if item > 0]
"""

        report = self.checker.check(source, profile=XIAN_VM_V1_PROFILE)

        self.assertTrue(report.compatible)
        self.assertEqual(report.feature_counts["list_comprehensions"], 1)

    def test_vm_profile_tracks_raise_and_bitwise_features(self):
        source = """
@export
def probe(value: int):
    if value < 0:
        raise Exception("negative")
    return (~value) ^ (value & 3)
"""

        report = self.checker.check(source, profile=XIAN_VM_V1_PROFILE)

        self.assertTrue(report.compatible)
        self.assertEqual(report.feature_counts["raise_statements"], 1)
        self.assertEqual(report.feature_counts["invert_ops"], 1)
        self.assertEqual(report.feature_counts["bitxor_ops"], 1)
        self.assertEqual(report.feature_counts["bitand_ops"], 1)

    def test_vm_profile_tracks_keyword_unpack_calls(self):
        source = """
def render(amount: int, to: str):
    return {"amount": amount, "to": to}

@export
def probe():
    payload = {"amount": 5, "to": "bob"}
    return render(**payload)
"""

        report = self.checker.check(source, profile=XIAN_VM_V1_PROFILE)

        self.assertTrue(report.compatible)
        self.assertEqual(report.feature_counts["keyword_unpack_calls"], 1)

    def test_vm_profile_accepts_set_usage(self):
        source = """
@export
def unique(value: str):
    seen = set()
    return value in seen
"""

        report = self.checker.check(source, profile=XIAN_VM_V1_PROFILE)

        self.assertTrue(report.compatible)
        self.assertEqual(report.feature_counts["set_calls"], 1)

    def test_vm_profile_preserves_base_lint_errors(self):
        source = """
class Bad:
    pass
"""

        report = self.checker.check(source, profile=XIAN_VM_V1_PROFILE)

        self.assertFalse(report.compatible)
        self.assertIn("class_def", {error.code for error in report.errors})


class TestCompilerVmCompatibility(TestCase):
    def test_compiler_exposes_vm_compatibility_reports(self):
        compiler = ContractingCompiler()
        source = """
@export
def render(values: list[int]):
    return dict(total=len(values))
"""

        report = compiler.check_vm_compatibility(source, profile=XIAN_VM_V1_PROFILE)

        self.assertTrue(report.compatible)
        self.assertEqual(report.feature_counts["dict_calls"], 1)
        self.assertEqual(report.feature_counts["len_calls"], 1)

    def test_compiler_vm_profile_allows_set_usage(self):
        compiler = ContractingCompiler()
        source = """
@export
def render(values: list[int]):
    seen = set()
    return len(seen)
"""

        code = compiler.parse_to_code(
            source,
            vm_profile=XIAN_VM_V1_PROFILE,
        )

        self.assertIn("set()", code)
