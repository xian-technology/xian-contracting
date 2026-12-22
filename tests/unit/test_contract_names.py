from unittest import TestCase

import xian_compiler_core

from contracting.names import (
    MAX_CONTRACT_NAME_LENGTH,
    assert_safe_contract_name,
    is_safe_contract_name,
)
from contracting.storage.driver import Driver


class TestContractNames(TestCase):
    def setUp(self):
        self.driver = Driver()
        self.driver.flush_full()

    def tearDown(self):
        self.driver.flush_full()
        self.driver.close()

    def test_safe_contract_name_helper_accepts_valid_names(self):
        self.assertTrue(is_safe_contract_name("submission"))
        self.assertTrue(is_safe_contract_name("con_example_2"))
        self.assertEqual(assert_safe_contract_name("con_example"), "con_example")

    def test_safe_contract_name_helper_rejects_unsafe_names(self):
        for name in (
            "",
            "Con_upper",
            "con.bad",
            "con-bad",
            "con:bad",
            "con bad",
            "1con_bad",
            "_hidden",
        ):
            self.assertFalse(is_safe_contract_name(name))
            with self.assertRaises(AssertionError):
                assert_safe_contract_name(name)

    def test_safe_contract_name_helper_rejects_what_is_not_a_short_text_name(self):
        self.assertTrue(is_safe_contract_name("a" * 64))
        for name in ("a" * 65, "con_é", "con_\ud800", "con_a\n", None, 1, b"con_a"):
            self.assertIs(is_safe_contract_name(name), False)
            with self.assertRaises(AssertionError):
                assert_safe_contract_name(name)

    def test_the_name_rule_is_the_compiler_cores(self):
        self.assertIs(is_safe_contract_name, xian_compiler_core.is_safe_contract_name)
        self.assertEqual(MAX_CONTRACT_NAME_LENGTH, xian_compiler_core.MAX_CONTRACT_NAME_BYTES)

    def test_driver_set_contract_rejects_unsafe_name(self):
        with self.assertRaises(AssertionError):
            self.driver.set_contract(
                name="con.bad",
                source="@export\ndef ping():\n    return 1\n",
            )

    def test_driver_set_contract_from_source_rejects_unsafe_name(self):
        with self.assertRaises(AssertionError):
            self.driver.set_contract_from_source(
                name="con:bad",
                source="@export\ndef ping():\n    return 1\n",
            )
