import tempfile
from decimal import Decimal
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock

import pytest
from xian_runtime_types.collections import ContractingFrozenSet, ContractingSet

from contracting.artifacts import CONTRACT_ARTIFACT_FORMAT_V1
from contracting.local import (
    AbstractContract,
    ContractingClient,
)
from contracting.storage.driver import Driver


class TestClient(TestCase):
    def setUp(self):
        self.client = None

        self.driver = Driver()
        self.addCleanup(self.driver.close)

    def tearDown(self):
        if self.client:
            self.client.close()

    def test_set_submission_updates_native_source_and_ir(self):
        self.client = ContractingClient(driver=self.driver)
        original_source = self.client.get_contract_source("submission")
        original_ir = self.client.get_contract_ir("submission")
        replacement = Path.home() / "updated_submission.s.py"
        replacement.write_text("@export\ndef version():\n    return 2\n")
        self.driver.set_var("submission", "old_value", value=1)
        self.driver.commit()

        self.client.set_submission_contract(filename=replacement)

        self.assertNotEqual(original_source, self.client.get_contract_source("submission"))
        self.assertNotEqual(original_ir, self.client.get_contract_ir("submission"))
        self.assertEqual(self.client.submission_contract.version(), 2)
        with Driver(storage_home=self.driver.storage_home) as reopened:
            with ContractingClient(submission_filename=None, driver=reopened) as reader:
                self.assertEqual(reader.submission_contract.version(), 2)
                self.assertIsNone(reopened.get_var("submission", "old_value"))

    def test_set_submission_without_commit_keeps_previous_submission_on_disk(self):
        self.client = ContractingClient(driver=self.driver)
        original_source = self.client.get_contract_source("submission")
        self.driver.set_var("submission", "old_value", value=1)
        self.driver.commit()
        replacement = Path.home() / "updated_submission.s.py"
        replacement.write_text("@export\ndef version():\n    return 2\n")

        self.client.set_submission_contract(filename=replacement, commit=False)

        self.assertEqual(self.client.submission_contract.version(), 2)
        self.assertIsNone(self.driver.get_var("submission", "old_value"))
        with Driver(storage_home=self.driver.storage_home) as reopened:
            self.assertEqual(reopened.get_contract_source("submission"), original_source)
            self.assertEqual(reopened.get_var("submission", "old_value"), 1)

        self.driver.rollback()
        self.assertEqual(self.client.get_contract_source("submission"), original_source)
        self.assertEqual(self.driver.get_var("submission", "old_value"), 1)

    def test_default_submission_seeds_source_and_ir(self):
        self.client = ContractingClient(driver=self.driver)

        self.assertIsNotNone(
            self.client.raw_driver.get("submission.__source__")
        )
        self.assertIsNotNone(
            self.client.raw_driver.get("submission.__xian_ir_v1__")
        )

    def test_can_create_instance_without_submission_contract(self):
        self.client = ContractingClient(submission_filename=None, driver=self.driver)

        self.assertIsNotNone(self.client)

    def test_close_closes_owned_driver(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            client = ContractingClient(
                submission_filename=None,
                storage_home=Path(tmpdir),
            )
            store = client.raw_driver._store

            client.close()

            self.assertIsNone(store._env)

    def test_close_leaves_injected_driver_open(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            driver = Driver(storage_home=Path(tmpdir))
            client = ContractingClient(
                submission_filename=None,
                driver=driver,
            )

            client.close()

            driver.set_var("currency", "balances", ["alice"], value=1000)
            driver.commit()
            self.assertEqual(
                driver.get_var("currency", "balances", ["alice"]),
                1000,
            )
            driver.close()

    def test_context_manager_closes_owned_driver(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with ContractingClient(
                submission_filename=None,
                storage_home=Path(tmpdir),
            ) as client:
                store = client.raw_driver._store

            self.assertIsNone(store._env)

    def test_gets_submission_contract_from_state_if_no_filename_provided(self):
        self.driver.set_contract_from_source(
            name="submission", source="@export\ndef submit_contract():\n    pass",
        )
        self.driver.commit()

        self.client = ContractingClient(submission_filename=None, driver=self.driver)

        self.assertIsNotNone(self.client.submission_contract)

    def test_flush_clears_the_submission_proxy_when_there_is_no_source_file(self):
        self.driver.set_contract_from_source(
            name="submission", source="@export\ndef submit_contract():\n    pass",
        )
        self.driver.commit()
        self.client = ContractingClient(submission_filename=None, driver=self.driver)

        self.client.flush()

        self.assertIsNone(self.client.get_contract_ir("submission"))
        self.assertIsNone(self.client.submission_contract)
        with self.assertRaisesRegex(AssertionError, "No submission contract set"):
            self.client.submit("@export\ndef answer():\n    return 42", name="con_answer")

    def test_set_submission_contract__sets_from_submission_filename_property(self):
        self.client = ContractingClient(driver=self.driver)

        self.client.raw_driver.flush_full()
        self.client.submission_contract = None

        contract = self.client.get_contract_ir('submission')
        self.assertIsNone(contract)
        self.assertIsNone(self.client.submission_contract)

        self.client.set_submission_contract()

        contract = self.client.get_contract_ir('submission')
        self.assertIsNotNone(contract)
        self.assertIsNotNone(self.client.submission_contract)

    def test_set_submission_contract__sets_from_submission_from_state(self):
        self.client = ContractingClient(driver=self.driver)

        self.client.raw_driver.flush_full()
        self.client.submission_contract = None

        contract = self.client.get_contract_ir('submission')
        self.assertIsNone(contract)
        self.assertIsNone(self.client.submission_contract)

        self.driver.set_contract_from_source(
            name="submission", source="@export\ndef submit_contract():\n    pass",
        )
        self.driver.commit()

        self.client.set_submission_contract()

        contract = self.client.get_contract_ir('submission')
        self.assertIsNotNone(contract)
        self.assertIsNotNone(self.client.submission_contract)

    def test_set_submission_contract__no_contract_provided_or_found_raises_AssertionError(self):
        self.client = ContractingClient(driver=self.driver)

        self.client.raw_driver.flush_full()
        self.client.submission_filename = None

        with self.assertRaises(AssertionError):
            self.client.set_submission_contract()

    def test_submit__raises_AssertionError_if_no_submission_contract_set(self):
        self.client = ContractingClient(submission_filename=None, driver=self.driver)

        with self.assertRaises(AssertionError):
            self.client.submit(f="")

    def test_closure_to_code_string_preserves_original_source(self):
        self.client = ContractingClient(submission_filename=None, driver=self.driver)

        def con_nested_source():
            values=[1,2,3]

            @export
            def get():
                return values[0]

        code, name = self.client.closure_to_code_string(con_nested_source)

        self.assertEqual(name, "con_nested_source")
        self.assertIn("values=[1,2,3]", code)

    def test_closure_to_code_string_does_not_execute_source(self):
        self.client = ContractingClient(submission_filename=None, driver=self.driver)
        sentinel = Path.home() / "xian_closure_source_probe"

        def con_source_probe():
            payload = f"; touch {sentinel}"

            @export
            def get():
                return payload

        code, name = self.client.closure_to_code_string(con_source_probe)

        self.assertEqual(name, "con_source_probe")
        self.assertIn("touch", code)
        self.assertFalse(sentinel.exists())

    def test_submit_with_a_function_preserves_multiline_string_contents(self):
        self.client = ContractingClient(driver=self.driver)

        def con_multiline_source():
            @export
            def read():
                return """first
                    second
                """

            @export
            def read_formatted():
                return f"""first {2}
second
                """

            @export
            def read_debug():
                return f"""{(
                    2
                )=}"""

        self.client.submit(con_multiline_source)

        proxy = self.client.get_contract_proxy("con_multiline_source")
        self.assertEqual(proxy.read(), "first\n                    second\n                ")
        self.assertEqual(proxy.read_formatted(), "first 2\nsecond\n                ")
        self.assertEqual(proxy.read_debug(), "(\n                    2\n                )=2")

    def test_hash_proxy_uses_the_same_decimal_keys_as_the_vm(self):
        self.client = ContractingClient(driver=self.driver)
        self.client.submit(
            """values = Hash()

@export
def store(key: decimal):
    values[key] = 9
    values[key, 'nested'] = 7

@export
def read(key: decimal):
    return values[key]
""",
            name="con_decimal_keys",
        )
        proxy = self.client.get_contract_proxy("con_decimal_keys")
        key = Decimal("2.00")

        proxy.store(key=key)

        self.assertEqual(proxy.values[key], 9)
        self.assertEqual(proxy.values[key, "nested"], 7)
        self.assertEqual(proxy.values.all(key), [7])
        proxy.values[key] = 11
        self.assertEqual(proxy.read(key=key), 11)

    def test_build_contract_artifacts_returns_canonical_bundle(self):
        self.client = ContractingClient(submission_filename=None, driver=self.driver)

        artifacts = self.client.build_contract_artifacts(
            """
v = Variable()

@construct
def seed(value: int = 1):
    v.set(value)

@export
def ping():
    return v.get()
""",
            name="con_bundle_probe",
        )

        self.assertEqual(artifacts["format"], CONTRACT_ARTIFACT_FORMAT_V1)
        self.assertEqual(artifacts["module_name"], "con_bundle_probe")
        self.assertEqual(artifacts["vm_profile"], "xian_vm_v2")
        self.assertIn("source", artifacts)
        self.assertNotIn("runtime_code", artifacts)
        self.assertIn("vm_ir_json", artifacts)
        self.assertIn("hashes", artifacts)

    def test_submit_includes_source_code(self):
        self.client = ContractingClient(submission_filename=None, driver=self.driver)
        self.client.submission_contract = Mock()

        code = """
v = Variable()

@construct
def seed(value: int = 1):
    v.set(value)

@export
def ping():
    return v.get()
"""
        self.client.submit(f=code, name="con_submit_probe")

        self.client.submission_contract.submit_contract.assert_called_once()
        kwargs = self.client.submission_contract.submit_contract.call_args.kwargs
        self.assertEqual(kwargs["name"], "con_submit_probe")
        self.assertIn("def ping():", kwargs["code"])
        self.assertNotIn("deployment_artifacts", kwargs)

    def test_abstract_function_call_raises_result_on_error_by_default(self):
        error = RuntimeError("boom")
        output = {
            "status_code": 1,
            "result": error,
            "chi_used": 5,
            "writes": {},
            "events": [],
        }
        executor = Mock()
        executor.execute.return_value = output

        contract = AbstractContract(
            name="test_contract",
            signer="stu",
            environment={},
            executor=executor,
            funcs=[("failing_function", [])],
        )

        with self.assertRaisesRegex(RuntimeError, "boom"):
            contract.failing_function()

    def test_abstract_function_call_returns_full_output_on_error_when_requested(self):
        error = RuntimeError("boom")
        output = {
            "status_code": 1,
            "result": error,
            "chi_used": 5,
            "writes": {},
            "events": [],
        }
        executor = Mock()
        executor.execute.return_value = output

        contract = AbstractContract(
            name="test_contract",
            signer="stu",
            environment={},
            executor=executor,
            funcs=[("failing_function", [])],
        )

        result = contract.failing_function(return_full_output=True)

        self.assertIs(result, output)
        self.assertEqual(result["status_code"], 1)
        self.assertIs(result["result"], error)


@pytest.mark.parametrize("staged", [None, 42])
def test_missing_submission_never_commits_a_borrowed_drivers_pending_writes(tmp_path, staged):
    with Driver(storage_home=tmp_path) as driver:
        driver.set("con_ledger.value", 7)
        driver.commit()
        driver.set("con_ledger.value", staged, is_txn_write=True)
        before = driver.snapshot_state()
        with pytest.raises(ValueError, match=r"commit.*rollback.*submission_filename=None"):
            ContractingClient(driver=driver)

        assert driver.snapshot_state() == before
        assert driver.value_from_disk("con_ledger.value") == 7
        assert not driver.has_contract("submission")
        with ContractingClient(driver=driver, submission_filename=None) as client:
            assert client.submission_contract is None
            assert client.get_var("con_ledger", "value") == staged

        driver.rollback()
        assert driver.get("con_ledger.value") == 7
        with ContractingClient(driver=driver) as client:
            assert client.submission_contract is not None
            assert not driver.pending_items()


def test_second_client_does_not_commit_a_borrowed_drivers_pending_deployment(tmp_path):
    with Driver(storage_home=tmp_path) as driver, ContractingClient(driver=driver) as writer:
        writer.submit("@export\ndef value():\n    return 17", name="con_pending")
        with ContractingClient(driver=driver) as reader:
            assert reader.get_contract_proxy("con_pending").value() == 17

        driver.rollback()
        assert writer.get_contract_proxy("con_pending") is None
        assert driver.has_contract("submission")


def test_default_client_runs_exact_native_arithmetic(tmp_path):
    from decimal import Decimal

    with ContractingClient(storage_home=tmp_path) as client:
        assert client.vm_profile == "xian_vm_v2"
        client.submit("@export\ndef divide():\n    return 1 / 3", name="con_divide")
        assert client.get_contract_proxy("con_divide").divide() == Decimal("0." + "3" * 30)


def test_native_client_lint_reports_and_raises_canonical_diagnostics(tmp_path):
    with ContractingClient(storage_home=tmp_path, submission_filename=None) as client:
        valid = "@export\ndef answer():\n    return 42\n"
        assert client.lint(valid) is None
        assert client.lint(valid, raise_errors=True) is None

        rejected = '@export\ndef forbidden():\n    return open("file")\n'
        diagnostics = client.lint(rejected)
        assert diagnostics[0]["code"] == "xian.lint.E014"
        assert "'open' is not allowed" in diagnostics[0]["message"]
        with pytest.raises(ValueError, match="'open' is not allowed"):
            client.lint(rejected, raise_errors=True)


def test_unnamed_client_source_can_import_any_contract_name(tmp_path):
    source = """\
import con_lint
import con_compile

@export
def total():
    return con_lint.value() + con_compile.value()
"""
    with ContractingClient(storage_home=tmp_path) as client:
        for name in ("con_lint", "con_compile"):
            client.submit("@export\ndef value():\n    return 2", name=name)
        assert client.lint(source) is None
        with pytest.raises(AssertionError, match="No name provided"):
            client.submit(source)
        with pytest.raises(AssertionError, match="No name provided"):
            client.build_contract_artifacts(source)
        client.submit(client.compile(source), name="con_caller")
        assert client.get_contract_proxy("con_caller").total() == 4


def test_client_checks_function_imports_against_inferred_deployment_name(tmp_path):
    def con_loop():
        import con_loop

        @export
        def value():
            return con_loop.value()

    with ContractingClient(storage_home=tmp_path) as client:
        assert client.lint(con_loop)[0]["code"] == "xian.lint.E027"
        with pytest.raises(ValueError, match="cannot import itself"):
            client.compile(con_loop)
        with pytest.raises(ValueError, match="cannot import itself"):
            client.build_contract_artifacts(con_loop)
        client.submit("@export\ndef value():\n    return 7", name="con_loop")
        client.submit(con_loop, name="con_renamed")
        assert client.get_contract_proxy("con_renamed").value() == 7


@pytest.mark.parametrize("name", ["Con_token", "a" * 65, "token:v2", "__main__", "con_é"])
def test_client_refuses_artifacts_for_an_undeployable_name(tmp_path, name):
    source = "@export\ndef read():\n    return 17"
    with ContractingClient(storage_home=tmp_path) as client:
        with pytest.raises(AssertionError, match="Contract name"):
            client.submit(source, name=name)
        with pytest.raises(ValueError, match="Invalid contract name"):
            client.build_contract_artifacts(source, name=name)


def test_client_checks_the_deployment_name_after_overriding_the_function_name(tmp_path):
    def Token():
        @export
        def read():
            return 17

    with ContractingClient(storage_home=tmp_path) as client:
        with pytest.raises(ValueError, match="Invalid contract name"):
            client.build_contract_artifacts(Token)
        name = "a" * 64
        assert client.build_contract_artifacts(Token, name=name)["module_name"] == name
        client.submit(Token, name=name)
        assert client.get_contract_proxy(name).read() == 17


def test_client_keeps_the_start_of_a_multiline_decorator(tmp_path):
    # fmt: off
    def con_wrapped():
        @(
            export
        )
        def answer():
            return 9007199254740993
    # fmt: on

    source = "@(\n    export\n)\ndef answer():\n    return 9007199254740993\n"
    with ContractingClient(storage_home=tmp_path) as client:
        assert client.lint(source) is None
        assert client.lint(con_wrapped) is None
        assert client.compile(con_wrapped) == client.compile(source)
        client.submit(con_wrapped)
        assert client.get_contract_proxy("con_wrapped").answer() == 9007199254740993


def test_native_client_compiles_and_lints_function_source(tmp_path):
    with ContractingClient(storage_home=tmp_path) as client:
        def con_function_source():
            @export
            def answer():
                return 42

        assert client.lint(con_function_source) is None
        source = client.compile(con_function_source)
        assert "def answer():" in source
        assert "return 42" in source
        client.submit(source, name="con_function_source")
        assert client.get_contract_proxy("con_function_source").answer() == 42


def test_native_client_preserves_explicit_environment_and_adapter_defaults(tmp_path):
    from xian_runtime_types.time import Datetime

    environment = {"now": Datetime(2020, 1, 1)}
    with ContractingClient(storage_home=tmp_path, environment=environment) as client:
        client.submit("@export\ndef current_year():\n    return now.year\n", name="con_time")
        contract = client.get_contract_proxy("con_time")
        assert contract.current_year() == 2020
        assert contract.current_year(environment={"now": Datetime(2024, 1, 1)}) == 2024
        assert environment["now"].year == 2020

        output = client.executor.execute(
            sender="alice", contract_name="con_time", function_name="current_year", kwargs={}
        )
        assert output["status_code"] == 0, output["result"]
        assert output["result"] == 1970


def test_native_client_defaults_to_unmetered_calls_and_supports_explicit_metering(tmp_path):
    from contracting import constants

    with ContractingClient(storage_home=tmp_path) as client:
        client.submit("@export\ndef answer():\n    return 42\n", name="con_meter")
        contract = client.get_contract_proxy("con_meter")
        unmetered = contract.answer(return_full_output=True)
        metered = contract.answer(metering=True, return_full_output=True)
        assert unmetered["result"] == metered["result"] == 42
        assert unmetered["chi_used"] == constants.TRANSACTION_BASE_CHI
        assert metered["chi_used"] > unmetered["chi_used"]


def test_local_proxy_forwards_declared_arguments_that_match_call_options(tmp_path):
    source = """\
@export
def inspect_call(signer: str, executor: str, func: str, chi: int, return_full_output: bool):
    return [signer, executor, func, chi, return_full_output, ctx.signer]
"""
    with ContractingClient(storage_home=tmp_path, signer="alice") as client:
        client.submit(source, name="con_call_options")
        contract = client.get_contract_proxy("con_call_options")

        assert contract.inspect_call(
            signer="owner", executor="worker", func="action", chi=7, return_full_output=True
        ) == ["owner", "worker", "action", 7, True, "alice"]


def test_local_proxy_calls_export_named_now(tmp_path):
    with ContractingClient(storage_home=tmp_path) as client:
        client.submit("@export\ndef now():\n    return 42", name="con_clock")

        assert client.get_contract_proxy("con_clock").now() == 42


def test_local_proxy_calls_export_named_environment(tmp_path):
    from xian_runtime_types.time import Datetime

    environment = {"now": Datetime(2020, 1, 1)}
    with ContractingClient(storage_home=tmp_path, environment=environment) as client:
        client.submit("@export\ndef environment():\n    return now.year", name="con_environment")

        assert client.get_contract_proxy("con_environment").environment() == 2020


def test_local_proxy_storage_works_when_exports_share_its_attribute_names(tmp_path):
    source = """\
count = Variable()
balances = Hash(default_value=0)

@construct
def seed():
    count.set(1)
    balances['alice'] = 7

@export
def name():
    return 'counter'

@export
def executor():
    return 'worker'

@export
def keys():
    return ['alice']
"""
    with ContractingClient(storage_home=tmp_path) as client:
        client.submit(source, name="con_counter")
        contract = client.get_contract_proxy("con_counter")

        assert contract.name() == "counter"
        assert contract.executor() == "worker"
        assert contract.keys() == ["alice"]
        assert "keys" in dir(contract)
        assert contract.count.get() == 1
        assert contract.balances["alice"] == 7
        assert contract.quick_read("balances", "alice") == 7
        contract.quick_write("balances", "alice", 9)
        assert contract.balances["alice"] == 9


@pytest.mark.parametrize("committed", [True, False])
def test_local_proxy_single_reads_do_not_decode_every_balance(tmp_path, committed):
    from unittest.mock import patch

    from contracting.storage import lmdb_store

    source = """\
count = Variable()
balances = Hash()

@export
def total():
    return count.get()
"""
    with ContractingClient(storage_home=tmp_path) as client:
        client.submit(source, name="con_ledger")
        proxy = client.get_contract_proxy("con_ledger")
        assert proxy.__source__ == client.get_contract_source("con_ledger")
        client.set_var("con_ledger", "count", value=0)
        for i in range(32):
            client.set_var("con_ledger", "balances", [str(i)], i)
        if committed:
            client.raw_driver.commit()

        with patch.object(lmdb_store, "decode", wraps=lmdb_store.decode) as decode:
            assert proxy.count.get() == 0
            assert proxy.balances["9"] == 9
            assert decode.call_count < 32

        for i in range(32):
            client.set_var("con_ledger", "balances", [str(i)], None)
        assert not hasattr(proxy, "balances")
        client.set_var("con_ledger", "balances", ["alice"], 7)
        assert proxy.balances["alice"] == 7


def test_local_proxy_can_override_context_without_shadowing_exports(tmp_path):
    from xian_runtime_types.time import Datetime

    with ContractingClient(storage_home=tmp_path) as client:
        client.submit("@export\ndef year():\n    return now.year", name="con_context")
        contract = client.get_contract_proxy("con_context")

        contract.environment = {"now": Datetime(2024, 1, 1)}
        assert contract.year() == 2024

        contract.environment = {}
        contract.now = lambda: Datetime(2025, 1, 1)
        assert contract.year() == 2025


def test_ordinary_call_name_argument_cannot_spoof_submission_context(tmp_path):
    with ContractingClient(storage_home=tmp_path) as client:
        client.submit(
            "@export\ndef submission_context(name: str):\n    return ctx.submission_name\n",
            name="con_context",
        )
        contract = client.get_contract_proxy("con_context")
        assert contract.submission_context(
            name="con_spoof", environment={"submission_name": "stale"}
        ) is None


@pytest.mark.parametrize(
    "key",
    [
        b"quote'\x00\t\xff",
        bytearray(b"quote'\x00\t\xff"),
        [Decimal("2.00")],
        [b"'"],
        [[Decimal("2.0"), bytearray(b"'")]],
        [(1, 2)],
        ContractingSet([b"'"]),
        ContractingFrozenSet([b"'"]),
        ContractingSet([(b"'",), ContractingFrozenSet([b"'"])]),
    ],
)
def test_local_hash_keys_match_the_vm_in_both_directions(tmp_path, key):
    source = """values = Hash()

@export
def put(key: Any):
    values[key] = 9
    values[key, "nested"] = 7

@export
def read(key: Any):
    return values[key]
"""
    with ContractingClient(storage_home=tmp_path) as client:
        client.submit(source, name="con_binary")
        proxy = client.get_contract_proxy("con_binary")
        proxy.put(key=key)
        assert proxy.values[key] == 9
        assert proxy.values[key, "nested"] == 7
        assert proxy.values.all(key) == [7]
        assert proxy.quick_read("values", key, ["nested"]) == 7
        assert client.get_var("con_binary", "values", [key]) == 9
        proxy.values[key] = 11
        client.raw_driver.commit()

    with ContractingClient(storage_home=tmp_path) as client:
        assert client.get_contract_proxy("con_binary").read(key=key) == 11

    with Driver(storage_home=tmp_path / "archive", vm_profile="xian_vm_v1") as archive:
        assert archive.make_key("con_binary", "values", [key]) == f"con_binary.values:{key}"


def test_v2_hash_key_part_renderer_keeps_dimensions_in_the_caller(tmp_path):
    from xian_vm_core import render_storage_key_part

    assert render_storage_key_part([Decimal("2.00"), b"'"]) == r"[2, b'\'']"
    assert render_storage_key_part((1, 2)) == "(1, 2)"
    assert render_storage_key_part("plain") == "plain"
    with pytest.raises(ValueError, match="Illegal delimiter"):
        render_storage_key_part([":"])
    with pytest.raises(ValueError, match="Illegal separator"):
        render_storage_key_part([Decimal("1.2")])
    cyclic = []
    cyclic.append(cyclic)
    with pytest.raises(ValueError, match="cyclic"):
        render_storage_key_part(cyclic)

    with ContractingClient(storage_home=tmp_path) as client:
        client.submit(
            """values = Hash()

@export
def put():
    values[1, 2] = 3
    values[(1, 2), 4] = 5
""",
            name="con_dimensions",
        )
        proxy = client.get_contract_proxy("con_dimensions")
        proxy.put()
        assert proxy.values[1, 2] == 3
        assert proxy.values[(1, 2), 4] == 5
        assert proxy.values.all((1, 2)) == [5]
        assert client.get_var("con_dimensions", "values", [(1, 2), 4]) == 5
