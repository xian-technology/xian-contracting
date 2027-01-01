from __future__ import annotations

import ast
import inspect
import json
import os
import tokenize
from datetime import datetime
from functools import partial
from io import StringIO
from pathlib import Path
from types import FunctionType

from xian_runtime_types.time import Datetime

from contracting import constants
from contracting.artifacts import (
    DEFAULT_VM_PROFILE,
    XIAN_VM_V2_PROFILE,
    build_contract_artifacts,
    compile_contract_source,
    diagnose_contract_source,
)
from contracting.local.native_executor import NativeExecutor
from contracting.names import is_safe_contract_name
from contracting.storage.driver import Driver, is_contract_artifact_key
from contracting.storage.orm import Hash, Variable

BUILTIN_SUBMISSION_SOURCE_PATH = (
    Path(__file__).resolve().parents[1] / "contracts" / "submission_source.s.py"
)


def _proxy_storage(proxy):
    name = object.__getattribute__(proxy, "name")
    driver = object.__getattribute__(proxy, "executor").driver
    return name, driver


def _call_environment(proxy, environment, now):
    context = dict(environment or object.__getattribute__(proxy, "environment"))
    # An explicit environment keeps its time. A call can override the
    # inherited clock without replacing the client's other settings.
    if now is not None and (not environment or context.get("now") is None):
        context["now"] = now
    elif context.get("now") is None:
        context["now"] = object.__getattribute__(proxy, "now")()
    return context


def _quick_key(driver, contract_name, variable, key, args):
    arguments = [] if key is None else [key]
    if isinstance(args, list):
        arguments.extend(args)
    return driver.make_key(contract_name, variable, arguments)


def _string_continuation_lines(source: str) -> set[int]:
    # On a token's first line, indentation is outside the literal. On later
    # lines even the spaces before a closing quote can belong to its value.
    literal_lines = set()
    interpolated_starts = []
    for token in tokenize.generate_tokens(StringIO(source).readline):
        if token.type in (tokenize.FSTRING_START, tokenize.TSTRING_START):
            interpolated_starts.append(token.start[0])
            continue
        if token.type in (tokenize.FSTRING_END, tokenize.TSTRING_END):
            # Debug fields can keep the whitespace in their expressions too.
            start = interpolated_starts.pop()
        elif token.type == tokenize.STRING:
            start = token.start[0]
        else:
            continue
        literal_lines.update(range(start + 1, token.end[0] + 1))
    return literal_lines


def _dedent_source(source: str, *, start_line: int = 0) -> str:
    lines = StringIO(source).readlines()
    first = lines[start_line]
    indent = first[: len(first) - len(first.lstrip(" \t"))]
    if not indent:
        return "".join(lines[start_line:])

    literal_lines = _string_continuation_lines(source)
    return "".join(
        line if number in literal_lines else line.removeprefix(indent)
        for number, line in enumerate(lines[start_line:], start_line + 1)
    )


class AbstractContract:
    def __init__(
        self,
        name,
        signer,
        environment,
        executor: NativeExecutor,
        funcs,
        return_full_output=False,
    ):
        self.name = name
        self.signer = signer
        self.environment = environment
        self.executor = executor
        self.functions = funcs
        call = self._abstract_function_call
        exports = self._exports = {}

        for func, parameters in funcs:
            call_defaults = {
                "signer": signer,
                "contract_name": name,
                "executor": executor,
                "func": func,
                "return_full_output": return_full_output,
                "environment": None,
                "chi": constants.DEFAULT_CHI,
                "metering": None,
                "now": None,
            }
            exports[func] = partial(call, frozenset(parameters), call_defaults)

    def __getattribute__(self, item):
        # Exports take precedence without replacing the attributes used by the proxy itself.
        exports = object.__getattribute__(self, "__dict__").get("_exports")
        if exports is not None and item in exports:
            return exports[item]
        return object.__getattribute__(self, item)

    def __dir__(self):
        exports = object.__getattribute__(self, "_exports")
        return sorted(set(super().__dir__()).union(exports))

    def keys(self):
        name, driver = _proxy_storage(self)
        return driver.keys(f"{name}.")

    def quick_read(self, variable, key=None, args=None):
        name, driver = _proxy_storage(self)
        return driver.get(_quick_key(driver, name, variable, key, args))

    def quick_write(self, variable, key=None, value=None, args=None):
        name, driver = _proxy_storage(self)
        driver.set(_quick_key(driver, name, variable, key, args), value)
        driver.commit()

    def __getattr__(self, item):
        name, driver = _proxy_storage(self)
        full_name = f"{name}.{item}"
        value = driver.get(full_name)
        if value is not None:
            if item.startswith("__"):
                return value
            return Variable(contract=name, name=item, driver=driver)
        if next(driver.iter_items(f"{full_name}:"), None) is not None:
            return Hash(contract=name, name=item, driver=driver)
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {item!r}")

    def now(self):
        d = datetime.today()
        return Datetime(d.year, d.month, d.day, hour=d.hour, minute=d.minute)

    def _abstract_function_call(self, parameters, call_defaults, /, **kwargs):
        # A keyword declared by the contract belongs to its ABI, even when it
        # has the same name as a local call option.
        options = {
            name: default if name in parameters else kwargs.pop(name, default)
            for name, default in call_defaults.items()
        }
        output = options["executor"].execute(
            sender=options["signer"],
            contract_name=options["contract_name"],
            function_name=options["func"],
            kwargs=kwargs,
            chi=options["chi"],
            environment=_call_environment(self, options["environment"], options["now"]),
            metering=options["metering"],
        )

        if options["return_full_output"]:
            return output
        if output["status_code"] == 1:
            raise output["result"]
        return output["result"]


def _client_profile(vm_profile, driver):
    if vm_profile is None:
        vm_profile = DEFAULT_VM_PROFILE if driver is None else driver.vm_profile
    if vm_profile != XIAN_VM_V2_PROFILE:
        raise ValueError("ContractingClient only supports xian_vm_v2")
    if driver is not None and driver.vm_profile != vm_profile:
        raise ValueError("client and storage driver profiles must match")
    return vm_profile


class ContractingClient:
    def __init__(
        self,
        signer="sys",
        submission_filename=str(BUILTIN_SUBMISSION_SOURCE_PATH),
        storage_home=None,
        driver: Driver | None = None,
        metering=False,
        environment: dict | None = None,
        vm_profile: str | None = None,
    ):
        self.vm_profile = _client_profile(vm_profile, driver)
        self._owns_driver = driver is None
        driver = (
            driver
            if driver is not None
            else Driver(storage_home=storage_home, vm_profile=self.vm_profile)
        )
        self.executor = NativeExecutor(driver, metering=metering)
        self.raw_driver = driver
        self.signer = signer
        self.submission_filename = submission_filename
        self.environment = environment if environment is not None else {}
        try:
            # The node marks its store before initializing submission and
            # opens it explicitly. An implicit local flush would erase it.
            if (
                self._owns_driver
                and storage_home is None
                and driver.get("__execution_policy") is not None
            ):
                raise ValueError(
                    "The default store contains node state. "
                    "Pass a separate storage_home for local contract tests."
                )
            self._initialize_submission()
        except BaseException:
            self.close()
            raise

    def _initialize_submission(self):
        if self.submission_filename is not None and not self.raw_driver.has_contract("submission"):
            if self.raw_driver.has_pending_writes():
                raise ValueError(
                    "Installing submission would commit pending driver writes. "
                    "Call driver.commit() or driver.rollback() first, "
                    "or pass submission_filename=None to skip installation."
                )
            source_code, vm_ir_json = self._load_submission_artifacts(self.submission_filename)
            self.raw_driver.set_contract(
                name="submission",
                source=source_code,
                vm_ir_json=vm_ir_json,
            )
            self.raw_driver.commit()
        self.submission_contract = self.get_contract_proxy("submission")

    def close(self) -> None:
        if self._owns_driver:
            self.raw_driver.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def set_submission_contract(self, filename=None, commit=True):
        """Replace submission in the driver's pending state; commit it by default."""
        state_contract = self.get_contract_proxy("submission")

        if filename is None:
            filename = self.submission_filename

        if filename is None and state_contract is None:
            raise AssertionError("No submission contract provided or found in state.")

        if filename is not None:
            source_code, vm_ir_json = self._load_submission_artifacts(filename)
            submission_keys = self.raw_driver.keys(f"submission{constants.INDEX_SEPARATOR}")
            self.raw_driver.apply_writes(dict.fromkeys(submission_keys))
            self.raw_driver.set_contract(
                name="submission",
                source=source_code,
                vm_ir_json=vm_ir_json,
            )

            if commit:
                self.raw_driver.commit()

        self.submission_contract = self.get_contract_proxy("submission")

    def _load_submission_artifacts(
        self,
        filename: str | os.PathLike[str],
    ) -> tuple[str, str]:
        source_code = Path(filename).resolve().read_text(encoding="utf-8")
        compiled = compile_contract_source(
            module_name="submission", source=source_code, vm_profile=self.vm_profile
        )
        return compiled["source"], compiled["vm_ir_json"]

    def flush(self):
        """Clear local state and load the configured submission contract, if any."""
        self.raw_driver.flush_full()
        self._initialize_submission()

    # Returns abstract contract which has partial methods mapped to each exported function.
    def get_contract_proxy(self, name):
        ir = self.raw_driver.get_contract_ir(name)
        if ir is None:
            return None
        funcs = [
            (function["name"], [param["name"] for param in function["parameters"]])
            for function in json.loads(ir)["functions"]
            if function["visibility"] == "export"
        ]

        return AbstractContract(
            name=name,
            signer=self.signer,
            environment=self.environment,
            executor=self.executor,
            funcs=funcs,
        )

    def get_contract_source(self, name):
        return self.raw_driver.get_contract_source(name)

    def get_contract_ir(self, name, *, vm_profile: str | None = None):
        return self.raw_driver.get_contract_ir(name, vm_profile=vm_profile)

    def closure_to_code_string(self, f):
        closure_code = _dedent_source(inspect.getsource(f))
        closure_tree = ast.parse(closure_code)

        # Remove the enclosing function by swapping out the function def node with its children
        assert len(closure_tree.body) == 1, "Module has multiple body nodes."
        assert isinstance(closure_tree.body[0], ast.FunctionDef), (
            "Function definition not found at root."
        )

        func_def_body = closure_tree.body[0]
        # A decorator's AST position points to the expression, which can be
        # several lines after the @. Keep the whole suite and its literal text.
        tokens = tokenize.generate_tokens(StringIO(closure_code).readline)
        first_line = next(
            (token.start[0] for token in tokens if token.type == tokenize.INDENT),
            func_def_body.body[0].lineno,
        )
        return _dedent_source(closure_code, start_line=first_line - 1), func_def_body.name

    def _source_and_name(self, f, name=None, *, allow_unnamed=False):
        if isinstance(f, FunctionType):
            f, inferred_name = self.closure_to_code_string(f)
            if name is None:
                name = inferred_name
        if name is None:
            if not allow_unnamed:
                raise AssertionError("No name provided.")
            # Like the standalone linter, use a name no contract can import.
            name = "__main__"
        return f, name

    def lint(self, f, raise_errors=False):
        source, name = self._source_and_name(f, allow_unnamed=True)
        diagnostics = diagnose_contract_source(
            module_name=name, source=source, vm_profile=self.vm_profile
        )
        if raise_errors and diagnostics:
            raise ValueError(diagnostics[0]["message"])
        return diagnostics or None

    def compile(self, f):
        source, name = self._source_and_name(f, allow_unnamed=True)
        return compile_contract_source(module_name=name, source=source, vm_profile=self.vm_profile)[
            "source"
        ]

    def build_contract_artifacts(self, f, *, name=None):
        f, name = self._source_and_name(f, name)
        if not is_safe_contract_name(name):
            raise ValueError(f"Invalid contract name {name!r} for deployment.")
        return build_contract_artifacts(
            module_name=name,
            source=f,
            vm_profile=self.vm_profile,
        )

    def submit(
        self,
        f,
        name=None,
        metering=None,
        owner=None,
        constructor_args=None,
        signer=None,
    ):
        if constructor_args is None:
            constructor_args = {}

        if self.raw_driver.has_contract("submission"):
            self.submission_contract = self.get_contract_proxy("submission")

        assert self.submission_contract is not None, (
            "No submission contract set. Try set_submission_contract first."
        )

        f, name = self._source_and_name(f, name)
        if signer is None:
            signer = self.signer

        self.submission_contract.submit_contract(
            name=name,
            code=f,
            owner=owner,
            constructor_args=constructor_args,
            metering=metering,
            signer=signer,
        )

    def get_contracts(self):
        artifacts = self.raw_driver.iter_items(key_filter=is_contract_artifact_key)
        return sorted({key.partition(constants.INDEX_SEPARATOR)[0] for key, _ in artifacts})

    def get_var(self, contract, variable, arguments=None):
        if arguments is None:
            arguments = []
        return self.raw_driver.get_var(contract, variable, arguments)

    def set_var(self, contract, variable, arguments=None, value=None):
        if arguments is None:
            arguments = []
        self.raw_driver.set_var(contract, variable, arguments, value)
