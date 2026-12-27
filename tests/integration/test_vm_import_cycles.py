"""No deployment may close an import cycle, because no call of its contracts could run."""

import random

import pytest
from xian_vm_core import contract_import_failure

from contracting.artifacts import compile_contract_source
from contracting.local import ContractingClient

SENDER = "a" * 64
FACTORY = """
@export
def build(names: list, codes: list):
    for i in range(len(names)):
        submission.submit_contract(name=names[i], code=codes[i])
"""


def source(*imports, body=""):
    lines = [f"import {name}" for name in imports]
    return "\n".join([*lines, body, "@export", "def read():", "    return 7", ""])


@pytest.fixture
def chain(tmp_path):
    with ContractingClient(storage_home=tmp_path, metering=True) as client:
        yield client


def call(chain, contract, function, **kwargs):
    return chain.executor.execute(
        sender=SENDER,
        contract_name=contract,
        function_name=function,
        kwargs=kwargs,
        chi=1_000_000,
        metering=True,
    )


def deploy(chain, name, code):
    return call(chain, "submission", "submit_contract", name=name, code=code)


def assert_refused(result, path):
    assert result["status_code"] == 1
    text = f"xian_vm_v2 import graph contains a cycle: {path}"
    assert str(result["result"]).endswith(text), result["result"]
    assert result["writes"] == {}


def test_a_factory_cannot_close_a_cycle_either(chain):
    assert deploy(chain, "con_factory", "import submission\n" + FACTORY)["status_code"] == 0
    names = ["con_a", "con_b"]

    closed = call(
        chain, "con_factory", "build", names=names, codes=[source("con_b"), source("con_a")]
    )

    assert_refused(closed, "con_b -> con_a -> con_b")
    # Nothing of the call is left, so both names are free.
    built = call(chain, "con_factory", "build", names=names, codes=[source("con_b"), source()])
    assert built["status_code"] == 0, built["result"]
    assert call(chain, "con_a", "read")["result"] == 7


def test_a_constructor_cannot_close_a_cycle_with_its_own_contract(chain):
    child = source("con_parent")
    seed = (
        f"@construct\ndef seed():\n    submission.submit_contract(name='con_child', code={child!r})"
    )

    assert_refused(
        deploy(chain, "con_parent", source("submission", "con_child", body=seed)),
        "con_child -> con_parent -> con_child",
    )
    # A child may import its parent as long as the parent does not import it.
    built = deploy(chain, "con_parent", source("submission", body=seed))
    assert built["status_code"] == 0, built["result"]
    assert call(chain, "con_child", "read")["result"] == 7


def test_a_cycle_through_a_genesis_contract_is_refused(chain):
    compiled = compile_contract_source(module_name="market", source=source("con_late"))
    chain.raw_driver.set_contract(
        name="market", source=compiled["source"], vm_ir_json=compiled["vm_ir_json"]
    )
    chain.raw_driver.commit()

    assert_refused(deploy(chain, "con_late", source("market")), "con_late -> market -> con_late")
    assert deploy(chain, "con_late", source())["status_code"] == 0
    assert call(chain, "market", "read")["result"] == 7


def test_a_dynamic_import_is_no_part_of_the_graph(chain):
    back = "@export\ndef back():\n    return importlib.import_module('con_a').read()"
    assert deploy(chain, "con_a", source("con_b"))["status_code"] == 0
    assert deploy(chain, "con_b", source(body=back))["status_code"] == 0

    assert call(chain, "con_b", "back")["result"] == 7


def test_every_deployment_pays_for_the_contracts_it_imports(chain):
    assert deploy(chain, "con_factory", "import submission\n" + FACTORY)["status_code"] == 0
    leaf = f'"{"x" * 100_000}"\n' + source()
    assert deploy(chain, "con_leaf", leaf)["status_code"] == 0
    assert deploy(chain, "con_middle", source("con_leaf"))["status_code"] == 0

    def cost(name, count):
        names = [f"{name}_{index}" for index in range(count)]
        built = call(chain, "con_factory", "build", names=names, codes=[source(name[:-2])] * count)
        assert built["status_code"] == 0, built["result"]
        return built["chi_used"]

    # The large contract has over 100,000 bytes at 2 raw chi each. Neither a
    # second deployment in one call nor the module cache makes it free.
    for imported in ("con_leaf", "con_middle"):
        once, twice = cost(f"{imported}_a", 1), cost(f"{imported}_b", 2)
        assert twice - once >= 15_000 + 200, (once, twice)
        assert cost(f"{imported}_c", 1) == once
    free = cost("con_absent_a", 2) - cost("con_absent_b", 1)
    assert twice - once >= free + 200


def closure(graph, name):
    """Every contract `name` imports, directly or through others."""
    seen, todo = set(), list(graph.get(name, ()))
    while todo:
        if (imported := todo.pop()) not in seen:
            seen.add(imported)
            todo += graph.get(imported, ())
    return seen


@pytest.mark.parametrize("seed", range(12))
def test_random_deployments_follow_the_graph(chain, seed):
    choose = random.Random(seed)
    names = [f"con_{letter}" for letter in "abcdefgh"]
    graph, refused = {}, 0
    for _ in range(40):
        name = choose.choice([name for name in names if name not in graph] or names)
        others = [other for other in names if other != name]
        imports = choose.sample(others, choose.randint(0, 3))
        expected = name not in graph and name not in closure({**graph, name: imports}, name)

        result = deploy(chain, name, source(*imports))

        assert (result["status_code"] == 0) == expected, (name, imports, graph, result["result"])
        if expected:
            graph[name] = imports
        refused += not expected
    assert refused
    # What was deployed runs as soon as all its imports exist.
    for name in graph:
        runs = closure(graph, name) <= graph.keys()
        result = call(chain, name, "read")
        assert (result["status_code"] == 0) == runs, (name, graph, result["result"])
        assert "cycle" not in str(result["result"])


def test_the_check_of_replaced_code_reads_the_given_graph():
    def ir(name, *imports):
        return compile_contract_source(module_name=name, source=source(*imports))["vm_ir_json"]

    graph = {"con_a": ir("con_a", "con_b", "con_gone"), "con_b": ir("con_b"), "con_c": "{}"}
    assert contract_import_failure("con_a", graph.get) is None
    assert contract_import_failure("con_c", graph.get) is None
    graph["con_b"] = ir("con_b", "con_a")
    assert contract_import_failure("con_a", graph.get) == (
        "xian_vm_v2 import graph contains a cycle: con_a -> con_b -> con_a"
    )
    for count, limit in ((511, None), (512, "module graph exceeds 512 modules")):
        wide = {f"con_w{index}": ir(f"con_w{index}") for index in range(count)}
        wide["con_a"] = ir("con_a", *wide)
        assert contract_import_failure("con_a", wide.get) == limit

    def broken(name):
        raise OSError(name)

    with pytest.raises(OSError, match="con_a"):
        contract_import_failure("con_a", broken)
