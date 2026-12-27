"""What a transaction keeps from storage counts towards its memory limit of 128 MiB."""

import pytest
from xian_runtime_types.time import Datetime

from contracting.artifacts import compile_contract_source
from contracting.local.client import BUILTIN_SUBMISSION_SOURCE_PATH
from contracting.storage.driver import Driver
from tests.vm_calls import execute_contract

LIMIT = 128 * 1024 * 1024
TEXT = "x" * 100_000
# The rule counts 240 bytes for each entry, its key and its text.
FITTING = LIMIT // (240 + len("1000:a") + len(TEXT))
SOURCE = """
texts = Hash()
theirs = ForeignHash(foreign_contract='con_other', foreign_name='texts')
text = Variable()
their_text = ForeignVariable(foreign_contract='con_other', foreign_name='text')

@export
def own(count: int):
    for i in range(count):
        assert texts[str(i), 'a'] is not None

@export
def same(count: int):
    for i in range(count):
        for name in ('0', '1'):
            assert texts[name, 'a'] is not None
        assert theirs['0', 'a'] is not None
        assert text.get() is not None
        assert their_text.get() is not None

@export
def scanned(count: int):
    for i in range(count):
        assert len(texts.all(str(i))) == 1

@export
def foreign(count: int):
    for i in range(count):
        assert theirs[str(i), 'a'] is not None

@export
def called(count: int):
    own(count)
    importlib.import_module('con_other').own(count)

@export
def constructed(count: int):
    own(count)
    code = '''
texts = ForeignHash(foreign_contract='con_other', foreign_name='texts')

@construct
def seed(count: int):
    for i in range(count):
        assert texts[str(i), 'a'] is not None

@export
def f():
    return 1
'''
    submission = importlib.import_module('submission')
    submission.submit_contract(name='con_new', code=code, constructor_args={'count': count})

@export
def freed(count: int):
    own(count)
    for i in range(count):
        if i % 2:
            texts[str(i), 'a'] = None
        else:
            texts[str(i), 'a'] = 1
    foreign(count)
"""


@pytest.fixture(scope="module")
def store(tmp_path_factory):
    with Driver(storage_home=tmp_path_factory.mktemp("texts"), vm_profile="xian_vm_v2") as driver:
        sources = {
            "con_probe": SOURCE,
            "con_other": SOURCE,
            "submission": BUILTIN_SUBMISSION_SOURCE_PATH.read_text(),
        }
        for name, source in sources.items():
            compiled = compile_contract_source(module_name=name, source=source)
            driver.set_contract(
                name=name, source=compiled["source"], vm_ir_json=compiled["vm_ir_json"]
            )
        for name in ("con_probe", "con_other"):
            driver.set(f"{name}.text", TEXT)
            for index in range(FITTING + 20):
                driver.set(f"{name}.texts:{index}:a", TEXT)
        driver.commit()
        yield driver


def call(store, function, count):
    return execute_contract(
        driver=store,
        contract_name="con_probe",
        function_name=function,
        kwargs={"count": count},
        context={"caller": "alice", "signer": "alice", "now": Datetime(2026, 1, 1)},
        meter=True,
        chi_budget_raw=1_000_000_000,
    )


@pytest.mark.parametrize(
    ("function", "copies"),
    [
        ("own", 1),
        ("foreign", 1),
        # The heap keeps the lists of the texts too, until the call ends.
        ("scanned", 2),
        ("called", 2),
        ("constructed", 2),
    ],
)
def test_everything_kept_counts_once(store, function, copies):
    # The program itself needs less than two texts.
    accepted = call(store, function, FITTING // copies - 2)
    refused = call(store, function, FITTING // copies + 1)

    assert accepted.status_code == 0, accepted.result
    assert refused.status_code == 1
    assert "VM heap allocation limit exceeded" in str(refused.result)
    assert refused.writes == {}


def test_reading_a_value_again_or_replacing_it_keeps_no_copy(store):
    again = call(store, "same", 800)
    assert again.status_code == 0, again.result
    freed = call(store, "freed", FITTING - 10)
    assert freed.status_code == 0, freed.result
