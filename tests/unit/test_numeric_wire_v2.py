import json
from decimal import Decimal, localcontext

import pytest
from xian_runtime_types.collections import ContractingFrozenSet, ContractingSet
from xian_runtime_types.decimal import ContractingDecimal
from xian_runtime_types.encoding import decode, encode, encode_wire, loads_wire_json

PROFILE = "xian_vm_v2"


def test_exact_numeric_wire_and_storage_roundtrip():
    data = [True, 2**53 - 1, -(2**512 - 1), Decimal("12.300"), Decimal("-0"), Decimal("1e-30")]
    fixed_min = "0." + "0" * 29 + "1"
    expected = [
        True,
        2**53 - 1,
        {"__big_int__": str(-(2**512 - 1))},
        {"__fixed__": "12.3"},
        {"__fixed__": "0"},
        {"__fixed__": fixed_min},
    ]
    output = encode_wire(data, vm_profile=PROFILE)
    assert json.loads(output) == expected
    decoded = decode(output, vm_profile=PROFILE)
    assert isinstance(decoded[-1], ContractingDecimal)
    assert decoded == data
    assert encode(decoded, vm_profile=PROFILE) == output


def test_exact_decimal_decode_is_independent_of_python_context():
    values = ["-" + "9" * 61 + "." + "9" * 30, "0." + "0" * 29 + "1"]
    wire = json.dumps([{"__fixed__": value} for value in values])
    with localcontext(prec=5):
        decoded = decode(wire)
        assert [value._d for value in decoded] == [Decimal(value) for value in values]
        assert json.loads(encode(decoded)) == json.loads(wire)


@pytest.mark.parametrize(
    "invalid",
    [
        1.1,
        float("inf"),
        2**512,
        {"__big_int__": "4"},
        {"__big_int__": "+99999999999999999"},
        {"__big_int__": str(2**512)},
        {"__fixed__": "-0"},
        {"__fixed__": "1.200"},
        {"__fixed__": "1e-5"},
        {"__fixed__": "0." + "0" * 30 + "1"},
        {"__fixed__": "1", "extra": True},
        {"__fixed__": True},
        Decimal("1e61"),
        Decimal("1e-31"),
    ],
)
def test_rejects_noncanonical_or_unrepresentable_numbers(invalid):
    with pytest.raises((ValueError, TypeError, OverflowError)):
        encode_wire({"nested": [invalid]}, vm_profile=PROFILE)


def test_input_requires_tags_for_unsafe_json_integers():
    with pytest.raises(ValueError):
        decode(str(2**53), vm_profile=PROFILE)
    assert decode('{"__big_int__":"9007199254740992"}', vm_profile=PROFILE) == 2**53


def test_profile_driver_persists_canonical_numbers_and_rejects_bad_batches(tmp_path):
    from contracting.storage.driver import Driver

    with Driver(storage_home=tmp_path, vm_profile=PROFILE) as driver:
        driver.set("ledger.balance", ContractingDecimal("1e-29"))
        driver.set("ledger.large", 2**53)
        driver.commit()
        # V2 stores contract numbers only: no binary float, no raw Decimal.
        for bad in ([0.25], Decimal("1e-29")):
            with pytest.raises(ValueError, match="binary float and raw Decimal"):
                driver.apply_writes({"ledger.good": 1, "ledger.bad": bad})
        assert driver.find("ledger.good") is None
        env = driver._store._env
        assert env.get(b"ledger.balance") == b'{"__fixed__":"0.00000000000000000000000000001"}'
        assert env.get(b"ledger.large") == b'{"__big_int__":"9007199254740992"}'
    with Driver(storage_home=tmp_path, vm_profile=PROFILE) as driver:
        assert driver.get("ledger.balance") == Decimal("1e-29")


def test_python_compiler_entrypoints_preserve_v2_source_and_ir_precision():
    import json

    from contracting.compilation.compiler import ContractingCompiler

    compiler = ContractingCompiler(module_name="con_exact")
    literal = "1.000000000000000000000000000001"
    source = f"@export\ndef price(amount: decimal):\n    return amount * {literal}"
    assert compiler.check_vm_compatibility(source, PROFILE).compatible
    assert not compiler.check_vm_compatibility(
        source.replace("decimal", "float"), PROFILE
    ).compatible
    assert literal in compiler.normalize_source(source, vm_profile=PROFILE)
    assert literal in compiler.parse_to_code(source, vm_profile=PROFILE)
    lowered = compiler.lower_to_ir(source, vm_profile=PROFILE)
    assert literal in json.dumps(lowered)
    assert lowered["vm_profile"] == PROFILE


@pytest.mark.parametrize("token", ["-0", "1e-400", "1.0", "1.0000000000000001", "Infinity", "NaN"])
def test_v2_wire_json_rejects_noncanonical_numeric_tokens(token):
    with pytest.raises(ValueError):
        loads_wire_json(f'{{"arg": [{token}]}}')
    with pytest.raises(ValueError):
        decode(token, vm_profile=PROFILE)
    assert loads_wire_json('{"arg":"-0"}') == {"arg": "-0"}


def test_v2_sets_preserve_boolean_identity_through_nested_storage():
    nested = ContractingFrozenSet._from_v2_members([True, 1, ContractingDecimal("1")])
    value = ContractingSet._from_v2_members([(True,), (1,), nested])
    decoded = decode(encode(value, vm_profile=PROFILE), vm_profile=PROFILE)
    assert list(decoded) == [(True,), (1,), nested]
    assert [type(x[0]) for x in list(decoded)[:2]] == [bool, int]
    frozen = list(decoded)[-1]
    assert [type(x) for x in frozen] == [bool, int]
    value = decoded.copy()
    value.remove((1,))
    assert (True,) in value and (1,) not in value
    value.add((1,))
    assert encode(value, vm_profile=PROFILE) == encode(decoded, vm_profile=PROFILE)
    assert len(ContractingSet([True, 1])) == 1


def test_unqualified_wire_apis_select_the_current_numeric_profile():
    import json

    from xian_runtime_types import encoding

    amount = 2**53
    tagged = {"__big_int__": str(amount)}
    assert (
        encoding.encode(amount)
        == encoding.encode_wire(amount)
        == '{"__big_int__":"9007199254740992"}'
    )
    assert json.loads(json.dumps({"amount": amount}, cls=encoding.Encoder)) == {"amount": tagged}

    class IntegerSubclass(int):
        pass

    assert encoding.encode_wire(IntegerSubclass(amount)) == encoding.encode_wire(amount)
    assert encoding.encode_int(amount) == tagged
    assert encoding.encode_ints_in_dict({"amount": amount}) == {"amount": tagged}
    assert encoding.decode_kv(*encoding.encode_kv("amount", amount)) == ("amount", amount)
    assert encoding.convert_dict({"amount": tagged}) == {"amount": amount}
    for decoder in (encoding.as_object, encoding.convert_dict):
        with pytest.raises(ValueError):
            decoder({"__big_int__": "3"})
    with pytest.raises(ValueError):
        encoding.decode(str(amount))
    with pytest.raises(TypeError):
        encoding.encode_wire(1.5)
    assert encoding.encode_wire(amount, vm_profile="xian_vm_v1") == str(amount)


@pytest.mark.parametrize("tag", ["__bytes__", "__bytearray__"])
@pytest.mark.parametrize("payload", [b"01", bytearray(b"ff")])
def test_v2_binary_tags_require_hex_text_even_when_fromhex_accepts_bytes(tag, payload):
    from xian_runtime_types import encoding

    tree = {"kwargs": [{tag: payload}]}
    for convert in (encoding.normalize_wire_numbers, encoding.decode_wire_numbers):
        with pytest.raises(ValueError, match="hex text"):
            convert(tree)


@pytest.mark.parametrize(("tag", "kind"), [("__bytes__", bytes), ("__bytearray__", bytearray)])
def test_v2_typed_binary_values_and_text_tags_round_trip(tag, kind):
    from xian_runtime_types import encoding

    value = kind(b"\x00\xff")
    tree = encoding.normalize_wire_numbers([value, {tag: "00 FF"}])
    assert tree == [{tag: "00ff"}, {tag: "00 FF"}]
    restored = decode(json.dumps(tree))
    assert restored == [value, value]
    assert all(type(item) is kind for item in restored)


DELTA_SPELLINGS_NEVER_WRITTEN = [
    "12",
    "١٢",
    {"1": None, "2": None},
    {"10": 1, "-5": 2},
    {" 7 ": 1, "1_0": 2},
]


@pytest.mark.parametrize("payload", DELTA_SPELLINGS_NEVER_WRITTEN)
def test_v2_delta_payload_must_be_a_list_of_two_integers(payload):
    from xian_runtime_types import encoding

    wrapper = {"__delta__": payload}
    with pytest.raises(ValueError, match="invalid __delta__ payload"):
        encoding.decode_wire_numbers({"kwarg": wrapper})
    with pytest.raises(ValueError, match="invalid __delta__ payload"):
        encoding.decode(json.dumps(wrapper))
    with pytest.raises(ValueError, match="invalid __delta__ payload"):
        encoding.convert("__delta__", payload)


@pytest.mark.parametrize(
    "wrapper",
    [
        {"__delta__": (True, 5)},
        {"__delta__": (1, 2.0)},
        {"__time__": (2024, True, 1)},
        {"__time__": (2024, 1, 1, 0, 0, 0, 0, 0)},
        {"__time__": "2024"},
    ],
)
def test_v2_wrapper_arrays_are_checked_alike_as_lists_or_tuples(wrapper):
    from xian_runtime_types import encoding

    # json.dumps writes a tuple as the array the decoder must reject.
    with pytest.raises(ValueError):
        encoding.decode(json.dumps(wrapper))
    with pytest.raises(ValueError):
        encoding.decode_wire_numbers(wrapper)


def test_v2_delta_and_time_accept_integer_arrays_of_their_arity():
    from xian_runtime_types import encoding
    from xian_runtime_types.time import Datetime, Timedelta

    assert encoding.decode_wire_numbers({"__delta__": [1, 2]}) == Timedelta(days=1, seconds=2)
    assert encoding.decode_wire_numbers({"__delta__": (-1, 86399)}) == Timedelta(seconds=-1)
    assert encoding.decode_wire_numbers({"__time__": [2024, 2, 29]}) == Datetime(2024, 2, 29)
    assert encoding.decode_wire_numbers({"__time__": (2024, 1, 1, 1, 2, 3, 4)}) == Datetime(
        2024, 1, 1, 1, 2, 3, 4
    )


def test_v2_delta_checks_each_component_before_combining_days_and_seconds():
    from xian_runtime_types import encoding
    from xian_runtime_types.time import Timedelta

    seconds = 2**53 - 1
    days, remainder = divmod(seconds, 86400)
    assert encoding.decode_wire_numbers({"__delta__": [-days, seconds]}) == Timedelta(
        seconds=remainder
    )
    with pytest.raises(ValueError):
        encoding.decode_wire_numbers({"__delta__": [-days, seconds + 1]})


@pytest.mark.parametrize(
    "data",
    [
        b'"\xed\xa0\x80"',
        '"\ud800"',
        '"\\ud800"',
        b'"\\ud800"',
        '{"\\ud800":null}',
        '["\\udc00"]',
        '"\\udc00\\ud800"',
        '"a\\ud83d"',
        '"\\ud83d\\u0041"',
        '"\\uDBFF"',
        bytes([0xFF, 0xFE, 0, 0xD8]),
        bytes([0, 0, 0xFE, 0xFF, 0, 0, 0xD8, 0]),
    ],
)
def test_wire_json_refuses_lone_surrogates_like_the_validator(data):
    with pytest.raises(ValueError):
        loads_wire_json(data)


@pytest.mark.parametrize(
    "value",
    [
        "\ud800",
        "🌱" * 2048 + "\ud800",
        {"memo": ("a\udfff",)},
        {"kwargs": {"\ud800": 1}},
        # These distinct Python keys would both be serialized as \ud801\udc01.
        {"kwargs": {"\U00010401": "first", "\ud801\udc01": "second"}},
    ],
)
def test_v2_wire_and_storage_refuse_surrogate_code_points_before_json_round_trip(value):
    from xian_runtime_types import encoding

    for convert in (
        encoding.encode,
        encoding.validate_persistent_value,
        lambda value: json.dumps(value, cls=encoding.Encoder),
        encoding.encode_wire,
        encoding.normalize_wire_numbers,
        encoding.decode_wire_numbers,
    ):
        with pytest.raises(ValueError, match="surrogate"):
            convert(value)


def test_v2_wire_trees_preserve_scalar_text_and_literal_escapes():
    from xian_runtime_types.encoding import Encoder

    kwargs = {"\U00010401": "first", "\\ud801\\udc01": "second", "🌱": "字"}
    assert decode(encode_wire(kwargs)) == kwargs
    assert decode(encode(kwargs)) == kwargs
    assert json.dumps(kwargs, cls=Encoder, ensure_ascii=False) == json.dumps(kwargs, ensure_ascii=False)
    assert encode("\ud800", vm_profile="xian_vm_v1") == '"\\ud800"'
    assert json.dumps("\ud800", cls=Encoder, vm_profile="xian_vm_v1") == '"\\ud800"'
    assert encode_wire("\ud800", vm_profile="xian_vm_v1") == '"\\ud800"'


def test_v2_decoding_preserves_boolean_values_and_requires_decimal_tags():
    from xian_runtime_types import encoding

    assert encoding.decode_wire_numbers({"ok": True})["ok"] is True
    with pytest.raises(TypeError, match="decimal wrapper"):
        encoding.decode_wire_numbers({"price": Decimal("1.2")})


def test_wire_json_keeps_surrogate_pairs_escaped_backslashes_and_file_encodings():
    assert loads_wire_json('{"\\ud83c\\udf31":"\\\\ud800"}') == {"\U0001f331": "\\ud800"}
    assert loads_wire_json('"\\uD83C\\uDF31"'.encode()) == "\U0001f331"
    for prefix in ("", "\ufeff"):
        text = prefix + '"\U00010000"'
        for codec in ("utf-16-be", "utf-16-le", "utf-32-be", "utf-32-le"):
            data = text.encode(codec)
            assert loads_wire_json(data) == "\U00010000"
            with pytest.raises(ValueError):
                loads_wire_json(data[1:])
    assert loads_wire_json('\ufeff"x"'.encode()) == "x"
