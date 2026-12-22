import json
from decimal import Decimal
from unittest import TestCase

from xian_runtime_types.collections import ContractingFrozenSet, ContractingSet
from xian_runtime_types.decimal import ContractingDecimal
from xian_runtime_types.encoding import (
    MAX_INT,
    MIN_INT,
    as_object,
    convert,
    convert_dict,
    decode,
    decode_kv,
    encode,
    encode_kv,
    safe_repr,
)
from xian_runtime_types.time import Datetime, Timedelta

from contracting.constants import DELIMITER, INDEX_SEPARATOR


def make_key(contract, variable, args=None):
    contract_variable = INDEX_SEPARATOR.join((contract, variable))
    if args:
        return DELIMITER.join((contract_variable, *args))
    return contract_variable


class TestEncode(TestCase):
    def test_nested_integer_normalization_and_conversion(self):
        for number in (MIN_INT - 1, MIN_INT, MAX_INT, MAX_INT + 1, 2**80, -(2**80)):
            for value in ([number], [[number]], {"data": [[number, True, False, None]]}):
                encoded = encode(value)
                self.assertIn('"__big_int__"', encoded)
                self.assertEqual(decode(encoded), value)
                self.assertEqual(convert_dict(json.loads(encoded)), value)

    def test_nested_plain_values_and_wrappers_remain_compatible(self):
        value = {"data": [[1, True, False, None, {"__big_int__": str(2**80)}]]}
        with self.assertRaisesRegex(ValueError, "reserved"):
            encode(value)
        self.assertEqual(convert_dict(value), {"data": [[1, True, False, None, 2**80]]})

    def test_int_to_bytes(self):
        i = 1000
        b = "1000"

        self.assertEqual(encode(i), b)

    def test_str_to_bytes(self):
        s = "hello"
        b = '"hello"'

        self.assertEqual(encode(s), b)

    def test_dec_to_bytes(self):
        d = 1.098409840984
        b = "1.098409840984"

        self.assertEqual(encode(d, vm_profile="xian_vm_v1"), b)

    def test_decode_bytes_to_int(self):
        b = "1234"
        i = 1234

        self.assertEqual(decode(b), i)

    def test_decode_bytes_to_str(self):
        b = '"howdy"'
        s = "howdy"

        self.assertEqual(decode(b), s)

    def test_decode_bytes_to_dec(self):
        b = '{"__fixed__":"0.0044997618965276"}'
        d = ContractingDecimal("0.0044997618965276")

        # _d is the actual Decimal object included in the wrapped stdlib ContractingDecimal
        self.assertEqual(decode(b)._d, d)

    def test_decode_failure(self):
        b = b"xwow"

        with self.assertRaises(ValueError):
            decode(b)

    def test_date_encode(self):
        d = Datetime(2019, 1, 1)

        _d = encode(d)

        self.assertEqual(_d, '{"__time__":[2019,1,1,0,0,0,0]}')

    def test_date_decode(self):
        _d = '{"__time__": [2019, 1, 1, 0, 0, 0, 0]}'

        d = decode(_d)

        self.assertEqual(Datetime(2019, 1, 1), d)

    def test_timedelta_encode(self):
        t = Timedelta(weeks=1, days=1)

        _t = encode(t)

        self.assertEqual('{"__delta__":[8,0]}', _t)

    def test_timedelta_decode(self):
        _t = '{"__delta__": [8, 0]}'

        t = decode(_t)

        self.assertEqual(t, Timedelta(weeks=1, days=1))

    def test_int_encode(self):
        i = 10

        self.assertEqual(str(i), encode(i))

    def test_int_decode(self):
        i = "10"

        self.assertEqual(10, decode(i))

    def test_bigint_encode(self):
        si = MIN_INT - 1
        bi = MAX_INT + 1

        self.assertEqual('{"__big_int__":"' + str(bi) + '"}', encode(bi))
        self.assertEqual('{"__big_int__":"' + str(si) + '"}', encode(si))

    def test_bigint_decode(self):
        _bi = json.dumps({"__big_int__": str(MAX_INT + 1)})

        self.assertEqual(decode(_bi), MAX_INT + 1)

    def test_encode_ints_nested_list(self):
        d = {"lists": [{"i": 123, "bi": MAX_INT}]}
        expected = '{"lists":[{"i":123,"bi":{"__big_int__":"' + str(MAX_INT) + '"}}]}'

        self.assertEqual(encode(d), expected)

    def test_encode_dict_with_list_containing_different_types(self):
        d = {"lists": [{"i": 123, "bi": MAX_INT}, "hello"]}
        expected = '{"lists":[{"i":123,"bi":{"__big_int__":"' + str(MAX_INT) + '"}},"hello"]}'

        self.assertEqual(encode(d), expected)

    def test_encode_dict_with_list_containing_big_int(self):
        d = {"lists": [MAX_INT]}
        expected = '{"lists":[{"__big_int__":"' + str(MAX_INT) + '"}]}'

        self.assertEqual(encode(d), expected)

    def test_encode_ints_nested_dict(self):
        d = {"d": {"bi": MAX_INT, "str": "hello"}}
        expected = '{"d":{"bi":{"__big_int__":"' + str(MAX_INT) + '"},"str":"hello"}}'

        self.assertEqual(encode(d), expected)

    def test_safe_repr_non_object(self):
        a = str(1)
        b = safe_repr(1)

        self.assertEqual(a, b)

    def test_safe_repr_arbitrary_object(self):
        class Object:
            pass

        a = Object()
        b = Object()

        self.assertEqual(safe_repr(a), safe_repr(b))

    def test_safe_repr_keeps_its_limit_when_it_drops_an_address(self):
        text = "a" * 2000 + " at 0xff"
        self.assertEqual(safe_repr(text), "'" + "a" * 1023)
        self.assertEqual(safe_repr("bad at 0xff"), "'bad>")

    def test_safe_repr_decimal_object(self):
        a = Timedelta(weeks=1, days=1)
        b = Timedelta(weeks=1, days=1)

        self.assertEqual(safe_repr(a), safe_repr(b))

    def test_safe_repr_decimal_object_different_not_equal(self):
        a = Timedelta(weeks=1, days=1)
        b = Timedelta(weeks=2, days=1)

        self.assertNotEqual(safe_repr(a), safe_repr(b))

    def test_safe_repr_assertion_error_string(self):
        a = AssertionError("Hello")
        b = AssertionError("Hello")

        self.assertEqual(safe_repr(a), safe_repr(b))

    def test_safe_repr_returns_none_if_repr_raises(self):
        class BrokenObject:
            def __repr__(self):
                raise RuntimeError("bad repr")

        self.assertIsNone(safe_repr(BrokenObject()))

    def test_contracting_decimal(self):
        c = ContractingDecimal(a=123.456)
        b = '{"__fixed__":"123.456"}'

        self.assertEqual(encode(c), b)

    def test_decimal_encode(self):
        d = Decimal("1.234500")

        self.assertEqual(encode(d), '{"__fixed__":"1.2345"}')

    def test_bytes_encode_and_decode(self):
        encoded = encode(b"abc")

        self.assertEqual(encoded, '{"__bytes__":"616263"}')
        self.assertEqual(decode(encoded), b"abc")

    def test_bytearray_encode_and_decode(self):
        encoded = encode(bytearray(b"abc"))

        self.assertEqual(encoded, '{"__bytearray__":"616263"}')
        self.assertEqual(decode(encoded), bytearray(b"abc"))

    def test_contracting_set_encode_and_decode(self):
        encoded = encode(ContractingSet([3, 1, 3]))

        self.assertEqual(
            encoded, '{"__set__":{"codec":"xian-set-1","items":[["int","1"],["int","3"]]}}'
        )
        self.assertEqual(decode(encoded), ContractingSet([1, 3]))

    def test_contracting_frozenset_encode_and_decode(self):
        encoded = encode(ContractingFrozenSet([3, 1, 3]))

        self.assertEqual(
            encoded, '{"__frozenset__":{"codec":"xian-set-1","items":[["int","1"],["int","3"]]}}'
        )
        self.assertEqual(decode(encoded), ContractingFrozenSet([1, 3]))

    def test_encode_unsupported_object_raises_type_error(self):
        with self.assertRaises(TypeError):
            encode(object())

    def test_decode_fixed_trailing_doesnt_get_rid_of_zeros_properly(self):
        b = '{"__fixed__":"1.10"}'

        d = decode(b, vm_profile="xian_vm_v1")
        self.assertIsInstance(d, ContractingDecimal)
        self.assertEqual(d, ContractingDecimal("1.1"))

    def test_encoding_fixed_trailing_zeros(self):
        b = ContractingDecimal("123.000000")

        e = encode(b)

        print(e)

    def test_convert_returns_normal_dict(self):
        d = {"1": 2, "a": "b"}

        d2 = convert_dict(d)
        self.assertEqual(d, d2)

    def test_convert_bigint(self):
        d = {"bigint": {"__big_int__": str(2**65)}}
        expected = {"bigint": 2**65}

        self.assertDictEqual(convert_dict(d), expected)

    def test_convert_contracting_decimal(self):
        d = {"kwargs": {"__fixed__": "0.1234"}}

        expected = {"kwargs": ContractingDecimal("0.1234")}

        self.assertEqual(expected, convert_dict(d))

    def test_convert_contracting_datetime(self):
        d = {"kwargs": {"__time__": [2021, 4, 29, 21, 30, 54, 0]}}

        expected = {"kwargs": Datetime(2021, 4, 29, 21, 30, 54, 0)}

        self.assertEqual(expected, convert_dict(d))

    def test_convert_contracting_timedelta(self):
        d = {"kwargs": {"__delta__": [8, 0]}}

        expected = {"kwargs": Timedelta(days=8, seconds=0)}

        self.assertEqual(expected, convert_dict(d))

    def test_convert_contracting_bytes(self):
        d = {"kwargs": {"__bytes__": "123456"}}

        expected = {"kwargs": b"\x124V"}

        self.assertEqual(expected, convert_dict(d))

    def test_convert_contracting_bytearray(self):
        d = {"kwargs": {"__bytearray__": "123456"}}

        expected = {"kwargs": bytearray(b"\x124V")}

        self.assertEqual(expected, convert_dict(d))

    def test_convert_contracting_set(self):
        d = {"kwargs": {"__set__": [3, 1, 3]}}

        expected = {"kwargs": ContractingSet([1, 3])}

        self.assertEqual(expected, convert_dict(d, vm_profile="xian_vm_v1"))

    def test_convert_contracting_frozenset(self):
        d = {"kwargs": {"__frozenset__": [3, 1, 3]}}

        expected = {"kwargs": ContractingFrozenSet([1, 3])}

        self.assertEqual(expected, convert_dict(d, vm_profile="xian_vm_v1"))

    def test_multiple_conversions(self):
        d = {
            "kwargs": {"__fixed__": "0.1234"},
            "kwargs2": {"__time__": [2021, 4, 29, 21, 30, 54, 0]},
            "kwargs3": {"__delta__": [8, 0]},
            "kwargs4": {"__bytes__": "123456"},
        }

        expected = {
            "kwargs": ContractingDecimal("0.1234"),
            "kwargs2": Datetime(2021, 4, 29, 21, 30, 54, 0),
            "kwargs3": Timedelta(days=8, seconds=0),
            "kwargs4": b"\x124V",
        }

        self.assertEqual(expected, convert_dict(d))

    def test_multiple_conversions_with_bytearray(self):
        d = {
            "kwargs": {"__fixed__": "0.1234"},
            "kwargs2": {"__time__": [2021, 4, 29, 21, 30, 54, 0]},
            "kwargs3": {"__delta__": [8, 0]},
            "kwargs4": {"__bytearray__": "123456"},
        }

        expected = {
            "kwargs": ContractingDecimal("0.1234"),
            "kwargs2": Datetime(2021, 4, 29, 21, 30, 54, 0),
            "kwargs3": Timedelta(days=8, seconds=0),
            "kwargs4": bytearray(b"\x124V"),
        }

        self.assertEqual(expected, convert_dict(d))

    def test_nested_dictionaries(self):
        d = {
            "kwargs": {"__fixed__": "0.1234"},
            "thing": {
                "thing2": {"__time__": [2021, 4, 29, 21, 30, 54, 0]},
            },
        }

        expected = {
            "kwargs": ContractingDecimal("0.1234"),
            "thing": {
                "thing2": Datetime(2021, 4, 29, 21, 30, 54, 0),
            },
        }

        d2 = convert_dict(d)

        self.assertEqual(expected, d2)

    def test_lists(self):
        d = {
            "kwargs": [
                {"__fixed__": "0.1234"},
                {"__fixed__": "0.1235"},
                {"__fixed__": "0.1236"},
                {"__fixed__": "0.1237"},
                {"__fixed__": "0.1238"},
            ]
        }

        expected = {
            "kwargs": [
                ContractingDecimal("0.1234"),
                ContractingDecimal("0.1235"),
                ContractingDecimal("0.1236"),
                ContractingDecimal("0.1237"),
                ContractingDecimal("0.1238"),
            ]
        }

        d2 = convert_dict(d)

        self.assertEqual(expected, d2)

    def test_decode_none_returns_none(self):
        self.assertIsNone(decode(None))

    def test_as_object_returns_plain_dict_for_unknown_keys(self):
        d = {"hello": "world"}

        self.assertEqual(as_object(d), d)

    def test_make_key_builds_composite_key(self):
        self.assertEqual(
            make_key("currency", "balances", ["stu", "main"]),
            "currency.balances:stu:main",
        )
        self.assertEqual(make_key("currency", "balances"), "currency.balances")

    def test_encode_and_decode_kv_round_trip(self):
        key, value = encode_kv("currency.balances:stu", {"amount": 123})

        self.assertEqual(key, b"currency.balances:stu")
        self.assertEqual(
            decode_kv(key, value),
            ("currency.balances:stu", {"amount": 123}),
        )

    def test_convert_returns_value_for_unknown_type_marker(self):
        self.assertEqual(convert("__unknown__", "value"), "value")

    def test_convert_dict_returns_non_dict_values_unchanged(self):
        self.assertEqual(convert_dict(["a", "b"]), ["a", "b"])
