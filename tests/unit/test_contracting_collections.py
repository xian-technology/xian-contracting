import pickle
from copy import copy, deepcopy

import pytest
from xian_runtime_types.collections import ContractingFrozenSet, ContractingSet
from xian_runtime_types.decimal import ContractingDecimal
from xian_runtime_types.encoding import decode, encode
from xian_runtime_types.time import Datetime, Timedelta


def test_v2_set_member_order_and_nested_representations():
    frozen = ContractingFrozenSet(["item"])
    duration, date = Timedelta(seconds=7), Datetime(2026, 12, 31)
    ordered = [
        None,
        False,
        True,
        2,
        ContractingDecimal("3.5"),
        date,
        duration,
        "x",
        b"x",
        (3,),
        frozen,
    ]
    decoded = decode(encode(ContractingSet(reversed(ordered))))
    assert list(decoded) == ordered
    flags = decoded.intersection([True, False, frozen])
    assert repr(flags) == "{False, True, frozenset({'item'})}"
    assert repr(ContractingFrozenSet(flags)) == "frozenset({False, True, frozenset({'item'})})"
    flags.clear()
    assert repr(flags) == "set()"
    assert repr(ContractingFrozenSet(flags)) == "frozenset()"


def test_contracting_set_normalizes_and_deduplicates():
    value = ContractingSet([5, 1, 5, 3])

    assert list(value) == [1, 3, 5]
    assert repr(value) == "{1, 3, 5}"


def test_querying_with_incomparable_values_keeps_members_unchanged():
    class Incomparable:
        def __eq__(self, _other):
            raise TypeError("no comparison available")

    values = ContractingSet([1])
    assert values != [1] and Incomparable() not in values
    with pytest.raises(TypeError, match="not iterable"):
        values.union(1)
    assert list(values) == [1]


def test_contracting_set_methods_are_deterministic():
    value = ContractingSet([5, 1, 3])

    value.add(7)
    value.discard(99)
    popped = value.pop()
    assert popped not in value
    value.add(popped)

    assert popped == 1
    assert list(value) == [1, 3, 5, 7]
    assert list(value.union((9, 3))) == [1, 3, 5, 7, 9]
    assert list(value.intersection((3, 7, 11))) == [3, 7]
    assert list(value.difference((3,))) == [1, 5, 7]
    assert list(value.symmetric_difference((7, 11))) == [1, 3, 5, 11]


def test_contracting_frozenset_is_hashable_and_immutable():
    value = ContractingFrozenSet([5, 1, 3])

    assert hash(value) == hash(ContractingFrozenSet([3, 1, 5]))
    assert repr(value) == "frozenset({1, 3, 5})"
    assert value.copy() is value


def test_contracting_set_rejects_unhashable_members():
    try:
        ContractingSet([[1, 2]])
    except TypeError as exc:
        assert "unhashable type" in str(exc)
    else:
        raise AssertionError("expected unhashable values to be rejected")


@pytest.mark.parametrize(
    "left,right",
    [
        (1, 1.0),
        (1, ContractingDecimal("1")),
        ((1,), (ContractingDecimal("1"),)),
        (ContractingFrozenSet([1]), ContractingFrozenSet([ContractingDecimal("1")])),
    ],
)
def test_equal_frozen_sets_are_interchangeable_dictionary_keys(left, right):
    first, second = ContractingFrozenSet([left]), ContractingFrozenSet([right])
    assert first == second
    assert hash(first) == hash(second)
    values = {first: "old", second: "new"}
    assert len(values) == 1
    assert values[first] == "new"


@pytest.mark.parametrize("wrapper", [ContractingSet, ContractingFrozenSet])
def test_equal_local_and_decoded_sets_are_mutual_subsets(wrapper):
    local = wrapper([1])
    decoded = decode(encode(local))
    for left, right in ((local, decoded), (decoded, local)):
        assert left == right and left <= right and left >= right
        assert left.issubset(right) and left.issuperset(right)
        assert not left < right and not left > right
    assert len(local.union(wrapper([True]))) == 2
    assert len(local.union([True])) == 2
    both = decoded.union([True])
    assert local < both and both > local
    assert not local > both and not both < local


@pytest.mark.parametrize("wrapper", [ContractingSet, ContractingFrozenSet])
@pytest.mark.parametrize("flag,number", [(True, 1), ((False,), (0,))])
def test_decoded_and_local_sets_use_v2_equality_in_both_directions(wrapper, flag, number):
    decoded = decode(encode(wrapper([flag])))
    local = wrapper([number])
    assert decoded != local and local != decoded
    for left, right in ((local, decoded), (decoded, local)):
        assert not left <= right and not left >= right
        assert not left.issubset(right) and not left.issuperset(right)
        assert left.isdisjoint(right)
        assert list(left - right) == list(left)
        assert not left & right
        for result in (left | right, left ^ right):
            assert list(result) == [flag, number]
            assert encode(result) == encode(decoded.union([number]))


def test_decoded_frozen_keys_do_not_replace_local_keys_with_other_numeric_types():
    decoded = decode(encode(ContractingFrozenSet([True])))
    local = ContractingFrozenSet([1])
    assert len({decoded: "flag", local: "count"}) == 2
    assert len({local: "count", decoded: "flag"}) == 2


@pytest.mark.parametrize("wrapper", [ContractingSet, ContractingFrozenSet])
@pytest.mark.parametrize(
    "flag,number",
    [
        (True, 1),
        (False, 0),
        ((True,), (1,)),
        (ContractingFrozenSet([True]), ContractingFrozenSet([1])),
    ],
)
def test_new_sets_distinguish_boolean_members_including_nested_copies(wrapper, flag, number):
    flags, numbers = wrapper([flag]), wrapper([number])
    assert flags != numbers
    assert flag not in numbers and number not in flags
    both = wrapper(iter([number, flag, number, flag]))
    assert len(both) == 2
    assert len({ContractingFrozenSet(flags), ContractingFrozenSet(numbers)}) == 2
    assert both == flags | numbers == numbers ^ flags
    assert both - numbers == flags
    assert both & numbers == numbers
    for duplicate in (both.copy(), copy(both), deepcopy(both), pickle.loads(pickle.dumps(both))):
        assert duplicate == both
        assert encode(duplicate) == encode(both)
        if wrapper is ContractingSet:
            duplicate.remove(number)
            assert flag in duplicate and number not in duplicate
            duplicate.add(number)
            assert duplicate == both
    assert len(both) == 2


@pytest.mark.parametrize("wrapper", [ContractingSet, ContractingFrozenSet])
def test_legacy_set_readers_and_copies_keep_historical_equality(wrapper):
    tag = "__set__" if wrapper is ContractingSet else "__frozenset__"
    archived = decode('{"' + tag + '":[true,1]}', vm_profile="xian_vm_v1")
    assert len(archived) == 1 and next(iter(archived)) is True
    restored = decode(encode(archived, vm_profile="xian_vm_v1"), vm_profile="xian_vm_v1")
    for original in (archived, restored, archived.copy(), pickle.loads(pickle.dumps(archived))):
        assert 1 in original and len(original.union([1])) == 1
        assert 1 not in wrapper(original)
        assert len(original | wrapper([1])) == 2


def test_wrapping_a_decoded_set_and_combining_multiple_sets_preserves_both_members():
    both = decode(encode(ContractingSet([True]))).union([1])
    copied = ContractingFrozenSet(both)
    assert [type(item) for item in copied] == [bool, int]
    assert list(ContractingSet().union([1], both)) == [True, 1]
    assert not ContractingSet([1]).intersection([True], both)
    assert list(ContractingSet([1]).difference([True], both.difference([1]))) == [1]


def test_frozen_members_added_locally_to_a_v2_result_keep_their_types():
    result = decode(encode(ContractingSet()))
    result.add(ContractingFrozenSet([True]))
    result.add(ContractingFrozenSet([1]))
    result.add(ContractingFrozenSet([1]))
    assert len(result) == 2
    assert [type(next(iter(item))) for item in decode(encode(result))] == [bool, int]
    result.add(1)
    assert len(result) == 3


def test_adding_a_label_to_a_v2_result_does_not_compare_every_existing_pair():
    class Label(str):
        comparisons = 0

        def __eq__(self, other):
            Label.comparisons += 1
            return super().__eq__(other)

    labels = [Label(f"label-{number:02}") for number in range(64)]
    result = decode(encode(ContractingSet())).union(labels)
    Label.comparisons = 0
    result.add(Label("first"))
    assert Label.comparisons <= 4 * len(result)
    assert list(result) == ["first", *labels]


def test_a_v2_add_can_replace_an_equal_decimal_with_an_integer_in_order():
    result = decode(encode(ContractingSet([5, ContractingDecimal("2"), True])))
    result.add(2)
    result.add(ContractingDecimal("5"))
    result.add(1)
    assert encode(result) == encode(decode(encode(ContractingSet())).union([True, 1, 2, 5]))


def test_raw_decimal_special_keys_use_numeric_payload_order_and_identity():
    from decimal import Decimal

    first = Decimal("NaN2")
    second = Decimal("NaN2")
    finite = Decimal("-10.5")
    negative, positive = Decimal("-Infinity"), Decimal("Infinity")
    assert list(ContractingSet([finite, positive, negative])) == [negative, finite, positive]
    values = ContractingSet(
        [Decimal("NaN10"), first, Decimal("Infinity"), Decimal("-Infinity"), second, first]
    )
    assert [str(value) for value in values] == ["-Infinity", "Infinity", "NaN2", "NaN2", "NaN10"]
    assert list(values)[2] is first and list(values)[3] is second
    with pytest.raises(TypeError, match="signaling NaN"):
        ContractingSet([Decimal("sNaN")])


@pytest.mark.parametrize("constructor", [ContractingSet, ContractingFrozenSet])
def test_float_keys_have_total_numeric_order_with_stable_nans(constructor):
    from itertools import permutations

    first, second = float("nan"), float("-nan")
    for values in permutations([2.0, 10.0, float("inf"), first, second]):
        result = list(constructor([*values, first]))
        assert result[:3] == [2.0, 10.0, float("inf")]
        expected = [value for value in values if value is first or value is second]
        assert all(actual is wanted for actual, wanted in zip(result[3:], expected, strict=True))


@pytest.mark.parametrize("first,second", [(0.0, -0.0), (-0.0, 0.0)])
def test_float_zero_keys_retain_first_representation(first, second):
    value = ContractingSet([first, second])
    assert len(value) == 1
    assert list(value)[0] is first
