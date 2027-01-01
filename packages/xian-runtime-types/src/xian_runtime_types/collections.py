from __future__ import annotations

from decimal import Decimal
from typing import Iterable

from xian_runtime_types.decimal import ContractingDecimal
from xian_runtime_types.time import Datetime, Timedelta


def _values_equal(left, right) -> bool:
    # Python containers match an identical object even when NaN != NaN.
    if left is right:
        return True
    try:
        return left == right
    except TypeError:
        return False


def _exact_values_equal(left, right):
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, tuple) and isinstance(right, tuple):
        return len(left) == len(right) and all(
            _exact_values_equal(a, b) for a, b in zip(left, right)
        )
    if isinstance(left, ContractingFrozenSet) and isinstance(right, ContractingFrozenSet):
        return len(left) == len(right) and _subset(left, right, _exact_values_equal)
    return _values_equal(left, right)


def _subset(left, right, equals):
    return all(any(equals(item, candidate) for candidate in right) for item in left)


def _canonical_key(value):
    if value is None:
        return (0, "")
    if type(value) is bool:
        return (1, int(value))
    if type(value) is int:
        return (2, value)
    if isinstance(value, ContractingDecimal):
        return (3, value._d)
    if type(value) is float:
        # NaNs have one final sort key. Stable sorting preserves their input
        # order; _values_equal separately handles identity and deduplication.
        return (4, 1) if value != value else (4, 0, value)
    return _structured_key(value)


def _structured_key(value):
    if isinstance(value, Datetime):
        return (
            5,
            (
                value.year,
                value.month,
                value.day,
                value.hour,
                value.minute,
                value.second,
                value.microsecond,
            ),
        )
    if isinstance(value, Timedelta):
        return (6, value.seconds)
    if isinstance(value, str):
        return (7, value)
    if isinstance(value, bytes):
        return (8, value)
    if isinstance(value, tuple):
        return (9, tuple(_canonical_key(item) for item in value))
    if isinstance(value, ContractingFrozenSet):
        return (10, tuple(_canonical_key(item) for item in value))
    if isinstance(value, Decimal):
        return _raw_decimal_key(value)
    raise TypeError(f"unhashable type: '{type(value).__name__}'")


def _raw_decimal_key(value):
    if value.is_snan():
        raise TypeError("Cannot hash a signaling NaN value")
    # Decimal orders both infinities with finite numbers. Only quiet NaNs
    # need a separate group and payload ordering.
    nan = value.is_nan()
    if nan:
        parts = value.as_tuple()
        return (11, nan, parts.sign, len(parts.digits), parts.digits)
    return (11, nan, value)


def _normalize_set_items(iterable: Iterable, equals=_values_equal, *, members=()):
    normalized = [(value, _canonical_key(value)) for value in members]
    for value in iterable:
        key = _canonical_key(value)
        for index, (existing, existing_key) in enumerate(normalized):
            if equals(existing, value):
                if key < existing_key:
                    normalized[index] = (value, key)
                break
        else:
            normalized.append((value, key))
    normalized.sort(key=lambda item: item[1])
    return tuple(value for value, _ in normalized)


def _iterable_values(iterable=None):
    if iterable is None:
        return ()
    try:
        return tuple(iterable)
    except TypeError as exc:
        raise TypeError(f"'{type(iterable).__name__}' object is not iterable") from exc


class _ContractingSetBase:
    __slots__ = ("_exact_numbers", "_values")

    def __init__(self, iterable=None):
        self._init_members(iterable, exact_numbers=True)

    @classmethod
    def _from_v2_members(cls, iterable):
        # Entry point for the native VM, including previously built bindings.
        return cls(iterable)

    @classmethod
    def _from_v1_members(cls, iterable):
        result = cls.__new__(cls)
        result._init_members(iterable, exact_numbers=False)
        return result

    @classmethod
    def _constructor(cls, exact_numbers):
        return cls if exact_numbers else cls._from_v1_members

    def _init_members(self, iterable, *, exact_numbers):
        # Both initializers reach here, including an unbound set.__init__.
        # Only a mutable receiver can replace an existing member tuple.
        if hasattr(self, "_values"):
            _require_mutable_set(self)
        if isinstance(iterable, _ContractingSetBase):
            exact_numbers = exact_numbers or iterable._exact_numbers
            # Normalized tuples are immutable. Mutations replace the tuple,
            # so promoting an archived operand needs no second normalization.
            values = iterable._values
        else:
            equals = _exact_values_equal if exact_numbers else _values_equal
            values = _normalize_set_items(_iterable_values(iterable), equals)
        object.__setattr__(self, "_exact_numbers", exact_numbers)
        object.__setattr__(self, "_values", values)

    @property
    def _equals(self):
        return _exact_values_equal if self._exact_numbers else _values_equal

    def _new(self, values):
        return self._constructor(self._exact_numbers)(values)

    def _combined(self, others):
        # An archived wrapper may meet a V2 result from the VM or storage. Use
        # one equality rule for every operand, independent of their order.
        if not self._exact_numbers and any(
            isinstance(other, _ContractingSetBase) and other._exact_numbers for other in others
        ):
            return self._from_v2_members(self)
        return self

    def __iter__(self):
        return iter(self._values)

    def _members_repr(self):
        return "{" + ", ".join(repr(item) for item in self._values) + "}"

    def __len__(self):
        return len(self._values)

    def __bool__(self):
        return bool(self._values)

    def __contains__(self, item):
        return any(self._equals(existing, item) for existing in self._values)

    def __eq__(self, other):
        if isinstance(other, _ContractingSetBase):
            return len(self) == len(other) and self <= other
        return False

    def __le__(self, other):
        other = self._coerce_operator_other(other)
        if other is NotImplemented:
            return NotImplemented
        return _subset(self, other, self._equals if self._exact_numbers else other._equals)

    def __lt__(self, other):
        other = self._coerce_operator_other(other)
        if other is NotImplemented:
            return NotImplemented
        return len(self) < len(other) and self <= other

    def __ge__(self, other):
        other = self._coerce_operator_other(other)
        if other is NotImplemented:
            return NotImplemented
        return other <= self

    def __gt__(self, other):
        other = self._coerce_operator_other(other)
        if other is NotImplemented:
            return NotImplemented
        return len(self) > len(other) and self >= other

    def __and__(self, other):
        other = self._coerce_operator_other(other)
        if other is NotImplemented:
            return NotImplemented
        return self.intersection(other)

    def __or__(self, other):
        other = self._coerce_operator_other(other)
        if other is NotImplemented:
            return NotImplemented
        return self.union(other)

    def __sub__(self, other):
        other = self._coerce_operator_other(other)
        if other is NotImplemented:
            return NotImplemented
        return self.difference(other)

    def __xor__(self, other):
        other = self._coerce_operator_other(other)
        if other is NotImplemented:
            return NotImplemented
        return self.symmetric_difference(other)

    def issubset(self, other):
        return self <= self._new(other)

    def issuperset(self, other):
        return self >= self._new(other)

    def isdisjoint(self, other):
        other = self._new(other)
        return all(item not in other for item in self)

    def union(self, *others):
        values = list(self._values)
        for other in others:
            values.extend(_iterable_values(other))
        return self._combined(others)._new(values)

    def intersection(self, *others):
        return self._filtered(others, keep_matches=True)

    def difference(self, *others):
        return self._filtered(others, keep_matches=False)

    def _filtered(self, others, *, keep_matches):
        receiver = self._combined(others)
        result = list(self._values)
        for other in others:
            other = receiver._new(other)
            result = [item for item in result if (item in other) == keep_matches]
        return receiver._new(result)

    def symmetric_difference(self, other):
        receiver = self._combined((other,))
        other = receiver._new(other)
        left_only = [item for item in self if item not in other]
        right_only = [item for item in other if item not in receiver]
        return receiver._new([*left_only, *right_only])

    def copy(self):
        return self._new(self._values)

    @classmethod
    def __class_getitem__(cls, item):
        return cls

    @staticmethod
    def _coerce_operator_other(other):
        if isinstance(other, _ContractingSetBase):
            return other
        return NotImplemented


def _require_mutable_set(value):
    if not isinstance(value, ContractingSet):
        raise TypeError("mutable set receiver required")


class ContractingSet(_ContractingSetBase):
    __slots__ = ()

    def __repr__(self):
        return self._members_repr() if self else "set()"

    def add(self, value):
        _require_mutable_set(self)
        if self._exact_numbers:
            # V2 members are already distinct. Compare only the new member.
            self._values = _normalize_set_items((value,), self._equals, members=self._values)
        else:
            # Historical equality can merge bools and ints but not bools and decimals.
            self._values = _normalize_set_items((*self._values, value))

    def remove(self, value):
        _require_mutable_set(self)
        if value not in self:
            raise KeyError(value)
        self._values = tuple(item for item in self._values if not self._equals(item, value))

    def discard(self, value):
        _require_mutable_set(self)
        if value in self:
            self.remove(value)

    def pop(self):
        _require_mutable_set(self)
        if not self._values:
            raise KeyError("pop from an empty set")
        value = self._values[0]
        self._values = self._values[1:]
        return value

    def clear(self):
        _require_mutable_set(self)
        self._values = ()


class ContractingFrozenSet(_ContractingSetBase):
    __slots__ = ("_hash",)

    def _init_members(self, iterable, *, exact_numbers):
        super()._init_members(iterable, exact_numbers=exact_numbers)
        # Equal frozen sets share cardinality under either numeric profile.
        object.__setattr__(self, "_hash", hash(len(self)))

    def __setattr__(self, name, value):
        raise AttributeError("ContractingFrozenSet is immutable")

    def __delattr__(self, name):
        raise AttributeError("ContractingFrozenSet is immutable")

    def __reduce__(self):
        # Reconstruct through the initializer so values and cached hash agree.
        # Copy/deepcopy/pickle must not assign immutable slots.
        return self._constructor(self._exact_numbers), (self._values,)

    def __repr__(self):
        return f"frozenset({self._members_repr()})" if self else "frozenset()"

    def __hash__(self):
        return self._hash

    def copy(self):
        return self


exports = {
    "set": ContractingSet,
    "frozenset": ContractingFrozenSet,
}
