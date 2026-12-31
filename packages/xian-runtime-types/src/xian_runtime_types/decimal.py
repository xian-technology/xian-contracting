# Original Xian implementation, written from the Xian VM's decimal rules.
# Copyright (c) 2026 Xian Technology. Licensed under the MIT License.
"""Exact fixed-point decimals with the Xian VM's number model.

A ``ContractingDecimal`` is one integer, ``scaled = value * 10**30``, exactly
as the VM's ``VmDecimal`` is: 30 fractional digits, magnitude below 10**61,
results truncated toward zero, no ambient ``decimal`` context involved.
"""

from __future__ import annotations

import re
from decimal import ROUND_DOWN, Context, Decimal, DivisionByZero, InvalidOperation, localcontext

MAX_UPPER_PRECISION = 61
MAX_LOWER_PRECISION = 30
MAX_SCALED_DIGITS = MAX_UPPER_PRECISION + MAX_LOWER_PRECISION
SCALE = 10**MAX_LOWER_PRECISION
MAX_SCALED = 10**MAX_SCALED_DIGITS - 1
CONTEXT = Context(prec=MAX_SCALED_DIGITS, rounding=ROUND_DOWN, Emin=-100, Emax=100)

# round(x, n) never needs a unit above 10**156: the VM shares this bound with
# 512-bit ints, and every decimal rounds to zero well before it.
_ROUNDING_DIGITS_CAP = 156
# V2 mixed arithmetic scales full-width integers and checks only the decimal result.
_INTEGER_BITS = 512
_MAX_INTEGER = (1 << _INTEGER_BITS) - 1
_EXPONENT_DIGITS_CAP = 30
_SPELLING = re.compile(r"([+-]?)(?:([0-9]+)(?:\.([0-9]*))?|\.([0-9]+))([eE][+-]?[0-9]+)?")
# A contract's decimal format spec (``decimal_format.rs``):
# [[fill]align][sign][z][0][width][,][.precision][type]; no ``#`` or ``_``,
# ASCII digits only, and no ``,`` grouping for type ``n``. Discarded digits
# are truncated toward zero, whatever the ambient ``decimal`` context says.
_FORMAT_SPEC = re.compile(
    r"(?:(?P<fill>.)?(?P<align>[<>=^]))?(?P<flags>[-+ ]?z?)(?P<zero>0?)"
    r"(?P<width>[0-9]*)(?P<rest>(?P<grouping>,)?(?:\.(?P<precision>[0-9]+))?"
    r"(?P<kind>[eEfFgGn%])?)",
    re.DOTALL,
)
_FORMAT_CONTEXT = Context(rounding=ROUND_DOWN)
_FORMAT_LIMIT = 128 * 1024


def make_min_decimal_str(prec):
    """The smallest positive decimal with ``prec`` fractional digits, as text."""
    return "0." + "1".rjust(max(prec, 1), "0")


def make_max_decimal_str(upper_prec, lower_prec=0):
    """The largest decimal with the given digit counts, as text."""
    fraction = "." + "9" * lower_prec if lower_prec > 0 else ""
    return "9" * upper_prec + fraction


MAX_DECIMAL = Decimal(make_max_decimal_str(MAX_UPPER_PRECISION, MAX_LOWER_PRECISION))
MIN_DECIMAL = Decimal(make_min_decimal_str(MAX_LOWER_PRECISION))


class DecimalOverflowError(OverflowError):
    """A decimal outside the supported range (|value| >= 10**61)."""


def _overflow(source) -> DecimalOverflowError:
    return DecimalOverflowError(f"Value {source} exceeds the supported decimal range.")


def _checked(scaled: int) -> int:
    """A computed scaled result, if it is inside the range."""
    if abs(scaled) > MAX_SCALED:
        raise _overflow(f"scaled integer {scaled}")
    return scaled


def _truncating_div(numerator: int, denominator: int) -> int:
    quotient = abs(numerator) // abs(denominator)
    return quotient if (numerator < 0) == (denominator < 0) else -quotient


def _decimal_to_scaled(value: Decimal) -> int:
    """Truncate an exact ``Decimal`` to the 30-digit grid (``VmDecimal::from_str_literal``)."""
    if not value.is_finite():
        raise _overflow(value)
    places = value.adjusted() + 1 + MAX_LOWER_PRECISION
    if value.is_zero() or places <= 0:
        return 0
    if places > MAX_SCALED_DIGITS:
        raise _overflow(value)
    # Discard off-grid digits before converting to an integer. Python's
    # process-wide integer text limit must not affect decimal conversion.
    sign, digits, _ = value.as_tuple()
    kept = digits[:places]
    magnitude = int("".join(map(str, kept))) * 10 ** (places - len(kept))
    return -magnitude if sign else magnitude


def _to_scaled(value, *, integer_limit=MAX_SCALED // SCALE) -> int:
    """The scaled value of an operand: exact for ints, text for floats and bools."""
    if isinstance(value, ContractingDecimal):
        return value._scaled
    if isinstance(value, (bool, float)):
        value = str(value)
    elif isinstance(value, int):
        if abs(value) > integer_limit:
            raise _overflow(Decimal(value))
        return value * SCALE
    if not isinstance(value, Decimal):
        value = Decimal(value)
    return _decimal_to_scaled(value)


def _scaled_text(scaled: int) -> str:
    """The VM's text for a decimal: plain digits, no exponent, no trailing zeros."""
    digits = str(abs(scaled)).rjust(MAX_LOWER_PRECISION + 1, "0")
    whole, fraction = digits[:-MAX_LOWER_PRECISION], digits[-MAX_LOWER_PRECISION:].rstrip("0")
    text = f"{whole}.{fraction}" if fraction else whole
    return "-" + text if scaled < 0 else text


def _scaled_decimal(scaled: int) -> Decimal:
    """The value as a normalized ``Decimal`` (``1000`` is ``Decimal('1E+3')``)."""
    if not scaled:
        return Decimal(0)
    digits = str(abs(scaled))
    significant = digits.rstrip("0")
    exponent = len(digits) - len(significant) - MAX_LOWER_PRECISION
    return Decimal((int(scaled < 0), tuple(map(int, significant)), exponent))


def _round_half_even(scaled: int, unit: int) -> int:
    """``scaled / unit`` rounded to the nearest integer, ties to even."""
    quotient, remainder = divmod(abs(scaled), unit)
    if 2 * remainder > unit or (2 * remainder == unit and quotient % 2):
        quotient += 1
    return -quotient if scaled < 0 else quotient


def _nonzero(divisor: int) -> int:
    if not divisor:
        raise DivisionByZero()
    return divisor


def _add(left: int, right: int) -> int:
    return left + right


def _sub(left: int, right: int) -> int:
    return left - right


def _mul(left: int, right: int) -> int:
    return _truncating_div(left * right, SCALE)


def _truediv(left: int, right: int) -> int:
    return _truncating_div(left * SCALE, _nonzero(right))


def _comparable(other):
    """``other`` on the scaled grid when it is a number compared exactly, else None."""
    if isinstance(other, ContractingDecimal):
        return other._scaled
    if isinstance(other, float):
        return _to_scaled(other)
    if isinstance(other, int) and not isinstance(other, bool):
        return other * SCALE
    return None


def _comparison(compare, bool_answer=None):
    """A comparison; with a bool (not a number in the VM) equality is
    ``bool_answer`` and ordering fails."""

    def method(self, other):
        if isinstance(other, bool):
            if bool_answer is None:
                raise TypeError("ordering requires two numbers of compatible types")
            return bool_answer
        right = _comparable(other)
        if right is None:
            return compare(self._d, other)
        return compare(self._scaled, right)

    return method


def _operand_scaled(value) -> int:
    # Decimal's constructor also parses text and digit tuples. Arithmetic
    # accepts numbers only, including the SDK's existing float conversions.
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal, ContractingDecimal)):
        raise TypeError("expected an int or decimal")
    return _to_scaled(value, integer_limit=_MAX_INTEGER)


def _arithmetic(name, operation):
    def forward(self, other):
        right = _operand_scaled(other)
        return type(self)._from_scaled(operation(self._scaled, right))

    def reflected(self, other):
        left = _operand_scaled(other)
        return type(self)._from_scaled(operation(left, self._scaled))

    for method, dunder in ((forward, f"__{name}__"), (reflected, f"__r{name}__")):
        method.__name__ = dunder
        method.__qualname__ = f"ContractingDecimal.{dunder}"
    return forward, reflected


def _refused(name):
    """A V2 contract refuses ``//``, ``%`` and ``**`` with a decimal operand."""

    def refuse(self, other, modulo=None):
        raise TypeError(f"operator '{name}' requires integers")

    refuse.__name__ = f"__{name}__"
    refuse.__qualname__ = f"ContractingDecimal.__{name}__"
    return refuse, refuse


def _bounded_format(text: str) -> str:
    if len(text.encode()) > _FORMAT_LIMIT:
        raise ValueError("formatted output exceeds allocation limit")
    return text


def _check_format_limits(grammar: re.Match[str], number: Decimal) -> str:
    """Mirror decimal_format.rs before allocating any padding or fractional digits."""
    # CPython refuses wide runs of padding flags, even for a small width.
    width = grammar["width"].lstrip("0")
    precision = int((grammar["precision"] or "").lstrip("0") or "0")
    if int(width or "0") > _FORMAT_LIMIT or precision >= _FORMAT_LIMIT - 16:
        raise ValueError("decimal format width or precision exceeds limit")
    if grammar["kind"] in ("f", "F", "%"):
        if number.adjusted() + 3 + precision > _FORMAT_LIMIT:
            raise ValueError("decimal format precision exceeds limit for this number")
    return width


def _cpython_format_spec(spec: str, number: Decimal) -> str:
    """The CPython ``Decimal`` spec that renders ``spec`` as a contract does.

    In a contract the ``0`` flag pads with zeros after the sign (grouping the
    padding), whatever fill and alignment precede it, and an explicit ``0=``
    pads the same way; CPython refuses the first and does not group the second.
    """
    grammar = _FORMAT_SPEC.fullmatch(_bounded_format(spec))
    if grammar is None or (grammar["grouping"] and grammar["kind"] == "n"):
        raise ValueError(f"Invalid format specifier {spec!r} for a decimal")
    width = _check_format_limits(grammar, number)
    zero_padded = grammar["zero"] or (grammar["fill"] == "0" and grammar["align"] == "=")
    if zero_padded:
        spec = f"{grammar['flags']}0{width}{grammar['rest']}"
    # The VM renders 'n' like 'g', independent of the host's numeric locale.
    return spec[:-1] + "g" if grammar["kind"] == "n" else spec


class ContractingDecimal:
    """A decimal on the VM's 30-digit grid, held as one scaled integer."""

    __slots__ = ("_scaled",)
    __hash__ = None

    def __init__(self, a):
        self._scaled = _to_scaled(a)

    @classmethod
    def _from_scaled(cls, scaled: int):
        value = cls.__new__(cls)
        value._scaled = _checked(scaled)
        return value

    @property
    def _d(self) -> Decimal:
        return _scaled_decimal(self._scaled)

    def __str__(self):
        return _scaled_text(self._scaled)

    __repr__ = __str__

    def __format__(self, spec):
        text = str(self)
        if not spec:
            return text
        with localcontext(_FORMAT_CONTEXT):
            number = Decimal(text)
            return _bounded_format(format(number, _cpython_format_spec(spec, number)))

    def __bool__(self):
        return self._scaled != 0

    def __int__(self):
        return _truncating_div(self._scaled, SCALE)

    def __float__(self):
        return float(str(self))

    def __neg__(self):
        return type(self)._from_scaled(-self._scaled)

    def __pos__(self):
        return type(self)._from_scaled(self._scaled)

    def __abs__(self):
        return type(self)._from_scaled(abs(self._scaled))

    def __round__(self, n=None):
        """``round()`` as a V2 contract rounds: ties to even, exact, context free.

        ``round(x)`` is an int; ``round(x, n)`` a ContractingDecimal (``n`` may
        be negative; past 30 places nothing changes). ``n`` is an int or None
        (a bool is not an int). A result outside the range raises
        ``DecimalOverflowError``.
        """
        if n is None:
            return _round_half_even(self._scaled, SCALE)
        if isinstance(n, bool) or not isinstance(n, int):
            raise TypeError("round() ndigits must be an int or None")
        dropped = MAX_LOWER_PRECISION - n
        if dropped <= 0:
            return type(self)._from_scaled(self._scaled)
        unit = 10 ** min(dropped, _ROUNDING_DIGITS_CAP)
        return type(self)._from_scaled(_round_half_even(self._scaled, unit) * unit)

    __eq__ = _comparison(lambda left, right: left == right, bool_answer=False)
    __ne__ = _comparison(lambda left, right: left != right, bool_answer=True)
    __lt__ = _comparison(lambda left, right: left < right)
    __le__ = _comparison(lambda left, right: left <= right)
    __gt__ = _comparison(lambda left, right: left > right)
    __ge__ = _comparison(lambda left, right: left >= right)

    __add__, __radd__ = _arithmetic("add", _add)
    __sub__, __rsub__ = _arithmetic("sub", _sub)
    __mul__, __rmul__ = _arithmetic("mul", _mul)
    __truediv__, __rtruediv__ = _arithmetic("truediv", _truediv)
    __floordiv__, __rfloordiv__ = _refused("floordiv")
    __mod__, __rmod__ = _refused("mod")
    __pow__, __rpow__ = _refused("pow")


def fix_precision(x) -> Decimal:
    """``x`` truncated to 30 fractional digits, range checked, as a normalized Decimal.

    Input that is not a number (``"abc"``, a bool, a list) counts as out of range.
    """
    try:
        scaled = _to_scaled(x)
    except (InvalidOperation, ValueError):
        raise _overflow(x) from None
    return _scaled_decimal(scaled)


def canonical_fixed(value: Decimal | str | int | ContractingDecimal) -> str:
    """Canonical, lossless plain-decimal text for a V2 typed value."""
    if isinstance(value, ContractingDecimal):
        return str(value)
    return _scaled_text(_exact_scaled(*_exact_parts(value)))


def _exact_parts(value) -> tuple[bool, str, int]:
    """``(negative, digits, exponent)`` of exact numeric input, without rounding."""
    if isinstance(value, str):
        return _spelled_parts(value)
    if isinstance(value, int) and not isinstance(value, bool):
        if value.bit_length() > _INTEGER_BITS:
            raise OverflowError("integer exceeds 512 bits")
        return value < 0, str(abs(value)), 0
    if not isinstance(value, Decimal):
        raise TypeError("decimal input requires decimal text, an exact decimal or an integer")
    if not value.is_finite():
        raise ValueError("decimal must be finite")
    sign, digits, exponent = value.as_tuple()
    return bool(sign), "".join(map(str, digits)), exponent


def _spelled_parts(text: str) -> tuple[bool, str, int]:
    """Parse the strict wire grammar (``xian_numeric::canonical_decimal``)."""
    match = _SPELLING.fullmatch(text)
    if match is None:
        raise ValueError("invalid decimal spelling")
    sign, whole, fraction, bare_fraction, exponent_text = match.groups()
    fraction = fraction or bare_fraction or ""
    exponent = _clamped_exponent(exponent_text) - len(fraction)
    return sign == "-", (whole or "") + fraction, exponent


def _clamped_exponent(text: str | None) -> int:
    """The exponent of ``e<digits>``; beyond 30 digits only its sign can matter."""
    if not text:
        return 0
    digits = text[1:].lstrip("+-").lstrip("0")
    magnitude = (
        10**_EXPONENT_DIGITS_CAP if len(digits) > _EXPONENT_DIGITS_CAP else int(digits or "0")
    )
    return -magnitude if "-" in text else magnitude


def _exact_scaled(negative: bool, digits: str, exponent: int) -> int:
    """The scaled value of an exact number that must fit the grid without rounding."""
    stripped = digits.rstrip("0")
    exponent += len(digits) - len(stripped)
    significant = stripped.lstrip("0")
    if not significant:
        return 0
    if len(significant) + exponent > MAX_UPPER_PRECISION:
        raise DecimalOverflowError("decimal exceeds the supported range")
    if -exponent > MAX_LOWER_PRECISION:
        raise ValueError("decimal is not exactly representable at scale 30")
    magnitude = int(significant) * 10 ** (exponent + MAX_LOWER_PRECISION)
    return -magnitude if negative else magnitude


exports = {
    "decimal": ContractingDecimal,
}
