"""Exact numeric interchange for the fresh-genesis VM profile."""

from decimal import Decimal

from .decimal import ContractingDecimal, _decimal_to_scaled, canonical_fixed
from .set_codec import (
    RESERVED_TAGS,
    _NormalizationBudget,
    _validate_serializable_value,
    decode_set_value,
    encode_set_value,
    is_wrapper_set,
)
from .time import Datetime, Timedelta

SAFE_INTEGER = 2**53 - 1
MAX_INTEGER_BITS = 512


def _check_int(number):
    if number.bit_length() > MAX_INTEGER_BITS:
        raise ValueError("integer exceeds 512 bits")
    return number


def _tagged_integer(text):
    if not isinstance(text, str) or not 1 <= len(text) <= 156:
        raise ValueError("invalid __big_int__ decimal string")
    try:
        number = _check_int(int(text))
    except ValueError as exc:
        raise ValueError("invalid __big_int__ decimal string") from exc
    if str(number) != text or abs(number) <= SAFE_INTEGER:
        raise ValueError("noncanonical __big_int__")
    return number


def _fixed_payload(payload):
    if not isinstance(payload, str) or len(payload) > 93 or canonical_fixed(payload) != payload:
        raise ValueError("noncanonical __fixed__ decimal string")
    return ContractingDecimal._from_scaled(_decimal_to_scaled(Decimal(payload)))


def _array_payload(tag, payload, lengths):
    """The integer array of a time or delta wrapper; a tuple is the array JSON writes."""
    if not isinstance(payload, (list, tuple)) or len(payload) not in lengths:
        raise ValueError(f"invalid {tag} payload")
    if not all(type(x) is int and abs(x) <= SAFE_INTEGER for x in payload):
        raise ValueError("invalid numeric value in runtime wrapper")
    return payload


def _time_payload(payload):
    """Datetime(year, month, day[, hour, minute, second, microsecond])."""
    return Datetime(*_array_payload("__time__", payload, range(3, 8)))


def _delta_payload(payload):
    """Timedelta(days, seconds): the encoder writes exactly these two integers."""
    days, seconds = _array_payload("__delta__", payload, (2,))
    return Timedelta(days=days, seconds=seconds)


_BINARY_PAYLOADS = {"__bytes__": bytes.fromhex, "__bytearray__": bytearray.fromhex}


def _binary_payload(tag, payload):
    # Python 3.14 also accepts bytes in fromhex, but a JSON tag holds text.
    if not isinstance(payload, str):
        raise ValueError(f"{tag} requires hex text")
    return _BINARY_PAYLOADS[tag](payload)


def _decode_tag(tag, payload, budget):
    if tag == "__fixed__":
        return _fixed_payload(payload)
    if tag == "__big_int__":
        return _tagged_integer(payload)
    if tag in ("__set__", "__frozenset__"):
        return decode_set_value(tag, payload, _normalization=budget)
    if tag == "__time__":
        return _time_payload(payload)
    if tag == "__delta__":
        return _delta_payload(payload)
    return _binary_payload(tag, payload)


def _integer(number, decoding):
    _check_int(number)
    if abs(number) <= SAFE_INTEGER:
        return number
    if decoding:
        raise ValueError("large JSON integer requires __big_int__")
    return {"__big_int__": str(number)}


def _wire_text(value):
    # A Python string can contain surrogate code points. A pair would
    # become a different key after JSON round-trip, a lone one is invalid.
    if not str.isascii(value):
        try:
            # CPython validates long text faster using fixed-width encoding.
            # Use this only for the scalar check. The JSON stays unchanged.
            str.encode(value, "utf-32-le" if str.__len__(value) >= 1024 else "utf-8")
        except UnicodeEncodeError:
            raise ValueError("V2 JSON contains a surrogate code point") from None
    return value


class _Conversion:
    """One document shares a set normalization budget and one text policy."""

    def __init__(self, *, decoding):
        self.decoding = decoding
        self.budget = _NormalizationBudget()

    def _object(self, value):
        tags = value.keys() & RESERVED_TAGS
        if tags:
            if len(value) != 1:
                raise ValueError("runtime wrapper must contain a single key")
            tag = next(iter(tags))
            decoded = _decode_tag(tag, value[tag], self.budget)
            return decoded if self.decoding else value
        return {_wire_text(key): self.convert(item) for key, item in value.items()}

    def convert(self, value):
        if isinstance(value, dict):
            return self._object(value)
        if isinstance(value, (list, tuple)):
            return [self.convert(item) for item in value]
        if isinstance(value, str):
            return _wire_text(value)
        if is_wrapper_set(value):
            return self._object(encode_set_value(value))
        if isinstance(value, (bytes, bytearray, Datetime, Timedelta)):
            from .encoding import Encoder

            return self._object(Encoder().default(value))
        return self._scalar(value)

    def _scalar(self, value):
        if isinstance(value, int) and not isinstance(value, bool):
            return _integer(int.__int__(value), self.decoding)
        if isinstance(value, float):
            raise TypeError("binary float is not a contract number")
        if isinstance(value, (ContractingDecimal, Decimal)):
            if self.decoding:
                raise TypeError("expected JSON decimal wrapper")
            return {"__fixed__": canonical_fixed(value)}
        return value


def _process(value, *, decoding, allow_codec_tags=True):
    _validate_serializable_value(value, allow_codec_tags=allow_codec_tags)
    result = _Conversion(decoding=decoding).convert(value)
    if not decoding:
        # The reader counts the expanded JSON tree, including generated tags.
        _validate_serializable_value(result, allow_codec_tags=True)
    return result


def _persistent_numbers(value):
    return _process(value, decoding=False, allow_codec_tags=False)


def normalize_wire_numbers(value):
    """Encode exact typed numbers and validate already-tagged JSON recursively."""
    return _process(value, decoding=False)


def decode_wire_numbers(value):
    """Decode a JSON tree only if its numeric wrappers are canonical."""
    return _process(value, decoding=True)
