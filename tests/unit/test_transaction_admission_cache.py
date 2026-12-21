import json

import pytest
import xian_vm_core
from nacl.signing import SigningKey
from xian_vm_core import TransactionAdmissionCache, decode_and_validate_transaction


def signed_wire(nonce, *, chain_id="local"):
    key = SigningKey(bytes(32))
    payload = {
        "chain_id": chain_id,
        "contract": "currency",
        "function": "transfer",
        "kwargs": {"amount": {"__fixed__": "1.25"}},
        "nonce": nonce,
        "sender": key.verify_key.encode().hex(),
        "chi_supplied": 10,
    }
    signature = key.sign(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    document = {"metadata": {"signature": signature.signature.hex()}, "payload": payload}
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode().hex().encode()


def test_cached_admission_returns_fresh_documents():
    cache = TransactionAdmissionCache("local", max_entries=2, max_bytes=64_000)
    raw = signed_wire(0)
    expected = decode_and_validate_transaction(raw, "local")

    decoded = cache.decode(raw)
    assert decoded == expected
    decoded["payload"]["kwargs"]["amount"]["__fixed__"] = "999"
    decoded["b_meta"] = {"nanos": 100}

    assert cache.decode(raw) == expected
    stats = cache.stats()
    assert (stats["hits"], stats["misses"], stats["entries"]) == (1, 1, 1)
    assert len(raw) <= stats["retained_bytes"] <= 64_000


@pytest.mark.parametrize("use_cache", [False, True])
def test_proposal_admission_filters_by_budget_before_signature_validation(use_cache):
    raw = signed_wire(0)
    document = json.loads(bytes.fromhex(raw.decode()))
    document["metadata"]["signature"] = "00" * 64
    bad_signature = json.dumps(document, sort_keys=True, separators=(",", ":")).encode().hex()
    cache = (
        TransactionAdmissionCache("local", max_entries=2, max_bytes=64_000) if use_cache else None
    )
    admit = xian_vm_core.decode_transaction_for_proposal

    assert admit(raw, "local", 9, cache) is None
    assert admit(bad_signature.encode(), "local", 9, cache) is None
    if cache is not None:
        assert cache.stats()["entries"] == 0

    with pytest.raises(ValueError, match="Bad signature"):
        admit(bad_signature.encode(), "local", 10, cache)
    assert admit(raw, "local", 10, cache) == decode_and_validate_transaction(raw, "local")
    assert admit(raw, "local", 9, cache) is None
    with pytest.raises(ValueError, match="Wrong chain_id"):
        admit(raw, "other", 10, cache)


def test_cache_keys_are_exact_and_instances_are_isolated():
    first = TransactionAdmissionCache("local", max_entries=2, max_bytes=64_000)
    second = TransactionAdmissionCache("other", max_entries=2, max_bytes=64_000)
    raw = signed_wire(0)
    first.decode(raw)

    assert first.chain_id == "local"
    with pytest.raises(AttributeError):
        first.chain_id = "other"

    for cache, refused, chain_id in (
        (first, raw.upper(), "local"),
        (second, raw, "other"),
    ):
        with pytest.raises(ValueError) as uncached:
            decode_and_validate_transaction(refused, chain_id)
        for _ in range(2):
            with pytest.raises(ValueError) as cached:
                cache.decode(refused)
            assert str(cached.value) == str(uncached.value)

    assert first.stats()["entries"] == 1
    assert second.stats()["entries"] == 0
    assert second.stats()["misses"] == 2
    assert first.stats()["hits"] == second.stats()["hits"] == 0


def test_cache_evicts_the_least_recently_used_transaction():
    cache = TransactionAdmissionCache("local", max_entries=2, max_bytes=64_000)
    first, second, third = (signed_wire(nonce) for nonce in range(3))
    for raw in [first, second, first, third, first]:
        cache.decode(raw)
    stats = cache.stats()
    assert (stats["hits"], stats["misses"], stats["evictions"], stats["entries"]) == (2, 3, 1, 2)

    cache.decode(second)
    assert cache.stats()["misses"] == 4


def test_byte_budget_evicts_even_when_entry_slots_remain():
    raw = signed_wire(0)
    sizing = TransactionAdmissionCache("local", max_entries=10, max_bytes=64_000)
    sizing.decode(raw)
    budget = sizing.stats()["retained_bytes"]

    cache = TransactionAdmissionCache("local", max_entries=10, max_bytes=budget)
    cache.decode(raw)
    cache.decode(signed_wire(1))
    stats = cache.stats()
    assert stats["retained_bytes"] == budget
    assert stats["evictions"] == stats["entries"] == 1

    larger = signed_wire(12)
    assert cache.decode(larger) == decode_and_validate_transaction(larger, "local")
    cache.decode(signed_wire(1))
    assert cache.stats() == {
        "hits": 1,
        "misses": 3,
        "evictions": 1,
        "entries": 1,
        "retained_bytes": budget,
    }


@pytest.mark.parametrize("max_entries,max_bytes", [(0, 64_000), (2, 0), (2, 1)])
def test_disabled_or_too_small_cache_admits_without_retaining(max_entries, max_bytes):
    cache = TransactionAdmissionCache("local", max_entries=max_entries, max_bytes=max_bytes)
    raw = signed_wire(0)
    expected = decode_and_validate_transaction(raw, "local")

    assert cache.decode(raw) == cache.decode(raw) == expected
    assert cache.stats() == {
        "hits": 0,
        "misses": 2,
        "evictions": 0,
        "entries": 0,
        "retained_bytes": 0,
    }


@pytest.mark.parametrize("latest, first, last", [(None, 0, 1023), (0, 1, 1024), (7, 8, 1031)])
def test_nonce_jump_window(latest, first, last):
    for nonce in (first, last):
        xian_vm_core.validate_nonce(nonce, latest)
    for nonce in (last + 1, 2**53 - 1):
        with pytest.raises(ValueError, match="nonce"):
            xian_vm_core.validate_nonce(nonce, latest)
    if latest is not None:
        with pytest.raises(ValueError, match="greater than"):
            xian_vm_core.validate_nonce(latest, latest)


@pytest.mark.parametrize(
    "record, sizes",
    [
        ({"min_tx_chi": 1, "bytes_per_chi": 1}, [(0, 1), (1, 1), (2, 2)]),
        ({"bytes_per_chi": 16, "min_tx_chi": 250}, [(4000, 250), (4001, 251)]),
        ({"min_tx_chi": 1_000_000, "bytes_per_chi": 8_388_608}, [(0, 1_000_000)]),
        ({"min_tx_chi": 1, "bytes_per_chi": 8_388_608}, [(8_388_609, 2)]),
    ],
)
def test_chi_minimums_record_and_required_chi(record, sizes):
    minimums = xian_vm_core.validated_chi_minimums(record)
    assert minimums == (record["min_tx_chi"], record["bytes_per_chi"])
    xian_vm_core.validated_chi_minimums(record, max_tx_chi=record["min_tx_chi"])
    with pytest.raises(ValueError, match="min_tx_chi exceeds max_tx_chi"):
        xian_vm_core.validated_chi_minimums(record, max_tx_chi=record["min_tx_chi"] - 1)
    assert [xian_vm_core.required_chi(minimums, size) for size, _ in sizes] == [
        chi for _, chi in sizes
    ]


@pytest.mark.parametrize(
    "record, message",
    [
        ({"min_tx_chi": 0, "bytes_per_chi": 16}, "min_tx_chi must be"),
        ({"min_tx_chi": 1_000_001, "bytes_per_chi": 16}, "min_tx_chi must be"),
        ({"min_tx_chi": True, "bytes_per_chi": 16}, "min_tx_chi must be"),
        ({"min_tx_chi": 2**64, "bytes_per_chi": 16}, "min_tx_chi must be"),
        ({"min_tx_chi": 250, "bytes_per_chi": 0}, "bytes_per_chi must be"),
        ({"min_tx_chi": 250, "bytes_per_chi": 8_388_609}, "bytes_per_chi must be"),
        ({"min_tx_chi": 250, "bytes_per_chi": "16"}, "bytes_per_chi must be"),
        ({"min_tx_chi": 250, "bytes_per_chi": 1.5}, "__chi_minimums"),
        ({"min_tx_chi": 250, "bytes_per_chi": 16, "x": 0}, "__chi_minimums"),
        ({"min_tx_chi": 250}, "__chi_minimums"),
        ([250, 16], "__chi_minimums"),
        (None, "__chi_minimums"),
    ],
)
def test_invalid_chi_minimums_are_refused(record, message):
    with pytest.raises(ValueError, match=message):
        xian_vm_core.validated_chi_minimums(record)


def test_required_chi_validates_the_minimums_it_applies():
    for minimums in ((0, 1), (1, 0), (1, 8_388_609), (1_000_001, 1)):
        with pytest.raises(ValueError):
            xian_vm_core.required_chi(minimums, 1)
