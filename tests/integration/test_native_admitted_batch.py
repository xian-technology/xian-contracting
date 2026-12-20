"""Authenticated batches queue exactly the same transactions as the per-item API."""

import json
from unittest.mock import Mock

import pytest
from xian_vm_core import BlockExecutor, BlockState, LmdbEnvironment, TransactionAdmissionCache


def _executor(tmp_path, *, metered=True):
    state = BlockState()
    state.write_value("chi_cost.S:value", 1)
    state.write_value("currency.balances:" + "ab" * 32, 500)
    return BlockExecutor(
        LmdbEnvironment(tmp_path, 1024 * 1024),
        state,
        meter_execution=metered,
        charge_fees=metered,
        distribute_fee_rewards=False,
        protected_keys=[],
        zk_enabled_without_state=False,
        block_meta={"height": 3, "hash": "ab", "chain_id": "local", "nanos": 0},
    )


def _transition():
    doc = {
        "payload": {
            "contract": "_accounts",
            "function": "rotate",
            "kwargs": {"record": {"epoch": 1}},
            "chain_id": "local",
            "chi_supplied": 100,
            "sender": "ab" * 32,
            "nonce": 8,
        },
        "metadata": {"tx_format": "xian_account_v1", "auth": {"signature": "proof"}},
    }
    return doc, json.dumps(doc, separators=(",", ":"), sort_keys=True).encode().hex().encode()


def test_batch_reads_live_transition_cost_once_and_enforces_wire_minimum(tmp_path):
    tx, wire = _transition()
    executor = _executor(tmp_path)
    policy = Mock(return_value=10)
    executor.add_batch([(tx, wire)] * 2, minimums=(80, 16), transition_chi=policy)
    policy.assert_called_once_with()
    first, second = executor.run()
    assert first[0] == second[0] == 0
    assert first[5] == second[5] == 90
    assert dict(second[3])["currency.balances:" + "ab" * 32] == 320


def test_rejected_batch_cannot_queue_a_prefix_or_authorize_a_transition(tmp_path):
    executor = _executor(tmp_path)
    tx, wire = _transition()
    executor.add_account_transition(wire, 100)
    with pytest.raises(ValueError, match="admitted"):
        executor.add_batch(
            [(tx, wire), ({**tx, "metadata": {"signature": "ordinary"}}, wire)],
            transition_chi=lambda: 10,
        )
    with pytest.raises(ValueError, match="account transition"):
        executor.add_batch([(tx, wire)], transition_chi=lambda: 101)
    with pytest.raises(ValueError, match="minimum"):
        executor.add_batch([(tx, wire)], transition_chi=lambda: 10, minimums=(1, 1))
    with pytest.raises(ValueError, match="bytes_per_chi"):
        executor.add_batch([(tx, wire)], transition_chi=lambda: 10, minimums=(1, 0))
    assert len(executor) == 1
    assert executor.run()[0][5] == 100


def _wire(payload, compact):
    from nacl.signing import SigningKey
    from xian_vm_core import verify_account_components

    def encoded(value):
        return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode()

    key = SigningKey(bytes([7]) * 32)
    payload["sender"] = key.verify_key.encode().hex()
    message = encoded(payload)
    if compact:
        hybrid = pytest.importorskip("xian_accounts.hybrid")
        pytest.importorskip("pqcrypto")
        public, secret = hybrid.backend().generate_keypair()
        keys = hybrid.PublicKeys(bytes(key.verify_key), public)
        proof = hybrid.sign(keys, 0, message, ed_seed=bytes(key), pq_secret=secret)
        assert hybrid.verify(keys, 0, message, proof, verifier=verify_account_components)
        return hybrid.compact_transaction(message, proof)
    metadata = {"signature": key.sign(message).signature.hex()}
    return encoded({"payload": payload, "metadata": metadata}).hex().encode()


@pytest.mark.parametrize("compact", [False, True])
def test_cached_batch_and_item_receipts_match_for_each_new_block(tmp_path, compact):
    from contracting.storage.driver import Driver

    cache = TransactionAdmissionCache("local", max_entries=1, max_bytes=128_000)
    payload = {
        "chain_id": "local",
        "contract": "con_test",
        "function": "echo",
        "kwargs": {"message": "héllo😀" * 50},
        "chi_supplied": 10000,
        "nonce": 1,
    }
    raw = _wire(payload, compact)
    if compact:
        cache.remember_account(raw, b"record", b'{"version":2,"transition_chi":50}')
        document = cache.account_document(raw)
    else:
        document = cache.decode(raw)
    stats = cache.stats()
    assert stats["entries"] == 1
    document["payload"]["kwargs"]["message"] = "cannot overwrite the authenticated wire"
    policy = Mock(side_effect=AssertionError("ordinary calls must not read transition policy"))
    with Driver(storage_home=tmp_path) as driver:
        driver.set_contract_from_source(
            "con_test", "@export\ndef echo(message: str):\n    return [block_num, message]\n"
        )
        driver.set("currency.balances:" + payload["sender"], 50000)
        driver.set("chi_cost.S:value", 1)
        driver.commit()
        env, overlay = driver.committed_storage()

        def run(height, *, single=False, admission=None):
            executor = BlockExecutor(
                env,
                overlay.snapshot(),
                meter_execution=True,
                charge_fees=True,
                distribute_fee_rewards=False,
                protected_keys=[],
                zk_enabled_without_state=False,
                block_meta={"height": height, "hash": "ab", "chain_id": "local", "nanos": height},
            )
            per_chi = 3 if height == 3 else 16384
            if single:
                executor.add(raw, minimum_chi=(len(raw) + per_chi - 1) // per_chi)
            else:
                executor.add_batch(
                    [(document, raw)],
                    admission_cache=admission,
                    minimums=(1, per_chi),
                    transition_chi=policy,
                )
            return executor.run_receipts(["a" * 64], True, lambda *_: "failed")[0]

        for height in (3, 5):
            expected = run(height, single=True)
            assert expected == run(height) == run(height, admission=cache)
            wire, outcome = expected
            assert outcome[0] == 0
            assert json.loads(wire)["result"] == [height, payload["kwargs"]["message"]]
    assert cache.stats() == stats


def test_unmetered_system_transaction_needs_no_admission_cache_or_chi(tmp_path):
    doc, _ = _transition()
    doc["payload"].update(contract="validators", function="rebalance", kwargs={}, chi_supplied=0)
    doc["metadata"] = {"signature": "validator-epoch-rebalance:3"}
    wire = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode().hex().encode()
    executor = _executor(tmp_path, metered=False)
    policy = Mock(side_effect=AssertionError("not a transition"))
    executor.add_batch([(doc, wire)], transition_chi=policy)
    assert len(executor) == 1
