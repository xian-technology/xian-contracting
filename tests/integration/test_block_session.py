"""The host can yield to a worker without publishing a partial block."""

from unittest.mock import Mock, call

import pytest
from xian_vm_core import BlockSession

from contracting.storage.driver import Driver


def _host(driver):
    host = Mock(driver=driver)
    host.transactions = [
        {"payload": {"sender": sender, "nonce": nonce}}
        for sender, nonce in [("a", 0), ("b", 1), ("a", 2)]
    ]
    host.admit.return_value = host.transactions
    return host


def test_pending_block_is_hidden_until_atomic_commit(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        session = BlockSession(driver)
        host = _host(driver)
        assert session.begin(host) is host.transactions
        driver.set("balances.a", 4)
        receipts = session.receipts(host, ["success", "failed", "success"])
        assert driver.get("__n.a:") == 2
        assert driver.get("__n.b:") == 1
        session.finalize(host, receipts)
        assert host.method_calls == [
            call.evidence(),
            call.checkpoints(),
            call.anchors(),
            call.admit(),
            call.assemble(["success", "failed", "success"]),
            call.penalties(),
            call.rebalance(),
            call.prepare(receipts),
        ]
        assert driver.pending_items() == []
        with pytest.raises(RuntimeError):
            session.begin(host)
        root = Mock()
        marker = Mock(side_effect=[OSError("marker failed"), "done"])
        with pytest.raises(OSError, match="marker failed"):
            session.commit(root, marker)
        root.commit.assert_not_called()
        assert driver.pending_items() == []
        assert driver.get("balances.a") is None
        assert session.commit(root, marker) == "done"
        root.commit.assert_called_once_with()
        assert driver.value_from_disk("balances.a") == 4
        assert driver.value_from_disk("__n.a:") == 2
        assert driver.value_from_disk("__n.b:") == 1
        assert not session.has_pending


def test_out_of_order_calls_do_not_start_work(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        session = BlockSession(driver)
        host = _host(driver)
        root = Mock()
        with pytest.raises(RuntimeError):
            session.receipts(host, [])
        with pytest.raises(RuntimeError):
            session.finalize(host, None)
        assert host.method_calls == []
        session.begin(host)
        driver.set("test.write", 1)
        with pytest.raises(RuntimeError):
            session.commit(root, Mock())
        with pytest.raises(RuntimeError):
            session.finalize(host, None)
        session.rollback(root)
        root.rollback.assert_called_once_with()
        assert driver.pending_items() == []
        assert session.begin(host) is host.transactions


@pytest.mark.parametrize("nonce", [0, 2**53 - 1, 2**53, 2**64 - 1])
def test_nonce_staging_matches_the_driver_encoding(tmp_path, nonce):
    with Driver(storage_home=tmp_path) as driver:
        driver.set("reference", nonce)
        session = BlockSession(driver)
        host = _host(driver)
        host.transactions = [{"payload": {"sender": "alice", "nonce": nonce}}]
        session.begin(host)
        session.receipts(host, [None])
        writes = dict(driver.pending_stored_items())
        assert writes["__n.alice:"] == writes["reference"]


def test_worker_cannot_change_admitted_nonces_or_publish_the_overlay(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        session = BlockSession(driver)
        host = _host(driver)
        entries = session.begin(host)
        entries[-1]["payload"]["nonce"] = 900
        response = session.receipts(host, [1, 2, 3])
        assert driver.get("__n.a:") == 2
        session.finalize(host, response)
        assert session.has_pending
        assert not hasattr(session, "pending")
        assert driver.get("__n.a:") is None
        session.rollback(Mock())
        assert not session.has_pending
        assert driver.get("__n.a:") is None


def test_failed_prelude_must_roll_back_before_retry(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        session = BlockSession(driver)
        host = _host(driver)
        host.evidence.side_effect = lambda: driver.set("test.write", 1)
        host.checkpoints.side_effect = RuntimeError("interrupted service")
        with pytest.raises(RuntimeError, match="interrupted service"):
            session.begin(host)
        root = Mock()
        marker = Mock()
        with pytest.raises(RuntimeError, match="out of order"):
            session.commit(root, marker)
        marker.assert_not_called()
        session.rollback(root)
        assert driver.get("test.write") is None
        host.checkpoints.side_effect = None
        session.begin(host)
        session.rollback(root)


def test_unstaged_driver_commit_failure_preserves_pending_writes(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        session = BlockSession(driver)
        driver.set("test.write", 9)
        root = Mock()
        marker = Mock(side_effect=RuntimeError("cannot stage"))
        with pytest.raises(RuntimeError, match="cannot stage"):
            session.commit(root, marker)
        assert not session.has_pending
        assert driver.get("test.write") == 9
        assert driver.value_from_disk("test.write") is None
        root.commit.assert_not_called()
