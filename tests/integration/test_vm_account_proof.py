"""Contract proof verification uses the node-owned account registry."""

import pytest

from tests.integration.test_vm_hash_crypto_resources import execute

pytestmark = pytest.mark.optional_native


def test_account_proof_fails_closed_without_registry(tmp_path):
    result = execute(
        tmp_path, 'return crypto.verify_account("ab" * 32, payload, "00" * 3401)', "msg"
    )
    assert result.status_code == 0, result.result
    assert result.result is False


def test_account_proof_charges_before_decode(tmp_path):
    result = execute(
        tmp_path, 'return crypto.verify_account("ab" * 32, payload, "00")', "msg", budget=50_000
    )
    assert result.status_code == 1 and "Out of chi" in str(result.result)
    assert result.writes == {} and result.events == []


def test_account_proof_limits_utf8_message_bytes(tmp_path):
    result = execute(
        tmp_path, 'return crypto.verify_account("ab" * 32, payload, "00")', "é" * 32769
    )
    assert result.status_code == 1 and "account message resource limit" in str(result.result)
    assert result.writes == {} and result.events == []
