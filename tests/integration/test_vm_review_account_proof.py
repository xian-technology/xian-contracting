"""crypto.verify_account against a registered hybrid account (vm review 2026-12-21).

The contract proof is a hybrid signature by the record's active pair and epoch
over ``XIAN-CONTRACT-PROOF\\0\\x01 | owner | message``. Each case changes one
input a forger or replayer controls.
"""

import pytest

from contracting.storage.driver import Driver

pytestmark = pytest.mark.optional_native
pytest.importorskip("pqcrypto.sign.ml_dsa_65")

from xian_accounts import hybrid  # noqa: E402

DOMAIN = b"XIAN-CONTRACT-PROOF\0\x01"
SOURCE = (
    "@export\n"
    "def check(owner: str, msg: str, signature: str):\n"
    "    return crypto.verify_account(owner, msg, signature)\n"
)


def keypair(seed):
    from nacl.signing import SigningKey

    ed = SigningKey(bytes([seed]) * 32)
    pq_public, pq_secret = hybrid.backend().generate_keypair()
    return hybrid.PublicKeys(bytes(ed.verify_key), pq_public), ed.encode(), pq_secret


@pytest.fixture(scope="module")
def account():
    active, active_seed, active_pq = keypair(1)
    recovery, recovery_seed, recovery_pq = keypair(2)
    record = hybrid.AccountRecord(3, active, recovery)
    owner = "ab" * 32
    signers = {
        "active": (active, active_seed, active_pq),
        "recovery": (recovery, recovery_seed, recovery_pq),
    }
    return owner, record, signers


def proof(account, msg, *, owner=None, epoch=3, signer="active", role="transaction", domain=DOMAIN):
    record_owner, _, signers = account
    keys, seed, pq = signers[signer]
    payload = domain + bytes.fromhex(owner or record_owner) + msg.encode()
    return hybrid.sign(keys, epoch, payload, ed_seed=seed, pq_secret=pq, role=role).hex()


def call(tmp_path, account, owner, msg, signature, *, policy=True):
    from tests.vm_calls import execute_contract

    record_owner, record, _ = account
    with Driver(storage_home=tmp_path) as driver:
        driver.set_contract_from_source("con_proof", SOURCE, owner=None)
        if policy:
            driver.set("_accounts.policy", {"version": 2, "transition_chi": 4096})
        driver.set("_accounts.records:" + record_owner, record.to_dict())
        driver.commit()
        result = execute_contract(
            driver=driver,
            contract_name="con_proof",
            function_name="check",
            kwargs={"owner": owner, "msg": msg, "signature": signature},
            context={"caller": "bob", "signer": "bob", "this": "con_proof"},
            meter=True,
            chi_budget_raw=2_000_000,
        )
    assert result.status_code == 0, result.result
    return result.result


def test_a_proof_by_the_active_pair_verifies(tmp_path, account):
    owner = account[0]
    assert call(tmp_path, account, owner, "permit:1", proof(account, "permit:1")) is True


@pytest.mark.parametrize(
    "change",
    [
        "message",
        "owner",
        "epoch",
        "recovery",
        "authority",
        "no_domain",
        "uppercase",
        "policy",
    ],
)
def test_a_changed_input_does_not_verify(tmp_path, account, change):
    owner, msg = account[0], "permit:1"
    signature = proof(account, msg)
    if change == "message":
        msg = "permit:2"
    elif change == "owner":
        signature = proof(account, msg, owner="cd" * 32)
    elif change == "epoch":
        signature = proof(account, msg, epoch=2)
    elif change == "recovery":
        signature = proof(account, msg, signer="recovery")
    elif change == "authority":
        signature = proof(account, msg, role="authority")
    elif change == "no_domain":
        signature = proof(account, msg, domain=b"")
    elif change == "uppercase":
        signature = signature.upper()
    assert call(tmp_path, account, owner, msg, signature, policy=change != "policy") is False
