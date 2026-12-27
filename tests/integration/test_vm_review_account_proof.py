"""crypto.verify_account against a registered hybrid account (vm review 2026-12-21).

The contract proof is a hybrid signature by the record's active pair and epoch,
role ``contract_proof``, over ``u8 length | contract | owner | message`` where
the contract is the one calling ``crypto.verify_account`` (``ctx.this``). Each
case changes one input a forger or replayer controls.
"""

import pytest

from contracting.storage.driver import Driver

pytestmark = pytest.mark.optional_native
pytest.importorskip("pqcrypto.sign.ml_dsa_65")

from xian_accounts import hybrid  # noqa: E402

DRAFT_DOMAIN = b"XIAN-CONTRACT-PROOF\0\x01"
SOURCE = (
    "@export\n"
    "def check(owner: str, msg: str, signature: str):\n"
    "    return crypto.verify_account(owner, msg, signature)\n"
)
# Calls con_proof, so con_proof is the verifying contract.
OUTER = (
    "import con_proof\n"
    "@export\n"
    "def check(owner: str, msg: str, signature: str):\n"
    "    return con_proof.check(owner, msg, signature)\n"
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


def proof(
    account,
    msg,
    *,
    owner=None,
    epoch=3,
    signer="active",
    role="contract_proof",
    contract="con_proof",
    payload=None,
):
    record_owner, _, signers = account
    keys, seed, pq = signers[signer]
    if payload is None:
        payload = hybrid.contract_proof_payload(contract, owner or record_owner, msg)
    return hybrid.sign(keys, epoch, payload, ed_seed=seed, pq_secret=pq, role=role).hex()


STRICT = {"version": 2, "transition_chi": 4096}


def call(tmp_path, account, owner, msg, signature, *, policy=STRICT, entry="con_proof"):
    from tests.vm_calls import execute_contract

    record_owner, record, _ = account
    with Driver(storage_home=tmp_path) as driver:
        driver.set_contract_from_source("con_proof", SOURCE, owner=None)
        driver.set_contract_from_source("con_outer", OUTER, owner=None)
        if policy:
            driver.set("_accounts.policy", policy)
        driver.set("_accounts.records:" + record_owner, record.to_dict())
        driver.commit()
        result = execute_contract(
            driver=driver,
            contract_name=entry,
            function_name="check",
            kwargs={"owner": owner, "msg": msg, "signature": signature},
            context={"caller": "bob", "signer": "bob", "this": entry},
            meter=True,
            chi_budget_raw=2_000_000,
        )
    assert result.status_code == 0, result.result
    return result.result


@pytest.mark.parametrize(
    "policy",
    [STRICT, {**STRICT, "enrollment_open": True}, {**STRICT, "enrollment_open": False}],
)
def test_a_proof_by_the_active_pair_verifies(tmp_path, account, policy):
    signature = proof(account, "permit:1")
    assert call(tmp_path, account, account[0], "permit:1", signature, policy=policy) is True


@pytest.mark.parametrize(
    "change",
    [
        "message",
        "owner",
        "epoch",
        "recovery",
        "authority",
        "transaction",
        "other_contract",
        "draft",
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
    elif change == "transaction":
        signature = proof(account, msg, role="transaction")
    elif change == "other_contract":
        signature = proof(account, msg, contract="con_outer")
    elif change == "draft":
        draft = DRAFT_DOMAIN + bytes.fromhex(owner) + msg.encode()
        signature = proof(account, msg, role="transaction", payload=draft)
    elif change == "uppercase":
        signature = signature.upper()
    policy = None if change == "policy" else STRICT
    assert call(tmp_path, account, owner, msg, signature, policy=policy) is False


def test_the_verifying_contract_is_the_one_calling_verify_account(tmp_path, account):
    owner, msg = account[0], "permit:1"
    for contract, expected in [("con_proof", True), ("con_outer", False)]:
        signature = proof(account, msg, contract=contract)
        assert call(tmp_path, account, owner, msg, signature, entry="con_outer") is expected
