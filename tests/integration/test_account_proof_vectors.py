"""Shared hybrid account proof vectors (tests/fixtures/account_proofs.json).

The vectors pin the signed transcript and the frame checks of the hybrid
account protocol: the vm-core verifier (VM, native application and Python
node), the xian_accounts signer reference and the clients all read this file.
Each case names a signed frame, how the case changes it, the inputs the
verifier sees, the SHA-256 of the transcript for those inputs and the outcome.

Run this file as a script to write fresh vectors (ML-DSA signing is
randomized, so the frames change; the transcript hashes and outcomes do not).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parents[1] / "fixtures" / "account_proofs.json"
PAYLOAD = b'{"chain_id":"local","nonce":3}'
# A contract proof binds the verifying contract, the owner handle and the message.
CONTRACT = "con_proof"
OWNER = "ab" * 32
MESSAGE = "xian-permit-v3:é"
MAX_EPOCH = 2**64 - 1
CONTRACT_ROLE = "contract_proof"
DRAFT = b"XIAN-CONTRACT-PROOF\0\x01" + bytes.fromhex(OWNER) + MESSAGE.encode()
# A wallet approval signs one proposal digest in its own role.
PROPOSAL = "5A" * 32
APPROVAL_ROLE = "wallet_approval"
LEGACY_APPROVAL = b"XIAN-WALLET-APPROVAL\0v1" + bytes.fromhex(PROPOSAL)


def contract_payload(contract):
    from xian_accounts import hybrid

    return hybrid.contract_proof_payload(contract, OWNER, MESSAGE)


def approval_payload(proposal_id):
    from xian_accounts import hybrid

    return hybrid.wallet_approval_payload(proposal_id)


def _hybrid():
    pytest.importorskip("pqcrypto.sign.ml_dsa_65")
    from xian_accounts import hybrid

    return hybrid


def _frames(hybrid, keys, ed_seed, pq_secret):
    def sign(role, epoch, payload):
        return hybrid.sign(keys, epoch, payload, ed_seed=ed_seed, pq_secret=pq_secret, role=role)

    contract = contract_payload(CONTRACT)
    approval = approval_payload(PROPOSAL)
    return {
        "transaction": ("transaction", 7, PAYLOAD, sign("transaction", 7, PAYLOAD)),
        "authority": ("authority", 7, PAYLOAD, sign("authority", 7, PAYLOAD)),
        "new_active": ("new_active", 7, PAYLOAD, sign("new_active", 7, PAYLOAD)),
        "new_recovery": ("new_recovery", 7, PAYLOAD, sign("new_recovery", 7, PAYLOAD)),
        "max_epoch": ("transaction", MAX_EPOCH, PAYLOAD, sign("transaction", MAX_EPOCH, PAYLOAD)),
        "contract_proof": (CONTRACT_ROLE, 7, contract, sign(CONTRACT_ROLE, 7, contract)),
        # The same bytes signed as a transaction, and the revision 22 draft proof.
        "contract_payload_transaction": (
            "transaction",
            7,
            contract,
            sign("transaction", 7, contract),
        ),
        "draft_contract_proof": ("transaction", 7, DRAFT, sign("transaction", 7, DRAFT)),
        "wallet_approval": (APPROVAL_ROLE, 7, approval, sign(APPROVAL_ROLE, 7, approval)),
        # The same digest signed as a transaction, and the transaction-role approval
        # used before wallet approvals had their own role.
        "approval_payload_transaction": (
            "transaction",
            7,
            approval,
            sign("transaction", 7, approval),
        ),
        "legacy_wallet_approval": (
            "transaction",
            7,
            LEGACY_APPROVAL,
            sign("transaction", 7, LEGACY_APPROVAL),
        ),
    }


def _cases(hybrid):
    header = hybrid.HEADER_BYTES
    contract = contract_payload(CONTRACT)
    other_contract = contract_payload("con_other")
    cases = [
        {"name": name, "frame": name, "role": role, "epoch": epoch, "payload": payload}
        for name, (role, epoch, payload) in {
            "transaction": ("transaction", 7, PAYLOAD),
            "authority": ("authority", 7, PAYLOAD),
            "new_active": ("new_active", 7, PAYLOAD),
            "new_recovery": ("new_recovery", 7, PAYLOAD),
            "max_epoch": ("transaction", MAX_EPOCH, PAYLOAD),
            "contract_proof": (CONTRACT_ROLE, 7, contract),
            "wallet_approval": (APPROVAL_ROLE, 7, approval_payload(PROPOSAL)),
        }.items()
    ]
    cases[-2]["contract"] = CONTRACT
    cases[-1]["proposal_id"] = PROPOSAL
    tx = {"frame": "transaction", "role": "transaction", "epoch": 7, "payload": PAYLOAD}
    cases += [
        dict(tx, name="transaction as authority", role="authority"),
        dict(tx, name="transaction as new_active", role="new_active"),
        dict(tx, name="authority as transaction", frame="authority"),
        dict(tx, name="transaction as contract_proof", role=CONTRACT_ROLE),
        dict(tx, name="transaction as wallet_approval", role=APPROVAL_ROLE),
        dict(tx, name="next epoch", epoch=8),
        dict(tx, name="previous epoch", epoch=6),
        dict(tx, name="changed payload", payload=PAYLOAD + b" "),
        dict(tx, name="frame tag byte", flip=0),
        dict(tx, name="frame epoch byte", flip=header - 1),
        dict(tx, name="ed25519 signature byte", flip=header),
        dict(tx, name="ml_dsa_65 signature byte", flip=header + 64),
        dict(tx, name="last signature byte", flip=-1),
        dict(tx, name="truncated frame", truncate=1),
        dict(tx, name="extended frame", extend=1),
        dict(tx, name="max epoch frame at epoch zero", frame="max_epoch", epoch=0),
    ]
    proof = {
        "frame": "contract_proof",
        "role": CONTRACT_ROLE,
        "epoch": 7,
        "payload": contract,
        "contract": CONTRACT,
    }
    cases += [
        dict(
            proof,
            name="contract proof for another contract",
            payload=other_contract,
            contract="con_other",
        ),
        dict(proof, name="contract proof as transaction", role="transaction"),
        dict(proof, name="contract proof at the next epoch", epoch=8),
        dict(
            proof,
            name="transaction signature over the contract payload",
            frame="contract_payload_transaction",
        ),
        dict(proof, name="draft transaction-role contract proof", frame="draft_contract_proof"),
        dict(
            proof,
            name="draft proof as the transaction it was signed as",
            frame="draft_contract_proof",
            role="transaction",
            payload=DRAFT,
        ),
        dict(proof, name="contract proof ml_dsa_65 byte", flip=header + 64),
        dict(proof, name="contract proof as wallet_approval", role=APPROVAL_ROLE),
    ]
    other = "A5" * 32
    approval = {
        "frame": "wallet_approval",
        "role": APPROVAL_ROLE,
        "epoch": 7,
        "payload": approval_payload(PROPOSAL),
        "proposal_id": PROPOSAL,
    }
    cases += [
        dict(
            approval,
            name="wallet approval for another proposal",
            payload=approval_payload(other),
            proposal_id=other,
        ),
        dict(approval, name="wallet approval as transaction", role="transaction"),
        dict(approval, name="wallet approval as contract_proof", role=CONTRACT_ROLE),
        dict(approval, name="wallet approval at the next epoch", epoch=8),
        dict(
            approval,
            name="transaction signature over the approval digest",
            frame="approval_payload_transaction",
        ),
        dict(approval, name="legacy transaction-role approval", frame="legacy_wallet_approval"),
        dict(approval, name="wallet approval ml_dsa_65 byte", flip=header + 64),
    ]
    return cases


def _frame(frames, case):
    frame = bytearray(frames[case["frame"]])
    if "flip" in case:
        frame[case["flip"]] ^= 0x01
    if "truncate" in case:
        del frame[-case["truncate"] :]
    if "extend" in case:
        frame += bytes(case["extend"])
    return bytes(frame)


def _reference(hybrid, keys, case, frame) -> bool:
    return hybrid.verify(keys, case["epoch"], case["payload"], frame, role=case["role"])


def generate():
    from nacl.signing import SigningKey

    hybrid = _hybrid()
    ed = SigningKey(bytes([7]) * 32)
    pq_public, pq_secret = hybrid.backend().generate_keypair()
    keys = hybrid.PublicKeys(bytes(ed.verify_key), pq_public)
    signed = _frames(hybrid, keys, bytes(ed), pq_secret)
    frames = {name: frame for name, (_, _, _, frame) in signed.items()}
    cases = []
    for case in _cases(hybrid):
        frame = _frame(frames, case)
        transcript = hybrid.signing_transcript(
            keys, case["epoch"], case["payload"], role=case["role"]
        )
        cases.append(
            {
                **{k: v for k, v in case.items() if k not in {"epoch", "payload"}},
                "epoch": str(case["epoch"]),
                "payload": case["payload"].hex(),
                "transcript_sha256": hashlib.sha256(transcript).hexdigest(),
                "valid": _reference(hybrid, keys, case, frame),
            }
        )
    return {
        "contract_proof": {"contract": CONTRACT, "owner": OWNER, "message": MESSAGE},
        "wallet_approval": {"proposal_id": PROPOSAL},
        "keys": keys.to_dict(),
        "frames": {name: frame.hex() for name, frame in frames.items()},
        "cases": cases,
    }


def load():
    return json.loads(FIXTURE.read_text())


def decoded(vectors):
    """Yield (case, epoch, payload, frame) with the case's change applied."""
    frames = {name: bytes.fromhex(frame) for name, frame in vectors["frames"].items()}
    for case in vectors["cases"]:
        yield case, int(case["epoch"]), bytes.fromhex(case["payload"]), _frame(frames, case)


def test_reference_signer_agrees_with_every_vector():
    hybrid = _hybrid()
    vectors = load()
    keys = hybrid.PublicKeys.from_dict(vectors["keys"])
    assert any(case["valid"] for case in vectors["cases"])
    assert not all(case["valid"] for case in vectors["cases"])
    for case, epoch, payload, frame in decoded(vectors):
        transcript = hybrid.signing_transcript(keys, epoch, payload, role=case["role"])
        assert hashlib.sha256(transcript).hexdigest() == case["transcript_sha256"], case["name"]
        assert hybrid.verify(keys, epoch, payload, frame, role=case["role"]) is case["valid"], case[
            "name"
        ]


def test_node_verifier_agrees_with_every_vector():
    from xian_vm_core import verify_account_proof

    vectors = load()
    ed, pq = (bytes.fromhex(vectors["keys"][name]) for name in ("ed25519", "ml_dsa_65"))
    for case, epoch, payload, frame in decoded(vectors):
        verified = verify_account_proof(ed, pq, epoch, case["role"], payload, frame)
        assert verified is case["valid"], case["name"]


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(generate(), indent=1, ensure_ascii=False) + "\n")
