"""Shared vectors for the first transaction of an account (tests/fixtures/account_opening.json).

``payload`` is the exact signed JSON, ``wire`` the submitted bytes and
``tx_hash`` their SHA-256. The private payment names the byte that fills its
record, so the file stays small. The xian_accounts signer, the node and the
clients all read this file.

Run this file as a script to write fresh vectors (ML-DSA keys and signatures
are random).
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parents[1] / "fixtures" / "account_opening.json"
CHAIN = "xian-opening-vector"
PAY_MAGIC, PAY_BYTES = b"XMP1\x02", 97_241


def _hybrid():
    pytest.importorskip("pqcrypto.sign.ml_dsa_65")
    from xian_accounts import hybrid

    return hybrid


def _json(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _call(sender, contract, function, kwargs):
    return {
        "chain_id": CHAIN,
        "chi_supplied": 900,
        "contract": contract,
        "function": function,
        "kwargs": kwargs,
        "nonce": 0,
        "sender": sender,
    }


def generate():
    from nacl.signing import SigningKey

    hybrid = _hybrid()

    def pair(fill):
        ed = SigningKey(bytes([fill]) * 32)
        public, secret = hybrid.backend().generate_keypair()
        return hybrid.PublicKeys(bytes(ed.verify_key), public), bytes(ed), secret

    active, seed, secret = pair(11)
    recovery, _, _ = pair(12)
    record = hybrid.AccountRecord(0, active, recovery)
    address = hybrid.account_address(record)
    fill = 0x5A
    note = base64.b64encode(PAY_MAGIC + bytes([fill]) * (PAY_BYTES - 5)).decode()
    transfer = _call(
        address, "currency", "transfer", {"amount": {"__fixed__": "1.5"}, "to": "ab" * 32}
    )
    pay = _call(address, "con_native_shielded_pool", "pay", {"record": note})

    def case(call):
        payload = _json(call)
        frame = hybrid.sign(active, 0, payload, ed_seed=seed, pq_secret=secret, role="opening")
        wire = hybrid.opening_transaction(record, payload, frame)
        transcript = hybrid.signing_transcript(active, 0, payload, role="opening")
        return (
            payload,
            wire,
            {
                "signature": frame.hex(),
                "transcript_sha256": hashlib.sha256(transcript).hexdigest(),
                "tx_hash": hashlib.sha256(wire).hexdigest(),
                "wire_bytes": len(wire),
            },
        )

    payload, wire, first = case(transfer)
    _, _, payment = case(pay)
    return {
        "chain_id": CHAIN,
        "address": address,
        "record": record.to_dict(),
        "transfer": {"payload": payload.decode(), **first, "wire": wire.hex()},
        "pay": {"record_fill": fill, "call": {**pay, "kwargs": {"record": ""}}, **payment},
    }


def openings(vector):
    """The signed payload, the wire and the case, assembled from the text above alone."""
    keys = b"".join(
        bytes.fromhex(vector["record"][role][name])
        for role in ("active", "recovery")
        for name in ("ed25519", "ml_dsa_65")
    )
    transfer, pay = vector["transfer"], vector["pay"]
    note = PAY_MAGIC + bytes([pay["record_fill"]]) * (PAY_BYTES - 5)
    header = _json(pay["call"])
    signed = header.replace(b'"record":""', b'"record":"' + base64.b64encode(note) + b'"')
    for payload, body, case in [
        (transfer["payload"].encode(), transfer["payload"].encode(), transfer),
        (signed, note + header, pay),
    ]:
        yield payload, b"XIAN\x02" + bytes.fromhex(case["signature"]) + keys + body, case


def load():
    return json.loads(FIXTURE.read_text())


def test_the_signer_reads_and_writes_the_vectors():
    hybrid = _hybrid()
    vector = load()
    record = hybrid.AccountRecord.from_dict(vector["record"])
    assert hybrid.account_address(record) == vector["address"]
    cases = list(openings(vector))
    assert cases[0][1].hex() == vector["transfer"]["wire"]
    for payload, wire, case in cases:
        frame = bytes.fromhex(case["signature"])
        assert len(wire) == case["wire_bytes"]
        assert hashlib.sha256(wire).hexdigest() == case["tx_hash"]
        transcript = hybrid.signing_transcript(record.active, 0, payload, role="opening")
        assert hashlib.sha256(transcript).hexdigest() == case["transcript_sha256"]
        assert hybrid.opening_transaction(record, payload, frame) == wire
        assert hybrid.parse_opening(wire) == (record, frame, payload)
        assert hybrid.verify(record.active, 0, payload, frame, role="opening")
        for role in hybrid.ROLES - {"opening"}:
            assert not hybrid.verify(record.active, 0, payload, frame, role=role)


def test_the_node_reads_the_vectors():
    from xian_vm_core import charged_bytes, decode_account_candidate, verify_account_proof

    vector = load()
    keys = vector["record"]["active"]
    pair = [bytes.fromhex(keys[name]) for name in ("ed25519", "ml_dsa_65")]
    for payload, wire, case in openings(vector):
        frame = bytes.fromhex(case["signature"])
        document = decode_account_candidate(wire, CHAIN)
        assert _json(document["payload"]) == payload
        assert document["metadata"] == {
            "tx_format": "xian_account_v1",
            "auth": {"scheme": "xian_account_opening_v1", "signature": case["signature"]},
        }
        assert charged_bytes(wire) == len(wire) - 3968
        later = b"XIAN\x01" + frame + wire[5 + len(frame) + 3968 :]
        assert charged_bytes(later) == len(later) == charged_bytes(wire)
        assert verify_account_proof(*pair, 0, "opening", payload, frame)
        for role in ["transaction", "authority", "new_active", "contract_proof"]:
            assert not verify_account_proof(*pair, 0, role, payload, frame)
        with pytest.raises(ValueError, match="Wrong chain_id"):
            decode_account_candidate(wire, "other")
        # One changed key byte belongs to another address.
        for at in [len(frame) + 5, len(frame) + 5 + 3967]:
            foreign = wire[:at] + bytes([wire[at] ^ 1]) + wire[at + 1 :]
            with pytest.raises(ValueError, match="not the address of the carried account keys"):
                decode_account_candidate(foreign, CHAIN)


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(generate(), indent=1, ensure_ascii=False) + "\n")
