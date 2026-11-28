import json
from pathlib import Path

import pytest
from xian_zk import ShieldedWallet, asset_id_for_contract
from xian_zk.pq_note_delivery import PQNoteRecipient, PQNoteViewingKey

FIXTURES = Path(__file__).parent / "fixtures/note_delivery"
NOTE = json.loads((FIXTURES / "message.json").read_text())
VECTOR = json.loads((FIXTURES / "vector.json").read_text())
CONTEXT = {k: NOTE[k] for k in ("chain_id", "asset_id", "commitment", "output_index")}


def test_go_vector_both_viewers():
    for seed, public in zip(VECTOR["seeds"], VECTOR["public_keys"], strict=True):
        view = PQNoteViewingKey.from_seed(bytes.fromhex(seed))
        assert view.public_key.hex() == public
        assert view.open(VECTOR["payload"], **CONTEXT).to_json() == NOTE["plaintext"]


def test_damage_or_replay_fails_closed():
    view = PQNoteViewingKey.from_seed(bytes.fromhex(VECTOR["seeds"][0]))
    for offset in (0, 3, 4, 5, 17, 17 + 1088, 17 + 1136 + 1090, -1):
        packet = bytearray.fromhex(VECTOR["payload"][2:])
        packet[offset] ^= 1
        with pytest.raises(ValueError):
            view.open("0x" + packet.hex(), **CONTEXT)
    for name, value in (
        ("asset_id", CONTEXT["commitment"]),
        ("chain_id", "elsewhere"),
        ("output_index", 0),
        ("commitment", CONTEXT["asset_id"]),
    ):
        with pytest.raises(ValueError):
            view.open(VECTOR["payload"], **{**CONTEXT, name: value})
    for bad in ("0x7b7d", VECTOR["payload"].upper(), VECTOR["payload"][:-2], "0x" + "04" * 8192):
        with pytest.raises(ValueError):
            view.open(bad, **CONTEXT)


def test_wallet_paths_keep_pq_delivery_after_restore():
    asset = asset_id_for_contract("con_pq_wallet")
    sender = ShieldedWallet.generate_pq(asset_id=asset, chain_id="alpha")
    receiver = ShieldedWallet.generate_pq(asset_id=asset, chain_id="alpha")
    recipient = PQNoteRecipient.decode(receiver.recipient.encode())
    deposit = sender.build_deposit(amount=10, output_amounts=[4, 6])

    def records(plan):
        return [
            dict(index=i, output_index=i, commitment=o.commitment(asset), payload=p)
            for i, (o, p) in enumerate(zip(plan.request.outputs, plan.output_payloads, strict=True))
        ]

    assert len(sender.sync_records(records(deposit)).discovered_notes) == 2
    restored = ShieldedWallet.from_json(sender.to_json())
    transfer = restored.build_transfer(recipient=recipient, amount=3)
    assert len(transfer.output_payloads) == 2
    assert all(p.startswith("0x584e4403") for p in transfer.output_payloads)
    restored_receiver = ShieldedWallet.from_seed_json(receiver.export_seed_json())
    assert restored_receiver.recipient == recipient
    assert len(restored_receiver.sync_records(records(transfer)).discovered_notes) == 1
    assert len(restored.candidate_records(records(transfer))) == 1
    legacy = ShieldedWallet.generate(asset)
    with pytest.raises((TypeError, ValueError)):
        restored.build_transfer(recipient=legacy.recipient, amount=3)
    wrong_mode = legacy.build_deposit(amount=1)
    assert restored_receiver.candidate_records(records(wrong_mode)) == []
    corrupted = json.loads(receiver.export_seed_json())
    corrupted["delivery_version"] = 2
    with pytest.raises(ValueError):
        ShieldedWallet.from_seed_json(json.dumps(corrupted))


def test_nist_fips203_keygen_acvp_tc26():
    # usnistgov/ACVP-Server 975de31e, ML-KEM-keyGen-FIPS203/internalProjection.json, group 2.
    import hashlib

    d = bytes.fromhex("e582b7d75e6c80b05ae392a1fc9f7153b12390fd99930368cc67a768baebc8a0")
    z = bytes.fromhex("1cdacb8740c0b87c4a379575f187b367cbfa3b300bf591b109f79816e9cbe8f0")
    view = PQNoteViewingKey.from_seed(d + z)
    assert (
        hashlib.sha256(view.public_key).hexdigest()
        == "4158f6afb5e516c99f1da07da8c651348422b17c1f4e9a08ad73fb1f91249b3e"
    )


def test_exact_size_limit_recipient_and_change_scan():
    from xian_zk import ShieldedOutput
    from xian_zk.pq_note_delivery import seal_note

    view = PQNoteViewingKey.from_seed(bytes.fromhex(VECTOR["seeds"][0]))
    auditor = PQNoteViewingKey.from_seed(bytes.fromhex(VECTOR["seeds"][1]))
    other = PQNoteViewingKey.generate()
    msg = view.open(VECTOR["payload"], **CONTEXT)
    output = msg.to_output()
    recipient = PQNoteRecipient(msg.owner_public, view.public_key)
    ctx = dict(chain_id=CONTEXT["chain_id"], asset_id=msg.asset_id, output_index=1)
    base = seal_note(
        output, recipient, **ctx, viewers=[auditor.public_key, other.public_key], memo=""
    )
    memo = "x" * (4096 - (len(base) - 2) // 2)
    full = seal_note(
        output, recipient, **ctx, viewers=[auditor.public_key, other.public_key], memo=memo
    )
    assert len(full) == 8194
    for v in (view, auditor, other):
        assert v.open(full, commitment=msg.commitment, **ctx).memo == memo
    with pytest.raises(ValueError, match="limit"):
        seal_note(
            output,
            recipient,
            **ctx,
            viewers=[auditor.public_key, other.public_key],
            memo=memo + "x",
        )
    for viewers in (
        [auditor.public_key] * 3,
        [view.public_key],
        [auditor.public_key] * 2,
        [b"a" * 32],
    ):
        with pytest.raises(ValueError):
            seal_note(output, recipient, **ctx, viewers=viewers)
    for descriptor in (
        "",
        recipient.encode().upper(),
        recipient.encode() + "00",
        "xian-note3:" + "ff" * 32 + view.public_key.hex(),
    ):
        with pytest.raises(ValueError):
            PQNoteRecipient.decode(descriptor)
    mismatched = ShieldedOutput.for_owner_secret("0x" + "01" * 32, 10, msg.rho, msg.blind)
    with pytest.raises(ValueError):
        seal_note(mismatched, recipient, **ctx)
    truncated = bytes.fromhex(VECTOR["payload"][2:])[: 17 + 1136]
    with pytest.raises(ValueError):
        auditor.open("0x" + truncated.hex(), **CONTEXT)


def test_pq_backup_and_full_transaction_scanner_require_complete_context():
    from xian_zk import note_records_from_transactions

    wallet = ShieldedWallet.generate_pq(asset_id=CONTEXT["asset_id"], chain_id="testing")
    deposit = wallet.build_deposit(amount=5, output_amounts=[1, 4])
    cm = [out.commitment(wallet.asset_id) for out in deposit.request.outputs]
    tx = {
        "success": True,
        "payload": {
            "contract": "pool",
            "function": "deposit",
            "kwargs": {"output_payloads": deposit.output_payloads, "output_commitments": cm},
        },
    }
    records = note_records_from_transactions([tx])
    assert [r.output_index for r in records] == [0, 1]
    assert len(wallet.sync_transactions([tx]).discovered_notes) == 2
    withdrawing = wallet.build_withdraw(amount=3, recipient="ab" * 32)
    assert len(withdrawing.output_payloads) == 1
    assert withdrawing.output_payloads[0].startswith("0x584e4403")
    missing = ShieldedWallet.from_seed_json(wallet.export_seed_json())
    with pytest.raises(ValueError, match="output index"):
        missing.sync_records([dict(index=0, commitment=cm[0], payload=deposit.output_payloads[0])])
    assert missing.last_scanned_index == 0
    seed = json.loads(wallet.export_seed_json())
    for patch in (
        {"delivery_version": True},
        {"viewing_private_key": "01" * 32},
        {"ml_kem_768_seed": "00"},
        {"chain_id": ""},
        {"owner_secret": "0x" + "00" * 32},
    ):
        with pytest.raises(ValueError):
            ShieldedWallet.from_seed_json(json.dumps({**seed, **patch}))


def test_authenticated_malformed_note_is_rejected_even_for_a_viewer():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    v = PQNoteViewingKey.from_seed(bytes.fromhex(VECTOR["seeds"][1]))
    raw = bytes.fromhex(VECTOR["payload"][2:])
    prefix = raw[: 17 + 2 * 1136]
    chain = NOTE["chain_id"].encode()
    ctx = (
        b"XIAN-NOTE-DELIVERY\0"
        + raw[:5]
        + bytes([len(chain)])
        + chain
        + bytes.fromhex(NOTE["asset_id"][2:])
        + bytes.fromhex(NOTE["commitment"][2:])
        + bytes([NOTE["output_index"]])
    )
    original = json.loads(NOTE["plaintext"])
    mutations = (
        {"amount": True},
        {"amount": 0},
        {"amount": 138},
        {"memo": 2},
        {"version": 3},
        {"rho": "0x" + "ff" * 32},
        {"asset_id": NOTE["commitment"]},
        {"commitment": NOTE["asset_id"]},
        {"alien": 1},
    )
    plaintexts = [json.dumps({**original, **m}, sort_keys=True).encode() for m in mutations]
    plaintexts.extend([b"{}", b"\xff", (NOTE["plaintext"] + "\n").encode()])
    for bad in plaintexts:
        # Independent Go fixture uses a publicly specified DEK strictly for this vector.
        body = AESGCM(bytes([0xBD]) * 32).encrypt(raw[5:17], bad, ctx + prefix[5:])
        with pytest.raises(ValueError):
            v.open("0x" + (prefix + body).hex(), **CONTEXT)


def test_legacy_only_accessors_and_invalid_boundaries_fail_closed():
    from xian_zk.pq_note_delivery import seal_note

    wallet = ShieldedWallet.generate_pq(asset_id=NOTE["asset_id"], chain_id="local")
    assert wallet.viewing_public_key == wallet.viewer == wallet.recipient.viewing_public_key
    with pytest.raises(ValueError, match="viewing seed"):
        _ = wallet.viewing_private_key
    with pytest.raises(ValueError, match="full output"):
        _ = wallet.indexed_sync_hint
    k = PQNoteViewingKey.from_seed(bytes.fromhex(VECTOR["seeds"][0]))
    for bad in (
        {"asset_id": "ab" * 32},
        {"chain_id": 1},
        {"output_index": True},
        {"output_index": 4},
    ):
        with pytest.raises(ValueError):
            k.open(VECTOR["payload"], **{**CONTEXT, **bad})
    for p in ("0x584e4403", "0x584e440300", "0x584e440304"):
        with pytest.raises(ValueError):
            k.open(p, **CONTEXT)
    output = k.open(VECTOR["payload"], **CONTEXT).to_output()
    with pytest.raises(ValueError, match="memo"):
        seal_note(
            output,
            PQNoteRecipient(output.owner_public, k.public_key),
            chain_id="local",
            asset_id=NOTE["asset_id"],
            output_index=0,
            memo=True,
        )


@pytest.mark.parametrize("kind", ["relay", "command"])
def test_relay_and_command_use_wallet_chain_and_protect_change(kind):
    from xian_zk import ShieldedCommandWallet, ShieldedRelayTransferWallet

    cls = ShieldedRelayTransferWallet if kind == "relay" else ShieldedCommandWallet
    wallet = cls.generate_pq(asset_id=NOTE["asset_id"], chain_id="local")
    deposit = wallet.build_deposit(amount=16)
    output = deposit.request.outputs[0]
    wallet.sync_records(
        [
            dict(
                index=0,
                output_index=0,
                commitment=output.commitment(wallet.asset_id),
                payload=deposit.output_payloads[0],
            )
        ]
    )
    kwargs = dict(relayer="aa" * 32, fee=1)
    if kind == "relay":
        build = wallet.build_relay_transfer
        kwargs.update(recipient=wallet.recipient, amount=2)
    else:
        build = wallet.build_command
        kwargs.update(target_contract="con_target", public_amount=2, payload={})
    with pytest.raises(ValueError, match="chain"):
        build(chain_id="incorrect", **kwargs)
    plan = build(chain_id="local", **kwargs)
    for i, (out, packet) in enumerate(zip(plan.request.outputs, plan.output_payloads, strict=True)):
        assert (
            wallet.key_bundle.viewing_key.open(
                packet,
                chain_id="local",
                asset_id=wallet.asset_id,
                commitment=out.commitment(wallet.asset_id),
                output_index=i,
            ).amount
            == out.amount
        )


def test_historical_seed_with_external_chain_annotation():
    w = ShieldedWallet.generate(NOTE["asset_id"])
    seed = {**json.loads(w.export_seed_json()), "chain_id": "archive"}
    assert ShieldedWallet.from_seed_json(json.dumps(seed)).recipient == w.recipient
