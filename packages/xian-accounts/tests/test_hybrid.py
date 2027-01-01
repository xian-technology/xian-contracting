"""Production framing and key validation; no real account secrets are used."""

import pytest
from nacl.signing import SigningKey
from xian_accounts import hybrid

pytest.importorskip("pqcrypto")


@pytest.fixture
def material():
    ed = SigningKey.generate()
    public, secret = hybrid.backend().generate_keypair()
    return hybrid.PublicKeys(bytes(ed.verify_key), public), bytes(ed), secret


@pytest.mark.parametrize("role", sorted(hybrid.ROLES))
def test_framing_and_both_signatures(material, role):
    keys, seed, secret = material
    payload = b'{"chain_id":"local","nonce":7,"sender":"test"}'
    epoch = 2**63 + 9
    # Independently assemble the bytes; signing and verification cannot mask
    # framing mistakes by sharing the same transcript function.
    expected = (
        b"XIAN-ACCOUNT-TX\0"
        + bytes([1, 1, len(role)])
        + role.encode()
        + epoch.to_bytes(8, "big")
        + keys.ed25519
        + keys.ml_dsa_65
        + len(payload).to_bytes(4, "big")
        + payload
    )
    assert hybrid.signing_transcript(keys, epoch, payload, role=role) == expected
    signature = hybrid.sign(keys, epoch, payload, ed_seed=seed, pq_secret=secret, role=role)
    assert hybrid.verify(keys, epoch, payload, signature, role=role)
    assert not hybrid.verify(keys, epoch - 1, payload, signature, role=role)
    assert not hybrid.verify(keys, epoch, payload + b" ", signature, role=role)
    for offset in [0, hybrid.HEADER_BYTES, hybrid.HEADER_BYTES + 64, len(signature) - 1]:
        damaged = bytearray(signature)
        damaged[offset] ^= 1
        assert not hybrid.verify(keys, epoch, payload, bytes(damaged), role=role)
    for other in hybrid.ROLES - {role}:
        assert not hybrid.verify(keys, epoch, payload, signature, role=other)
    assert not hybrid.verify(keys, epoch, payload, signature[:-1], role=role)
    assert not hybrid.verify(keys, epoch, payload, signature + b"\0", role=role)


@pytest.mark.parametrize(
    "ed", [bytes(32), b"\x01" + bytes(31), bytes.fromhex("ed" + "ff" * 30 + "7f")]
)
def test_rejects_noncanonical_or_small_order_ed_keys(material, ed):
    with pytest.raises(ValueError):
        hybrid.PublicKeys(ed, material[0].ml_dsa_65)


@pytest.mark.parametrize("epoch", [True, -1, 2**64, "0"])
def test_rejects_invalid_epoch(material, epoch):
    keys = material[0]
    with pytest.raises(ValueError):
        hybrid.AccountRecord(epoch, keys, keys)


def test_record_roundtrip_and_role_separation(material):
    keys, _, _ = material
    ed = SigningKey.generate()
    public, _ = hybrid.backend().generate_keypair()
    recovery = hybrid.PublicKeys(bytes(ed.verify_key), public)
    record = hybrid.AccountRecord(2**64 - 1, keys, recovery)
    assert hybrid.AccountRecord.from_dict(record.to_dict()) == record
    for same in [
        keys,
        hybrid.PublicKeys(keys.ed25519, public),
        hybrid.PublicKeys(bytes(ed.verify_key), keys.ml_dsa_65),
    ]:
        with pytest.raises(ValueError):
            hybrid.AccountRecord(0, keys, same)


def test_payload_limits_and_enrollment_domain(material):
    keys = material[0]
    for value in [b"", b"x" * (hybrid.MAX_PAYLOAD_BYTES + 1), "not bytes"]:
        with pytest.raises(ValueError):
            hybrid.signing_transcript(keys, 0, value, role="transaction")
    payload = b"x" * hybrid.MAX_PAYLOAD_BYTES
    assert (
        hybrid.enrollment_transcript(payload)
        == b"XIAN-ACCOUNT-ENROLL\0\x01\x01" + len(payload).to_bytes(4, "big") + payload
    )


@pytest.mark.parametrize("value", ["AA", " 00", "00 ", "0x00", "gg", "", None])
def test_strict_hex(value):
    with pytest.raises(ValueError):
        hybrid.hex_bytes(value, 1)


def test_initial_account_address_vector():
    from hashlib import sha3_256

    first = bytes(SigningKey(bytes([1]) * 32).verify_key)
    second = bytes(SigningKey(bytes([2]) * 32).verify_key)
    record = hybrid.AccountRecord(
        0,
        hybrid.PublicKeys(first, bytes([3]) * 1952),
        hybrid.PublicKeys(second, bytes([4]) * 1952),
    )
    digest = sha3_256(
        b"XIAN_ACCOUNT_ADDRESS_V1\0" + first + bytes([3]) * 1952 + second + bytes([4]) * 1952
    )
    assert hybrid.account_address(record) == digest.hexdigest()
    assert digest.hexdigest() == "a57b9aef6491b741f6850d4e7c0f8cdc01a3f63169d5bcfd854fbd8b97dcc257"
    with pytest.raises(ValueError):
        hybrid.account_address(hybrid.AccountRecord(1, record.active, record.recovery))


def test_compact_spend_keeps_the_signed_bytes(material):
    keys, seed, secret = material
    message = b'{"chain_id":"local"}'
    signature = hybrid.sign(keys, 0, message, ed_seed=seed, pq_secret=secret)
    assert hybrid.compact_transaction(message, signature) == b"XIAN\x01" + signature + message
    for malformed in [signature[:-1], b"?" + signature[1:], signature + b"x"]:
        with pytest.raises(ValueError):
            hybrid.compact_transaction(message, malformed)
    for invalid in [b"", bytes(hybrid.MAX_PAYLOAD_BYTES + 1)]:
        with pytest.raises(ValueError):
            hybrid.compact_transaction(invalid, signature)


def test_consensus_backend_receives_both_components_after_framing(material):
    keys, seed, secret = material
    msg = b'{"chain_id":"local"}'
    sig = hybrid.sign(keys, 3, msg, ed_seed=seed, pq_secret=secret, role="new_active")
    seen = []

    def backend(ed, pq, transcript, proofs):
        seen.append((ed, pq, transcript, proofs))
        return False

    assert not hybrid.verify(keys, 4, msg, sig, role="new_active", verifier=backend)
    assert not seen
    assert not hybrid.verify(keys, 3, msg, sig, role="new_active", verifier=backend)
    assert seen == [
        (
            keys.ed25519,
            keys.ml_dsa_65,
            hybrid.signing_transcript(keys, 3, msg, role="new_active"),
            sig[hybrid.HEADER_BYTES :],
        )
    ]


@pytest.mark.parametrize(
    "operation,tag,size", [("deposit", 1, 20281), ("pay", 2, 97241), ("withdraw", 3, 97742)]
)
def test_native_payment_round_trip_with_binary_record(operation, tag, size):
    import base64

    record = b"XMP1" + bytes([tag]) + bytes(size - 5)
    header = (
        b'{"contract":"con_native_shielded_pool","function":"%s","kwargs":{"record":""}}'
        % operation.encode()
    )
    message = header.replace(b'""', b'"' + base64.b64encode(record) + b'"')
    signature = hybrid.FRAME_TAG.ljust(hybrid.AUTH_BYTES, b"\0")
    wire = hybrid.compact_transaction(message, signature)
    assert wire == hybrid.COMPACT_TAG + signature + record + header
    assert hybrid.signed_payload(record + header) == message
    for bad in (record[:-1] + header, record + header.replace(b'""', b'"x"'), message):
        with pytest.raises(ValueError):
            hybrid.signed_payload(bad)


def test_pay_codec_rejects_noncanonical_records_and_preserves_other_calls():
    import base64
    import json

    def payload(record, contract="con_native_shielded_pool", operation="pay"):
        call = {"contract": contract, "function": operation, "kwargs": {"record": record}}
        return json.dumps(call, separators=(",", ":"), sort_keys=True).encode()

    for other in (payload("x", operation="other"), payload("con_native_shielded_pool", "other")):
        assert hybrid.compact_body(other) == hybrid.signed_payload(other) == other

    record = b"XMP1\x02" + bytes(97236)
    text = base64.b64encode(record).decode()
    for bad in (None, "AAAA", base64.b64encode(bytes(97241)).decode(), text[:-3] + "B=="):
        with pytest.raises(ValueError):
            hybrid.compact_body(payload(bad))
    for header in (payload("", operation="deposit"), payload("", "other"), payload("") + b" "):
        with pytest.raises(ValueError):
            hybrid.signed_payload(record + header)


def test_pay_codec_preserves_canonical_utf8_and_rejects_bad_headers():
    import base64
    import binascii

    record = b"XMP1\x02" + bytes(97236)
    header = '{"chain_id":"α","contract":"con_native_shielded_pool","function":"pay","kwargs":{"record":""}}'.encode()
    message = header.replace(b'""', b'"' + base64.b64encode(record) + b'"')
    assert hybrid.compact_body(message) == record + header
    assert hybrid.signed_payload(record + header) == message
    with pytest.raises(ValueError, match="header"):
        hybrid.signed_payload(record + header.replace(b'"contract"', b'"z":0,"contract"'))
    with pytest.raises(ValueError, match="invalid private payment record"):
        hybrid.compact_body(message.replace(b"WE1QMQ", b"WE1QMR"))
    with pytest.raises(binascii.Error):
        hybrid.compact_body(message.replace(b"WE1QMQ", b"WE1QMQ!"))
    with pytest.raises(ValueError, match="noncanonical private payment"):
        hybrid.compact_body(message.replace(b'":', b'": ', 1))


def test_contract_proof_payload_binds_the_verifying_contract():
    owner = "ab" * 32
    assert (
        hybrid.contract_proof_payload("con_token", owner, "permit:é")
        == b"\x09con_token" + bytes.fromhex(owner) + "permit:é".encode()
    )
    first = hybrid.contract_proof_payload("con_a", owner, "m")
    assert first != hybrid.contract_proof_payload("con_b", owner, "m")
    # Without the length prefix both would read "con_" + "a" * 33 + "m".
    letters = "61" * 32
    joined = hybrid.contract_proof_payload("con_a", letters, "m")
    split = hybrid.contract_proof_payload("con_", letters, "am")
    assert joined[1:] == split[1:] and joined != split
    for contract in ["a", "x" * 255]:
        assert hybrid.contract_proof_payload(contract, owner, "")[0] == len(contract)
    for contract in ["", "x" * 256, None]:
        with pytest.raises(ValueError, match="invalid contract name"):
            hybrid.contract_proof_payload(contract, owner, "m")
    with pytest.raises(ValueError):
        hybrid.contract_proof_payload("con_a", owner.upper(), "m")


def test_wallet_approvals_are_their_own_role(material):
    keys, seed, secret = material
    digest = "AB" * 32
    payload = hybrid.wallet_approval_payload(digest)
    assert payload == bytes.fromhex(digest)

    def signed(role):
        return hybrid.sign(keys, 3, payload, ed_seed=seed, pq_secret=secret, role=role)

    approval = signed("wallet_approval")
    assert hybrid.verify(keys, 3, payload, approval, role="wallet_approval")
    assert not hybrid.verify(keys, 3, payload, approval, role="transaction")
    assert not hybrid.verify(keys, 3, payload, signed("transaction"), role="wallet_approval")
    for proposal_id in ["ab" * 32, "AB" * 31, "AB" * 33, "XY" * 32, b"\xab" * 32, None]:
        with pytest.raises(ValueError, match="proposal ID"):
            hybrid.wallet_approval_payload(proposal_id)


def account(material):
    """The keys of a new account, with the secrets of its active pair."""
    keys, seed, secret = material
    ed = SigningKey.generate()
    public, _ = hybrid.backend().generate_keypair()
    recovery = hybrid.PublicKeys(bytes(ed.verify_key), public)
    record = hybrid.AccountRecord(0, keys, recovery)
    return record, hybrid.account_address(record), seed, secret


def test_an_opening_carries_the_keys_its_sender_address_commits_to(material):
    record, address, seed, secret = account(material)
    payload = b'{"chain_id":"local","nonce":0,"sender":"%s"}' % address.encode()
    signature = hybrid.sign(
        record.active, 0, payload, ed_seed=seed, pq_secret=secret, role="opening"
    )
    raw = hybrid.opening_transaction(record, payload, signature)
    keys = b"".join(
        [
            record.active.ed25519,
            record.active.ml_dsa_65,
            record.recovery.ed25519,
            record.recovery.ml_dsa_65,
        ]
    )
    assert len(keys) == hybrid.OPENING_KEY_BYTES == 3968
    assert raw == b"XIAN\x02" + signature + keys + payload
    assert hybrid.parse_opening(raw) == (record, signature, payload)
    # One signature belongs to one wire form.
    assert not hybrid.verify(record.active, 0, payload, signature)
    ordinary = hybrid.sign(record.active, 0, payload, ed_seed=seed, pq_secret=secret)
    assert not hybrid.verify(record.active, 0, payload, ordinary, role="opening")


def test_an_opening_for_another_address_or_epoch_does_not_exist(material):
    record, address, seed, secret = account(material)
    payload = b'{"nonce":0,"sender":"%s"}' % address.encode()
    frame = hybrid.sign(record.active, 0, payload, ed_seed=seed, pq_secret=secret, role="opening")
    raw = hybrid.opening_transaction(record, payload, frame)
    later = hybrid.sign(record.active, 1, payload, ed_seed=seed, pq_secret=secret, role="opening")
    swapped = hybrid.AccountRecord(0, record.recovery, record.active)
    for bad_record, bad_payload, bad_frame in [
        (swapped, payload, frame),
        (hybrid.AccountRecord(1, record.active, record.recovery), payload, frame),
        (record, payload.replace(address[:4].encode(), b"zzzz"), frame),
        (record, b'{"nonce":0}', frame),
        (record, b"[]", frame),
        (record, payload, frame[:-1]),
        (record, payload, later),
    ]:
        with pytest.raises(ValueError):
            hybrid.opening_transaction(bad_record, bad_payload, bad_frame)
    end = len(hybrid.OPENING_TAG) + hybrid.AUTH_BYTES
    for bad in [
        b"XIAN\x01" + raw[5:],
        raw[: end + hybrid.OPENING_KEY_BYTES],
        raw[:100],
        raw[:5] + later + raw[end:],
        raw[:end] + raw[end + 1984 : end + 3968] + raw[end : end + 1984] + raw[end + 3968 :],
        raw[:end] + bytes(32) + raw[end + 32 :],
        raw.decode("latin1"),
    ]:
        with pytest.raises(ValueError):
            hybrid.parse_opening(bad)


def test_an_opening_of_a_native_payment_keeps_the_binary_record(material):
    import base64

    record, address, *_ = account(material)
    note = b"XMP1\x02" + bytes(97236)
    header = (
        '{"contract":"con_native_shielded_pool","function":"pay",'
        f'"kwargs":{{"record":""}},"sender":"{address}"}}'
    ).encode()
    payload = header.replace(b'"record":""', b'"record":"' + base64.b64encode(note) + b'"')
    frame = hybrid.FRAME_TAG.ljust(hybrid.AUTH_BYTES, b"\0")
    raw = hybrid.opening_transaction(record, payload, frame)
    assert raw.endswith(note + header)
    assert hybrid.parse_opening(raw) == (record, frame, payload)
