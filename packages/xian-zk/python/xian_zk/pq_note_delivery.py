"""Version 3 shielded-note delivery. Install xian-tech-zk[pq-delivery]."""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from .shielded_notes import (
    _FIELD_MODULUS,
    ShieldedNoteMessage,
    ShieldedOutput,
    generate_owner_secret,
    owner_public,
)

_MAGIC = b"XND\x03"
_DOMAIN = b"XIAN-NOTE-DELIVERY\x00"
_DESCRIPTOR = "xian-note3:"
_SUITE = Suite(KEM.MLKEM768, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
_SLOT_BYTES = 1088 + 32 + 16
_LIMIT = 4096  # The shielded-note pool enforces a tighter bound than the VM.


def _hex(value: str, size: int) -> bytes:
    if not isinstance(value, str) or len(value) != size * 2 or not re.fullmatch("[0-9a-f]+", value):
        raise ValueError("invalid canonical hex")
    return bytes.fromhex(value)


def _field(value: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("expected 0x-prefixed field")
    raw = _hex(value[2:], 32)
    if int.from_bytes(raw, "big") >= _FIELD_MODULUS:
        raise ValueError("noncanonical field element")
    return raw


def _chain(chain_id: str) -> bytes:
    if not isinstance(chain_id, str):
        raise ValueError("chain_id must be a string")
    chain = chain_id.encode("utf-8")
    if not 1 <= len(chain) <= 255:
        raise ValueError("chain_id must contain 1 to 255 UTF-8 bytes")
    return bytes([len(chain)]) + chain


def _context(
    header: bytes, chain_id: str, asset_id: str, commitment: str, output_index: int
) -> bytes:
    if type(output_index) is not int or not 0 <= output_index < 4:
        raise ValueError("expected transaction-local output index 0 to 3")
    return (
        _DOMAIN
        + header
        + _chain(chain_id)
        + _field(asset_id)
        + _field(commitment)
        + bytes([output_index])
    )


def _key(raw: bytes) -> MLKEM768PublicKey:
    if not isinstance(raw, bytes) or len(raw) != 1184:
        raise ValueError("expected a raw ML-KEM-768 encapsulation key")
    return MLKEM768PublicKey.from_public_bytes(raw)


@dataclass(frozen=True)
class PQNoteRecipient:
    owner_public: str
    viewing_public_key: bytes

    def __post_init__(self):
        _field(self.owner_public)
        _key(self.viewing_public_key)

    def encode(self) -> str:
        return _DESCRIPTOR + self.owner_public[2:] + self.viewing_public_key.hex()

    @classmethod
    def decode(cls, descriptor: str) -> "PQNoteRecipient":
        if not isinstance(descriptor, str) or not descriptor.startswith(_DESCRIPTOR):
            raise ValueError("expected a version 3 shielded recipient")
        raw = _hex(descriptor[len(_DESCRIPTOR) :], 32 + 1184)
        return cls("0x" + raw[:32].hex(), raw[32:])


def seal_note(
    output: ShieldedOutput,
    recipient: PQNoteRecipient,
    *,
    chain_id: str,
    asset_id: str,
    output_index: int,
    viewers: Sequence[bytes] = (),
    memo: str | None = None,
) -> str:
    if not isinstance(recipient, PQNoteRecipient) or output.owner_public != recipient.owner_public:
        raise ValueError("expected version 3 recipient for this note owner")
    if len(viewers) > 2:
        raise ValueError("at most three viewers including the recipient")
    if memo is not None and (not isinstance(memo, str) or len(memo) > _LIMIT):
        raise ValueError("invalid memo")
    keys = [recipient.viewing_public_key, *viewers]
    public_keys = [_key(raw) for raw in keys]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate viewing key")
    _validate_output(output)
    message = output.to_message(asset_id, memo)
    header = _MAGIC + bytes([len(keys)])
    ctx = _context(header, chain_id, asset_id, message.commitment, output_index)
    plaintext = message.to_json().encode()
    if len(header) + 12 + len(keys) * _SLOT_BYTES + len(plaintext) + 16 > _LIMIT:
        raise ValueError("note envelope exceeds shielded pool limit")
    dek, nonce = AESGCM.generate_key(bit_length=256), token_bytes(12)
    slots = b"".join(
        _SUITE.encrypt(dek, public, info=ctx + b"K" + bytes([i]))
        for i, public in enumerate(public_keys)
    )
    body = AESGCM(dek).encrypt(nonce, plaintext, ctx + nonce + slots)
    return "0x" + (header + nonce + slots + body).hex()


def _envelope(payload: str) -> tuple[bytes, bytes, bytes, bytes]:
    if (
        not isinstance(payload, str)
        or not payload.startswith("0x584e4403")
        or len(payload) > 2 + 2 * _LIMIT
    ):
        raise ValueError("expected bounded version 3 envelope")
    raw = _hex(payload[2:], (len(payload) - 2) // 2)
    if len(raw) < 5 or not 1 <= raw[4] <= 3:
        raise ValueError("invalid envelope viewer count")
    end = 17 + raw[4] * _SLOT_BYTES
    if len(raw) <= end + 16:
        raise ValueError("truncated note envelope")
    return raw[:5], raw[5:17], raw[17:end], raw[end:]


@dataclass(frozen=True, repr=False)
class PQNoteViewingKey:
    _private: MLKEM768PrivateKey = field(repr=False)

    @classmethod
    def generate(cls) -> "PQNoteViewingKey":
        return cls(MLKEM768PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "PQNoteViewingKey":
        return cls(MLKEM768PrivateKey.from_seed_bytes(seed))

    @property
    def seed(self) -> bytes:
        return self._private.private_bytes_raw()

    @property
    def public_key(self) -> bytes:
        return self._private.public_key().public_bytes_raw()

    def open(
        self, payload: str, *, chain_id: str, asset_id: str, commitment: str, output_index: int
    ) -> ShieldedNoteMessage:
        header, nonce, slots, body = _envelope(payload)
        ctx = _context(header, chain_id, asset_id, commitment, output_index)
        for i in range(header[4]):
            slot = slots[i * _SLOT_BYTES : (i + 1) * _SLOT_BYTES]
            try:
                dek = _SUITE.decrypt(slot, self._private, info=ctx + b"K" + bytes([i]))
            except InvalidTag:
                continue
            try:
                plaintext = AESGCM(dek).decrypt(nonce, body, ctx + nonce + slots)
            except InvalidTag as exc:
                raise ValueError("invalid note envelope") from exc
            return _checked_message(plaintext, asset_id, commitment)
        raise ValueError("invalid note envelope")


def _validate_output(output: ShieldedOutput) -> None:
    if type(output.amount) is not int or not 0 < output.amount < 2**64:
        raise ValueError("invalid note amount")
    for value in (output.owner_public, output.rho, output.blind):
        _field(value)


def _checked_message(plain: bytes, asset: str, commitment: str) -> ShieldedNoteMessage:
    try:
        msg = ShieldedNoteMessage.from_json(plain.decode())
        if (
            type(msg.version) is not int
            or msg.version != 1
            or (msg.memo is not None and not isinstance(msg.memo, str))
        ):
            raise ValueError("invalid note fields")
        output = msg.to_output()
        _validate_output(output)
        if (
            msg.to_json().encode() != plain
            or msg.asset_id != asset
            or msg.commitment != commitment
            or output.commitment(asset) != commitment
        ):
            raise ValueError("note fields do not match committed output")
    except (TypeError, OverflowError, RecursionError, RuntimeError) as exc:
        raise ValueError("invalid note plaintext") from exc
    return msg


@dataclass(frozen=True, repr=False)
class PQNoteKeys:
    """An independent spending secret and ML-KEM viewing seed for a single chain."""

    owner_secret: str
    chain_id: str
    viewing_key: PQNoteViewingKey

    def __post_init__(self):
        if not any(_field(self.owner_secret)):
            raise ValueError("invalid zero owner secret")
        _chain(self.chain_id)

    @classmethod
    def generate(cls, chain_id: str) -> "PQNoteKeys":
        return cls(generate_owner_secret(), chain_id, PQNoteViewingKey.generate())

    @classmethod
    def restore(cls, seed: dict) -> "PQNoteKeys":
        if (
            type(seed.get("delivery_version")) is not int
            or seed["delivery_version"] != 3
            or "viewing_private_key" in seed
        ):
            raise ValueError("invalid PQ viewing key backup")
        return cls(
            seed.get("owner_secret"),
            seed.get("chain_id"),
            PQNoteViewingKey.from_seed(_hex(seed.get("ml_kem_768_seed"), 64)),
        )

    def seed_fields(self) -> dict:
        return dict(
            delivery_version=3,
            chain_id=self.chain_id,
            owner_secret=self.owner_secret,
            ml_kem_768_seed=self.viewing_key.seed.hex(),
        )

    @property
    def owner_public(self) -> str:
        return owner_public(self.owner_secret)

    @property
    def recipient(self) -> PQNoteRecipient:
        return PQNoteRecipient(self.owner_public, self.viewing_key.public_key)

    @property
    def viewing_private_key(self):
        raise ValueError("export the independent ML-KEM viewing seed with viewing_key.seed")

    @property
    def viewing_public_key(self) -> bytes:
        return self.viewing_key.public_key

    @property
    def viewer(self) -> bytes:
        return self.viewing_key.public_key

    @property
    def sync_hint(self):
        raise ValueError("version 3 requires full output payload scanning")

    def seal(self, output, recipient, *, asset_id, output_index, viewers=(), memo=None):
        return seal_note(
            output,
            recipient,
            chain_id=self.chain_id,
            asset_id=asset_id,
            output_index=output_index,
            viewers=viewers,
            memo=memo,
        )

    def open_record(self, record, asset_id):
        if record.payload.startswith("0x584e4403") and (
            type(record.output_index) is not int or not 0 <= record.output_index < 4
        ):
            raise ValueError("version 3 scanning requires the transaction-local output index")
        try:
            return True, self.viewing_key.open(
                record.payload,
                chain_id=self.chain_id,
                asset_id=asset_id,
                commitment=record.commitment,
                output_index=record.output_index,
            )
        except ValueError:
            return False, None
