"""Hybrid account wire primitives; policy and trusted state belong to the node.

See xian-meta/docs/ACCOUNT_REGISTRY_PROTOCOL.md. These domains deliberately do
not accept experimental signatures. Importing this module needs no PQ backend;
using hybrid cryptography requires the pinned ``hybrid`` extra.

This is the signer side. Nodes and the VM verify with
``xian_vm_core.verify_account_proof``; ``verify`` here is the signer's
self-check and the reference the shared vectors
(xian-contracting/tests/fixtures/account_proofs.json) pin both against.
"""

import base64
import hashlib
import json
import re
from dataclasses import dataclass

from nacl.bindings import crypto_core_ed25519_is_valid_point
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

COMPACT_TAG = b"XIAN\x01"
TX_FORMAT = "xian_account_v1"
SCHEME = "ed25519_ml_dsa_65_v1"
CREATE_SCHEME = "xian_account_create_v1"
ENROLL_SCHEME = "ed25519_enroll_v1"
MAX_PAYLOAD_BYTES = 131_072
MAX_WIRE_BYTES = 524_288
PQ_PUBLIC_BYTES = 1952
PQ_SIGNATURE_BYTES = 3309
AUTH_DOMAIN = b"XIAN-ACCOUNT-AUTH\0"
FRAME_TAG = AUTH_DOMAIN + b"\x01\x01"
HEADER_BYTES = len(FRAME_TAG) + 8
AUTH_BYTES = HEADER_BYTES + 64 + PQ_SIGNATURE_BYTES
ROLES = frozenset(
    {"transaction", "authority", "new_active", "new_recovery", "contract_proof", "wallet_approval"}
)


def backend():
    from pqcrypto.sign import ml_dsa_65

    if (ml_dsa_65.PUBLIC_KEY_SIZE, ml_dsa_65.SECRET_KEY_SIZE, ml_dsa_65.SIGNATURE_SIZE) != (
        1952,
        4032,
        3309,
    ):
        raise RuntimeError("unsupported ML-DSA-65 backend parameters")
    return ml_dsa_65


def hex_bytes(value: object, size: int) -> bytes:
    if (
        type(value) is not str
        or len(value) != size * 2
        or re.fullmatch(r"[0-9a-f]+", value) is None
    ):
        raise ValueError("invalid canonical hex or length")
    return bytes.fromhex(value)


def uint64(value: object) -> int:
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("expected unsigned 64-bit integer")
    return value


def exact_dict(value: object, keys: set[str]) -> dict:
    if type(value) is not dict or set(value) != keys:
        raise ValueError("unexpected or missing fields")
    return value


@dataclass(frozen=True)
class PublicKeys:
    ed25519: bytes
    ml_dsa_65: bytes

    def __post_init__(self):
        if type(self.ed25519) is not bytes or len(self.ed25519) != 32:
            raise ValueError("invalid Ed25519 key size")
        if not crypto_core_ed25519_is_valid_point(self.ed25519):
            raise ValueError("Ed25519 key must be canonical and prime order")
        if type(self.ml_dsa_65) is not bytes or len(self.ml_dsa_65) != PQ_PUBLIC_BYTES:
            raise ValueError("invalid ML-DSA-65 key size")

    def to_dict(self) -> dict:
        return {"ed25519": self.ed25519.hex(), "ml_dsa_65": self.ml_dsa_65.hex()}

    @classmethod
    def from_dict(cls, value):
        exact_dict(value, {"ed25519", "ml_dsa_65"})
        return cls(hex_bytes(value["ed25519"], 32), hex_bytes(value["ml_dsa_65"], PQ_PUBLIC_BYTES))


@dataclass(frozen=True)
class AccountRecord:
    epoch: int
    active: PublicKeys
    recovery: PublicKeys

    def __post_init__(self):
        uint64(self.epoch)
        if type(self.active) is not PublicKeys or type(self.recovery) is not PublicKeys:
            raise ValueError("two hybrid key pairs required")
        if (
            self.active.ed25519 == self.recovery.ed25519
            or self.active.ml_dsa_65 == self.recovery.ml_dsa_65
        ):
            raise ValueError("active and recovery keys must be distinct")

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "epoch": self.epoch,
            "active": self.active.to_dict(),
            "recovery": self.recovery.to_dict(),
        }

    @classmethod
    def from_dict(cls, value):
        exact_dict(value, {"version", "epoch", "active", "recovery"})
        if type(value["version"]) is not int or value["version"] != 1:
            raise ValueError("unsupported account record version")
        return cls(
            value["epoch"],
            PublicKeys.from_dict(value["active"]),
            PublicKeys.from_dict(value["recovery"]),
        )


def account_address(record: AccountRecord) -> str:
    """The stable self-certifying address of a fresh, epoch-zero account."""
    if record.epoch != 0:
        raise ValueError("account creation requires epoch zero")
    return hashlib.sha3_256(
        b"XIAN_ACCOUNT_ADDRESS_V1\0"
        + record.active.ed25519
        + record.active.ml_dsa_65
        + record.recovery.ed25519
        + record.recovery.ml_dsa_65
    ).hexdigest()


def _check_payload(payload: bytes) -> None:
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_PAYLOAD_BYTES:
        raise ValueError("invalid hybrid payload size/type")


def _payload(payload: bytes) -> bytes:
    _check_payload(payload)
    return len(payload).to_bytes(4, "big") + payload


PAY_MAGIC = b"XMP1\x02"
PAY_BYTES = 97_241


def _is_payment(call: dict) -> bool:
    return (
        isinstance(call, dict)
        and call.get("contract") == "con_native_shielded_pool"
        and call.get("function") == "pay"
    )


def _payment_header(call: dict) -> bytes:
    header = dict(call, kwargs={"record": ""})
    return json.dumps(header, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def compact_body(payload: bytes) -> bytes:
    """Encode the signed JSON. Only native pay has a binary record prefix."""
    _check_payload(payload)
    if b"con_native_shielded_pool" not in payload:
        return payload
    call = json.loads(payload)
    if not _is_payment(call):
        return payload
    text = exact_dict(call["kwargs"], {"record"})["record"]
    if not isinstance(text, str):
        raise ValueError("invalid private payment record")
    record = base64.b64decode(text, validate=True)
    if len(record) != PAY_BYTES or not record.startswith(PAY_MAGIC):
        raise ValueError("invalid private payment record")
    body = record + _payment_header(call)
    if signed_payload(body) != payload:
        raise ValueError("noncanonical private payment")
    return body


def signed_payload(body: bytes) -> bytes:
    """Recover the exact JSON signed by the fee payer, never a second wire form."""
    _check_payload(body)
    if not body.startswith(PAY_MAGIC):
        if b"con_native_shielded_pool" in body and _is_payment(json.loads(body)):
            raise ValueError("native pay requires binary encoding")
        return body
    header = body[PAY_BYTES:]
    call = json.loads(header)
    if not _is_payment(call) or _payment_header(call) != header:
        raise ValueError("invalid private payment header")
    text = base64.b64encode(body[:PAY_BYTES])
    message = header.replace(b'"record":""', b'"record":"' + text + b'"', 1)
    _check_payload(message)
    return message


def compact_transaction(payload: bytes, signature: bytes) -> bytes:
    """Frame an ordinary strict-policy spend from its canonical signed payload."""
    _check_payload(payload)
    if (
        type(signature) is not bytes
        or len(signature) != AUTH_BYTES
        or not signature.startswith(FRAME_TAG)
    ):
        raise ValueError("invalid hybrid signature frame")
    return COMPACT_TAG + signature + compact_body(payload)


def contract_proof_payload(contract: str, owner: str, message: str) -> bytes:
    """What ``crypto.verify_account(owner, message, signature)`` in ``contract``
    checks, signed by the owner's active pair with role ``contract_proof``."""
    name = contract.encode("utf-8") if type(contract) is str else b""
    if not 1 <= len(name) <= 255:
        raise ValueError("invalid contract name")
    return bytes([len(name)]) + name + hex_bytes(owner, 32) + message.encode("utf-8")


def wallet_approval_payload(proposal_id: str) -> bytes:
    """The 32 digest bytes of one wallet proposal, signed by the active pair
    with role ``wallet_approval``. The role is the domain; no node or VM
    path accepts it."""
    if type(proposal_id) is not str or re.fullmatch(r"[0-9A-F]{64}", proposal_id) is None:
        raise ValueError("expected a canonical wallet proposal ID")
    return bytes.fromhex(proposal_id)


def enrollment_transcript(payload: bytes) -> bytes:
    return b"XIAN-ACCOUNT-ENROLL\0\x01\x01" + _payload(payload)


def signing_transcript(keys: PublicKeys, epoch: int, payload: bytes, *, role: str) -> bytes:
    uint64(epoch)
    if role not in ROLES:
        raise ValueError("invalid signing role")
    return (
        b"XIAN-ACCOUNT-TX\0\x01\x01"
        + bytes([len(role)])
        + role.encode("ascii")
        + epoch.to_bytes(8, "big")
        + keys.ed25519
        + keys.ml_dsa_65
        + _payload(payload)
    )


def _header(epoch: int) -> bytes:
    return FRAME_TAG + uint64(epoch).to_bytes(8, "big")


def _verify_components(ed_public: bytes, pq_public: bytes, message: bytes, proofs: bytes) -> bool:
    try:
        VerifyKey(ed_public).verify(message, proofs[:64])
    except (ValueError, BadSignatureError):
        return False
    return backend().verify(pq_public, message, proofs[64:])


def verify(
    keys: PublicKeys,
    epoch: int,
    payload: bytes,
    signature: bytes,
    *,
    role="transaction",
    verifier=_verify_components,
) -> bool:
    """Check the frame, role and epoch before passing both proofs to the verifier."""
    if type(signature) is not bytes or len(signature) != AUTH_BYTES:
        return False
    if signature[:HEADER_BYTES] != _header(epoch):
        return False
    message = signing_transcript(keys, epoch, payload, role=role)
    return verifier(keys.ed25519, keys.ml_dsa_65, message, signature[HEADER_BYTES:])


def sign(
    keys: PublicKeys,
    epoch: int,
    payload: bytes,
    *,
    ed_seed: bytes,
    pq_secret: bytes,
    role="transaction",
) -> bytes:
    """Low-level signer; callers must supply canonical bytes and protect backups."""
    message = signing_transcript(keys, epoch, payload, role=role)
    ed = SigningKey(ed_seed)
    if bytes(ed.verify_key) != keys.ed25519:
        raise ValueError("private key mismatch")
    signature = _header(epoch) + ed.sign(message).signature + backend().sign(pq_secret, message)
    if not verify(keys, epoch, payload, signature, role=role):
        raise ValueError("signature self-check failed")
    return signature
