"""The VM's account proof verifier against libsodium, PQClean and the wallet signer."""


def test_native_verifier_agrees_with_the_wallet_signer_for_all_roles():
    import pytest
    from nacl.signing import SigningKey
    from xian_vm_core import verify_account_proof

    hybrid = pytest.importorskip("xian_accounts.hybrid")
    pytest.importorskip("pqcrypto")
    ed = SigningKey.generate()
    public, secret = hybrid.backend().generate_keypair()
    keys = hybrid.PublicKeys(bytes(ed.verify_key), public)
    message = b'{"chain_id":"local","nonce":3}'
    for role in sorted(hybrid.ROLES):
        valid = hybrid.sign(keys, 7, message, ed_seed=bytes(ed), pq_secret=secret, role=role)
        for position in [None, 0, hybrid.HEADER_BYTES, hybrid.HEADER_BYTES + 64, -1]:
            signature = bytearray(valid)
            if position is not None:
                signature[position] ^= 0x80
            signature = bytes(signature)
            native = verify_account_proof(keys.ed25519, public, 7, role, message, signature)
            assert native is (position is None)
            assert hybrid.verify(keys, 7, message, signature, role=role) == native
        with pytest.raises(ValueError, match="invalid signing role"):
            verify_account_proof(keys.ed25519, public, 7, role + "x", message, valid)
        assert not verify_account_proof(keys.ed25519[:-1], public, 7, role, message, valid)
        assert not verify_account_proof(keys.ed25519, public[:-1], 7, role, message, valid)
