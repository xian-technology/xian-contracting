"""Contract discovery should inspect metadata, independent of application values."""

from contracting.local import ContractingClient
from contracting.storage import lmdb_store

SOURCE = "@export\ndef read():\n    return 17"


def test_listing_only_includes_exact_visible_artifacts(tmp_path):
    with ContractingClient(storage_home=tmp_path) as client:
        driver = client.raw_driver
        client.submit(SOURCE, name="con_alpha")
        driver.set("con_alpha.metadata.__source__", "ordinary state")
        driver.set("con_alpha.metadata.__xian_ir_v1__", "ordinary state")
        driver.set("con_other.__owner__", "bob")
        driver.set("bad:name.__source__", "ordinary state")
        driver.commit()
        driver._store.environment.write([(b"con_missing.__source__", b"null")])
        client.submit(SOURCE, name="con_alpha2")
        assert client.get_contracts() == ["con_alpha", "con_alpha2", "submission"]

        with driver.discarding_changes():
            driver.delete("con_alpha.__xian_ir_v1__")
            driver.delete("con_alpha2.__source__")
            assert client.get_contracts() == ["con_alpha", "con_alpha2", "submission"]
            driver.delete("con_alpha.__source__")
            driver.delete("con_alpha2.__xian_ir_v1__")
            assert client.get_contracts() == ["submission"]

        assert client.get_contracts() == ["con_alpha", "con_alpha2", "submission"]
        driver.rollback()
        assert client.get_contracts() == ["con_alpha", "submission"]


def test_listing_does_not_decode_every_balance(tmp_path, monkeypatch):
    with ContractingClient(storage_home=tmp_path) as client:
        client.submit(SOURCE, name="con_ledger")
        driver = client.raw_driver
        driver.apply_writes({f"con_ledger.balance:{i}": i for i in range(500)})
        driver.commit()
        driver.set("con_ledger.balance:pending", 501)
        decoded = []
        decode = lmdb_store.decode

        def record(raw, **options):
            value = decode(raw, **options)
            if isinstance(value, int):
                decoded.append(value)
            return value

        monkeypatch.setattr(lmdb_store, "decode", record)
        assert client.get_contracts() == ["con_ledger", "submission"]
        assert decoded == []
