"""Storage and host metadata behavior remain independent of Python execution."""

from xian_runtime_types.time import Datetime

from contracting.storage.driver import Driver


def test_driver_reads_pending_none_without_falling_back_to_disk():
    with Driver() as driver:
        key = driver.make_key("con_probe", "left_at", ["alice"])
        driver.set(key, "stale")
        driver.commit()
        driver.set(key, None)
        assert driver.get(key) is None
        assert driver.find(key) is None


def test_driver_reads_the_metadata_a_contract_was_stored_with():
    submitted = Datetime(2026, 1, 1)
    with Driver() as driver:
        driver.set_contract_from_source(
            "con_meta",
            "@export\ndef read():\n    return 1",
            owner="alice",
            developer="developer",
            deployer="deployer",
            initiator="initiator",
            timestamp=submitted,
        )
        assert driver.get_owner("con_meta") == "alice"
        assert driver.get_contract_developer("con_meta") == "developer"
        assert driver.get_contract_deployer("con_meta") == "deployer"
        assert driver.get_contract_initiator("con_meta") == "initiator"
        assert driver.get_time_submitted("con_meta") == submitted
