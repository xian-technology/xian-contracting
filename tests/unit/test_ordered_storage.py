import pytest

from contracting.storage.driver import Driver
from contracting.storage.ordered import iter_overlay_items


def test_merge_is_lazy_sorted_and_honors_tombstones():
    consumed = []

    def base():
        for key, value in [("a", 1), ("c", 3), ("z", 26)]:
            consumed.append(key)
            yield key, value

    merged = iter_overlay_items({"b": 2, "c": None, "a": 10}, base())
    assert next(merged) == ("a", 10)
    assert len(consumed) < 3
    assert list(merged) == [("b", 2), ("z", 26)]


def test_driver_merges_disk_cache_and_pending_in_key_order(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        for key in ["z", "é", "a", "c"]:
            driver.set("con.h:" + key, [key])
        driver.commit()
        driver.get("con.h:z")
        driver.get("con.h:a")
        driver.set("con.h:c", None)
        driver.set("con.h:b", ["new"])
        items = list(driver.iter_items("con.h:"))
        assert [key for key, _ in items] == ["con.h:a", "con.h:b", "con.h:z", "con.h:é"]
        items[0][1].append("mutation")
        assert driver.get("con.h:a") == ["a"]


def test_key_filter_skips_the_first_visible_key_without_revisiting_its_disk_value(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        driver.set("con.h:a", "old")
        driver.set("con.h:b", "removed")
        driver.set("con.h:d", "kept")
        driver.commit()
        driver.set("con.h:a", "new")
        driver.delete("con.h:b")
        driver.set("con.h:c", "added")
        visited = []

        def skip_first(key):
            visited.append(key)
            return len(visited) > 1

        assert list(driver.iter_items("con.h:", key_filter=skip_first)) == [
            ("con.h:c", "added"),
            ("con.h:d", "kept"),
        ]
        assert visited == ["con.h:a", "con.h:c", "con.h:d"]


def test_scan_only_decodes_visible_values_and_still_reports_visible_corruption(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        bad = b'{"__fixed__":"1.50"}'
        driver._store.environment.write(
            [(b"con.h:a", bad), (b"con.h:b", bad), (b"con.h:c", b"null")]
        )
        driver.set("con.h:a", 0)
        driver.delete("con.h:b")
        assert driver.get("con.h:a") == 0
        assert driver.get("con.h:b") is None
        assert driver.items("con.h:") == {"con.h:a": 0}
        driver.rollback()
        # A caller retaining the traceback must not pin the failed scan's cursor.
        errors = []
        for _ in range(driver._store.environment.max_pinned_readers() + 1):
            with pytest.raises(ValueError, match="noncanonical") as error:
                driver.items("con.h:")
            errors.append(error)


def test_disk_key_limit_stops_before_decoding_the_next_key(tmp_path):
    with Driver(storage_home=tmp_path) as driver:
        driver.set("con.h:a", 1)
        driver.set("con.h:b", 2)
        driver.commit()
        driver.delete("con.h:a")
        driver.set("con.h:c", 3)
        assert driver.keys_from_disk() == ["con.h:a", "con.h:b"]
        assert driver.keys_from_disk(length=2**80) == ["con.h:a", "con.h:b"]
        with pytest.raises(TypeError):
            driver.keys_from_disk(length=1.5)
        driver._store.environment.write([(b"con.h:\xff", b"3")])
        assert driver.keys_from_disk(length=1) == ["con.h:a"]
        assert driver.keys_from_disk("con.h:", length=2) == ["con.h:a", "con.h:b"]
        with pytest.raises(UnicodeDecodeError):
            driver.keys_from_disk("con.h:")
