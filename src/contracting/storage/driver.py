from __future__ import annotations

import decimal
import functools
import json
import sys
from codecs import escape_encode
from collections.abc import Callable
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime
from operator import index
from pathlib import Path

from xian_runtime_types.decimal import ContractingDecimal, canonical_fixed
from xian_runtime_types.encoding import encode
from xian_runtime_types.set_codec import is_wrapper_set
from xian_runtime_types.time import Datetime
from xian_vm_core import BlockState, render_storage_key_part, stored_value_bytes

from contracting import constants
from contracting.compilation.vm import DEFAULT_VM_PROFILE, SUPPORTED_VM_PROFILES, XIAN_VM_V2_PROFILE
from contracting.names import assert_safe_contract_name, is_safe_contract_name
from contracting.storage.keys import (  # noqa: F401 - re-exported storage key names
    DEPLOYER_KEY,
    DEVELOPER_KEY,
    INITIATOR_KEY,
    OWNER_KEY,
    SOURCE_KEY,
    TIME_KEY,
    XIAN_VM_V1_IR_KEY,
)
from contracting.storage.lmdb_environment import validate_storage_key
from contracting.storage.lmdb_store import LMDBStore

INDEX_SEPARATOR = constants.INDEX_SEPARATOR
HASH_DELIMITER = constants.DELIMITER
_MISSING = object()


def is_contract_artifact_key(key: str) -> bool:
    name, _, field = key.partition(INDEX_SEPARATOR)
    return field in (SOURCE_KEY, XIAN_VM_V1_IR_KEY) and is_safe_contract_name(name)


class _PendingStateUndo:
    """First-touch undo records of the Python-side containers for one
    ``Driver.discarding_changes`` scope; the block overlay undoes itself.

    Inside a scope the containers only gain or change entries, so the previous
    value of each touched entry and the event count restore them exactly, in
    their original order.
    """

    __slots__ = ("_pending", "_writes", "_previous", "_event_count")

    def __init__(self, driver):
        self._pending = driver._pending
        self._writes = driver.transaction_writes
        self._previous = {}
        self._event_count = len(driver.log_events)

    def remember(self, key) -> None:
        if key not in self._previous:
            self._previous[key] = self._writes.get(key, _MISSING)

    def revert(self, driver) -> None:
        if driver._pending is not self._pending or driver.transaction_writes is not self._writes:
            raise RuntimeError("pending state containers were replaced inside a discarding scope")
        for key, value in self._previous.items():
            if value is _MISSING:
                del self._writes[key]
            else:
                self._writes[key] = value
        del driver.log_events[self._event_count :]


def _outside_discarding_scope(method):
    """Forbid changes the pending-state journal cannot undo."""

    @functools.wraps(method)
    def guarded(self, *args, **kwargs):
        if self._undo is not None:
            raise RuntimeError(f"Driver.{method.__name__} cannot run inside a discarding scope")
        return method(self, *args, **kwargs)

    return guarded


def _legacy_storage_value(value):
    if isinstance(value, (decimal.Decimal, float)):
        return ContractingDecimal(str(value))
    return value


def _require_contract_artifact_inputs(source, vm_ir_json):
    if source is None and vm_ir_json is None:
        raise TypeError("set_contract requires at least one contract artifact.")
    if source is not None and not isinstance(source, str):
        raise TypeError("Contract source must be a string.")
    if vm_ir_json is not None and not isinstance(vm_ir_json, str):
        raise TypeError("Contract IR must be a string.")


def _require_contract_ir_profile(vm_ir_json, profile):
    if vm_ir_json is None:
        return
    ir = json.loads(vm_ir_json)
    if not isinstance(ir, dict) or ir.get("vm_profile") != profile:
        raise ValueError(f"contract IR must target {profile}")


class Driver:
    def __init__(
        self,
        storage_home: Path | None = None,
        *,
        vm_profile: str = DEFAULT_VM_PROFILE,
    ) -> None:
        if vm_profile not in SUPPORTED_VM_PROFILES:
            raise ValueError(f"unsupported vm_profile {vm_profile!r}")
        self.vm_profile = vm_profile
        # The block overlay: pending writes as stored values.
        self._pending = BlockState()
        self.transaction_writes = {}
        self.log_events = []
        self._undo: _PendingStateUndo | None = None
        self.storage_home = (
            Path(storage_home) if storage_home is not None else constants.STORAGE_HOME
        )
        self.storage_path = self.storage_home / "lmdb"
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self._store = LMDBStore(self.storage_path, vm_profile=vm_profile)

        try:
            self._check_bootstrap_profile()
        except Exception:
            self.close()
            raise

    def _bootstrap_contract(self):
        if self.has_contract("submission"):
            return "submission"
        # On stores without submission, let LMDB find the first candidate.
        key = self._store.first_key_with_suffix((f".{XIAN_VM_V1_IR_KEY}", f".{SOURCE_KEY}"))
        if key is None:
            return None
        if not is_contract_artifact_key(key) or self._store.get(key) is None:
            # A suffix alone could be ordinary state or a stored null. Fall
            # back to the same visible artifacts as a local contract listing.
            artifacts = self.iter_items(key_filter=is_contract_artifact_key)
            key = next((key for key, _ in artifacts), None)
        return None if key is None else key.partition(INDEX_SEPARATOR)[0]

    def _check_bootstrap_profile(self):
        # Pre-IR submission contracts used the V1 runtime.
        name = self._bootstrap_contract()
        if name is None:
            return
        ir = self._store.get(f"{name}.{XIAN_VM_V1_IR_KEY}")
        stored_profile = json.loads(ir)["vm_profile"] if ir is not None else "xian_vm_v1"
        if stored_profile != self.vm_profile:
            raise ValueError(
                f"storage at {self.storage_home} uses {stored_profile!r}, "
                f"requested {self.vm_profile!r}. Open it with its original profile "
                "or choose a fresh storage directory."
            )

    @_outside_discarding_scope
    def close(self) -> None:
        self._store.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def get(self, key: str):
        return self.find(key)

    def committed_storage(self):
        """The state the VM may read without this driver, or None.

        Returns the LMDB environment and the block overlay; the VM reads both
        in Rust.
        """
        if self.vm_profile != XIAN_VM_V2_PROFILE:
            return None
        return self._store.environment, self._pending

    def has_pending_writes(self) -> bool:
        """Check the block overlay, including deletions, without copying stored values."""
        return bool(self._pending)

    def pending_items(self) -> list[tuple[str, object]]:
        """The block's pending writes in key order; a deletion reads as None."""
        return [(key, self._decode(key, raw)) for key, raw in self.pending_stored_items()]

    def pending_stored_items(self) -> list[tuple[str, bytes | None]]:
        """The block's pending writes in key order as the bytes Commit stores;
        a deletion is None."""
        return list(self._pending.items())

    def _decode(self, key: str, raw: bytes | None):
        return None if raw is None else self._store.decode(key, raw)

    def _stage(self, items: list[tuple[str, object]], *, is_txn_write: bool = False) -> None:
        """Stage the stored bytes of each value, all or nothing; None stages a
        deletion.

        V2 bytes are written in Rust (``BlockState.write_values``: the VM
        boundary conversion and the stored-value writer). V1 (archival) keeps
        the Python encoder.
        """
        for key, _ in items:
            validate_storage_key(key)
        if is_txn_write:
            self._stage_transaction_writes(items)
            return
        if self.vm_profile == XIAN_VM_V2_PROFILE:
            self._pending.write_values(items)
            return
        encoded = [(key, self._stored_v1(_legacy_storage_value(value))) for key, value in items]
        for key, raw in encoded:
            self._pending.write(key, raw)

    def _stored_v1(self, value) -> bytes | None:
        if value is None:
            return None
        return encode(value, vm_profile=self.vm_profile).encode("utf-8")

    @contextmanager
    def discarding_changes(self):
        """Undo every pending-state change made inside the ``with`` block.

        Leaves the pending state exactly as ``snapshot_state`` followed by
        ``restore_state`` would, without copying it. Operations that modify
        committed storage, close the store, or bypass the undo journal are
        rejected inside the block.
        """
        if self._undo is not None:
            raise RuntimeError("a discarding scope is already open on this driver")
        self._pending.begin_discarding()
        undo = self._undo = _PendingStateUndo(self)
        try:
            yield
        finally:
            self._undo = None
            self._pending.discard()
            undo.revert(self)

    def set(
        self,
        key,
        value,
        is_txn_write: bool = False,
    ):
        self._stage([(key, value)], is_txn_write=is_txn_write)

    def _encode_transaction_write(self, key: str, value: object):
        # Journal V2 writes from the same stored bytes the pending state exposes.
        if self.vm_profile == XIAN_VM_V2_PROFILE:
            stored = stored_value_bytes(value)
            return stored, self._decode(key, stored)
        journal_value = _legacy_storage_value(value)
        # Preserve archival Python types without retaining the caller's containers.
        return self._stored_v1(journal_value), deepcopy(journal_value)

    def _stage_transaction_writes(self, items: list[tuple[str, object]]) -> None:
        # Prepare every value and its journal entry before changing either view.
        encoded = [(key, self._encode_transaction_write(key, value)) for key, value in items]
        for key, (stored, journal_value) in encoded:
            if self._undo is not None:
                self._undo.remember(key)
            self._pending.write(key, stored)
            self.transaction_writes[key] = journal_value

    def apply_writes(self, writes: dict[str, object]) -> None:
        self._stage(list(writes.items()))

    def find(self, key: str):
        # Every value is decoded fresh, so callers never share a live value.
        held, raw = self._pending.lookup(key)
        if held:
            return self._decode(key, raw)
        return self._store.get(key)

    def keys_from_disk(self, prefix: str | None = None, length: int = 0):
        if length > 0:
            # Keep Python slice semantics even for limits larger than a native index.
            keys, _ = self._store.scan_keys(prefix or "", limit=min(index(length), sys.maxsize))
            return keys
        return self._store.keys(prefix or "")

    def scan_keys_from_disk(
        self,
        prefix: str = "",
        *,
        limit: int = 100,
        after_key: str | None = None,
    ) -> tuple[list[str], bool]:
        return self._store.scan_keys(
            prefix,
            limit=limit,
            after_key=after_key,
        )

    def value_from_disk(self, key):
        return self._store.get(key)

    def iter_items(self, prefix: str = "", *, key_filter: Callable[[str], bool] | None = None):
        """Read a canonical merged view, filtering keys before decoding values."""
        # As with find(), only decode the bytes visible after pending writes.
        overlay = dict(self._pending.items(prefix))
        for key, value in self._store.iter_items(prefix, overlay=overlay, key_filter=key_filter):
            if value is not None:
                yield key, value

    def items(self, prefix: str = ""):
        return dict(self.iter_items(prefix))

    def keys(self, prefix: str = ""):
        return list(self.items(prefix).keys())

    def values(self, prefix: str = ""):
        return list(self.items(prefix).values())

    def _hash_key_part(self, value: object) -> str:
        if self.vm_profile == XIAN_VM_V2_PROFILE:
            if isinstance(value, (list, tuple, dict)) or is_wrapper_set(value):
                return render_storage_key_part(value)
            if isinstance(value, (decimal.Decimal, ContractingDecimal)):
                return canonical_fixed(value)
            if isinstance(value, (bytes, bytearray)):
                # V2 always escapes single quotes. Python's repr can switch
                # to double quotes, which addresses a different storage key.
                body = escape_encode(bytes(value))[0].decode("ascii")
                literal = f"b'{body}'"
                return f"bytearray({literal})" if isinstance(value, bytearray) else literal
        return str(value)

    def make_key(self, contract, variable, args=None):
        contract_variable = INDEX_SEPARATOR.join((contract, variable))
        if args:
            return HASH_DELIMITER.join((contract_variable, *map(self._hash_key_part, args)))
        return contract_variable

    def set_var(
        self,
        contract,
        variable,
        arguments=None,
        value=None,
        *,
        is_txn_write: bool = False,
    ):
        key = self.make_key(contract, variable, arguments)
        self.set(key, value, is_txn_write=is_txn_write)

    def get_var(self, contract, variable, arguments=None):
        key = self.make_key(contract, variable, arguments)
        return self.get(key)

    def get_owner(self, name):
        owner = self.get_var(name, OWNER_KEY)
        if owner == "":
            owner = None
        return owner

    def get_time_submitted(self, name):
        return self.get_var(name, TIME_KEY)

    def get_contract_source(self, name):
        return self.get_var(name, SOURCE_KEY)

    def get_contract_ir(self, name, *, vm_profile: str | None = None):
        if vm_profile is not None and vm_profile != self.vm_profile:
            raise ValueError(f"unsupported vm_profile {vm_profile!r}")
        return self.get_var(name, XIAN_VM_V1_IR_KEY)

    def get_contract_developer(self, name):
        return self.get_var(name, DEVELOPER_KEY)

    def get_contract_deployer(self, name):
        return self.get_var(name, DEPLOYER_KEY)

    def get_contract_initiator(self, name):
        return self.get_var(name, INITIATOR_KEY)

    def has_contract(self, name):
        artifact_keys = (XIAN_VM_V1_IR_KEY, SOURCE_KEY)
        for variable in artifact_keys:
            key = self.make_key(name, variable)
            value = self.find(key)
            if value is not None:
                return True
        return False

    def set_contract_from_source(
        self,
        name,
        source,
        owner=None,
        overwrite=False,
        timestamp=None,
        developer=None,
        deployer=None,
        initiator=None,
    ):
        from contracting.artifacts import compile_contract_source

        compiled = compile_contract_source(
            module_name=name, source=source, vm_profile=self.vm_profile
        )
        normalized_source, vm_ir_json = compiled["source"], compiled["vm_ir_json"]
        self.set_contract(
            name=name,
            source=normalized_source,
            vm_ir_json=vm_ir_json,
            owner=owner,
            overwrite=overwrite,
            timestamp=timestamp,
            developer=developer,
            deployer=deployer,
            initiator=initiator,
        )

    def _prepare_contract_artifacts(self, name, source, vm_ir_json):
        _require_contract_artifact_inputs(source, vm_ir_json)
        if self.vm_profile == XIAN_VM_V2_PROFILE and source is not None and vm_ir_json is None:
            from contracting.artifacts import compile_contract_source

            compiled = compile_contract_source(
                module_name=name, source=source, vm_profile=self.vm_profile
            )
            source, vm_ir_json = compiled["source"], compiled["vm_ir_json"]
        _require_contract_ir_profile(vm_ir_json, self.vm_profile)
        return source, vm_ir_json

    def set_contract(
        self,
        name,
        *,
        source=None,
        vm_ir_json=None,
        owner=None,
        overwrite=False,
        timestamp=None,
        developer=None,
        deployer=None,
        initiator=None,
        is_txn_write: bool = False,
    ):
        """Replace the contract's artifacts and metadata together on overwrite."""
        assert_safe_contract_name(name)

        replacing = self.has_contract(name)
        if replacing and not overwrite:
            return

        source, vm_ir_json = self._prepare_contract_artifacts(name, source, vm_ir_json)
        if timestamp is None:
            timestamp = Datetime._from_datetime(datetime.now())

        fields = [
            (key, value)
            for key, value in ((SOURCE_KEY, source), (XIAN_VM_V1_IR_KEY, vm_ir_json))
            if value is not None or replacing
        ]
        fields.extend(
            [
                (OWNER_KEY, owner),
                (TIME_KEY, timestamp),
                (DEVELOPER_KEY, developer),
                (DEPLOYER_KEY, deployer),
                (INITIATOR_KEY, initiator),
            ]
        )
        self._stage(
            [(self.make_key(name, key), value) for key, value in fields], is_txn_write=is_txn_write
        )

    @_outside_discarding_scope
    def delete_contract(self, name):
        prefix = f"{name}{INDEX_SEPARATOR}"
        self._store.delete_prefix(prefix)
        self._pending.forget_prefix(prefix)
        for key in list(self.transaction_writes):
            if key.startswith(prefix):
                del self.transaction_writes[key]

    def get_contract_files(self):
        contracts = set()
        for key in self._store.keys():
            contract = key.split(INDEX_SEPARATOR, 1)[0]
            if not contract.startswith("__"):
                contracts.add(contract)
        return sorted(contracts)

    @_outside_discarding_scope
    def flush_cache(self):
        """Discard the pending block state (disk is untouched)."""
        self._pending.clear()
        self.transaction_writes.clear()
        self.log_events.clear()

    @_outside_discarding_scope
    def flush_disk(self):
        self._store.flush()

    def set_event(self, event):
        self.log_events.append(deepcopy(event))

    @_outside_discarding_scope
    def flush_full(self):
        self.flush_disk()
        self.flush_cache()

    def delete(self, key):
        self.set(key, None)

    @_outside_discarding_scope
    def rollback(self):
        """Discard the pending block state; same as ``flush_cache``."""
        self.flush_cache()

    def snapshot_state(self) -> dict:
        """Capture the pending state as plain data for later ``restore_state``.

        Safe for simulation/replay flows that keep mutating the driver after
        taking the snapshot; the snapshot can be restored more than once and
        sent to another process.
        """
        return {
            "pending_writes": self._pending.items(),
            "transaction_writes": deepcopy(self.transaction_writes),
            "log_events": deepcopy(self.log_events),
        }

    @_outside_discarding_scope
    def restore_state(self, snapshot: dict | None) -> None:
        """Restore state captured by ``snapshot_state``; ``None`` is a no-op."""
        if not snapshot:
            return
        pending = BlockState()
        for key, raw in snapshot["pending_writes"]:
            pending.write(key, raw)
        # Prepare all three components before replacing any live state.
        self._pending, self.transaction_writes, self.log_events = (
            pending,
            deepcopy(snapshot["transaction_writes"]),
            deepcopy(snapshot["log_events"]),
        )

    @_outside_discarding_scope
    def detach_pending_state(self) -> dict:
        """Move the pending per-block state off the driver without copying.

        Returns the live state and leaves the driver with a fresh empty one,
        so the cost is constant regardless of how much the block wrote.
        """
        detached = {
            "pending": self._pending,
            "transaction_writes": self.transaction_writes,
            "log_events": self.log_events,
        }
        self._pending = BlockState()
        self.transaction_writes = {}
        self.log_events = []
        return detached

    @_outside_discarding_scope
    def attach_pending_state(self, detached: dict) -> None:
        """Re-attach pending state previously moved off by ``detach_pending_state``.

        Anything accumulated on the driver since the detach is discarded in
        favor of the detached state.
        """
        self._pending, self.transaction_writes, self.log_events = (
            detached["pending"],
            detached["transaction_writes"],
            detached["log_events"],
        )

    @_outside_discarding_scope
    def commit(self):
        """Write the pending block state to disk in one transaction.

        The pending state is cleared only after the write succeeded; a failed
        commit leaves it in place, so the same block can be committed again.
        """
        if self.has_pending_writes():
            self._store.commit_overlay(self._pending)
        self.flush_cache()

    def get_all_contract_state(self):
        contract_state = {}
        for key, value in self._store.items().items():
            contract = key.split(INDEX_SEPARATOR, 1)[0]
            if not contract.startswith("__"):
                contract_state[key] = value
        return contract_state

    def get_run_state(self):
        run_state = {}
        for key, value in self._store.items().items():
            contract = key.split(INDEX_SEPARATOR, 1)[0]
            if contract.startswith("__"):
                run_state[key] = value
        return run_state

    @property
    def contract_state(self):
        return self.storage_path

    @property
    def run_state(self):
        return self.storage_path

    def is_file(self, filename):
        return any(
            self._store.exists(f"{filename}{INDEX_SEPARATOR}{artifact_key}")
            for artifact_key in (XIAN_VM_V1_IR_KEY, SOURCE_KEY)
        )
