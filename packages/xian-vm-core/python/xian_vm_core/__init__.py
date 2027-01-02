import json
from dataclasses import dataclass
from typing import Any

from xian_runtime_types.encoding import decode_wire_numbers, normalize_wire_numbers

from ._native import (
    MAX_STORAGE_KEY_BYTES,
    BlockExecutor,
    BlockSession,
    BlockState,
    LmdbEnvironment,
    LmdbItems,
    LmdbMapFullError,
    LmdbReadSnapshot,
    LmdbStorageError,
    StateRootTree,
    TransactionAdmissionCache,
    VmIrValidationError,
    VmRuntimeExecutionError,
    _render_storage_key_part,
    admit_batch,
    charged_bytes,
    contract_import_failure,
    decode_account_candidate,
    decode_and_validate_transaction,
    decode_transaction_for_proposal,
    initial_schedule_json,
    module_load_failure_json,
    private_fee_admission,
    private_fee_description,
    protocol_components_json,
    required_chi,
    runtime_info_json,
    schedule_apply_governance,
    schedule_check_genesis,
    schedule_protocol_at,
    schedule_protocol_for,
    schedule_status_json,
    select_proposal,
    state_root_leaf_hash,
    stored_value_bytes,
    supports_execution_policy,
    validate_module_ir_json,
    validate_nonce,
    validate_storage_key,
    validated_chi_minimums,
    validated_chi_rate,
    verify_account_proof,
)
from ._native import (
    execute_tx as _execute_tx,
)


def runtime_info(vm_profile: str = "xian_vm_v2") -> dict:
    return json.loads(runtime_info_json(vm_profile))


# The newest released protocol this build implements: the one a new chain
# starts with and local tools run.
NEWEST_RELEASE_PROTOCOL: int = runtime_info()["newest_release_protocol"]


def schedule_status(schedule: str, committed_height: int) -> dict:
    """What a node of this build with ``committed_height`` must do, for the
    stored schedule text ``schedule`` (``__execution_policy``): the next
    height's ``protocol`` and whether it is ``supported``, the
    ``next_upgrade``, ``upgrade_required``, and ``stop``, the message to exit
    with (``protocol_stop_exit_code``) when the node must not run on."""
    return json.loads(schedule_status_json(schedule, committed_height))


def protocol_components(protocol: int) -> dict:
    """The component revisions of a protocol this build implements."""
    return json.loads(protocol_components_json(protocol))


def validate_module_ir(module_ir: dict | str) -> None:
    payload = (
        module_ir
        if isinstance(module_ir, str)
        else json.dumps(module_ir, separators=(",", ":"), sort_keys=True)
    )
    validate_module_ir_json(payload)


@dataclass(frozen=True, slots=True)
class TxRun:
    """One call run by the block executor's rules (``execute_tx``)."""

    status_code: int
    # The return value; for a failure its exception when the VM gave its
    # type, else the failure text (``native_error_result``).
    result: Any
    # Staged writes in receipt order; a deletion is None.
    writes: dict[str, Any]
    events: list[dict[str, Any]]
    chi_used: int
    contract_costs: dict[str, int]
    # The contract cannot run in current chain state (preparation refused it).
    unprepared: bool


def execute_tx(
    environment,
    overlay,
    *,
    sender: str,
    contract_name: str,
    function_name: str,
    kwargs: dict,
    context: dict,
    meter: bool,
    protocol: int,
    charge_fees: bool = False,
    chi_budget: int = 0,
    minimum_chi: int = 0,
    transaction_size_bytes: int = 0,
    protected_keys=(),
    estimate_chi_supplied: int | None = None,
) -> TxRun:
    """Run one call with the code a block runs, over ``environment`` (an LMDB
    environment or pinned read snapshot) and ``overlay`` (a ``BlockState``),
    staging its effects into ``overlay``.

    Use ``environment.snapshot()`` to pin committed data across detached
    execution or estimation rounds. Map resize or environment close expires
    the snapshot; retry the whole query with a fresh snapshot on that fault.

    Pass ``overlay.snapshot()`` to drop them afterwards. ``context`` is the
    call's VM context (``signer``, ``caller``, ``this``, ``entry``,
    ``submission_name``, ``now``, ``block_num``, ``block_hash``,
    ``chain_id``, ``__input_hash``). ``estimate_chi_supplied`` makes the
    call a dry run of a transaction supplying that much chi: its budget is
    reserved (and refunded) as in execution when the sender can pay it,
    otherwise nothing is reserved and the fee is metered from the balance
    the run leaves. ``protocol`` is the protocol of the height the call
    models (``schedule_protocol_for``). A call whose arguments the VM
    boundary refuses fails before execution (status 1, the refusal as its
    result, no chi, nothing staged).
    """
    try:
        coerced_kwargs = coerce_call_kwargs(kwargs)
    except Exception as exc:  # noqa: BLE001 - the refusal is the call's result
        return _refused_call(exc)
    outcome, reason = _execute_tx(
        environment,
        overlay,
        sender=sender,
        contract=contract_name,
        function=function_name,
        kwargs=coerced_kwargs,
        context=context,
        chi_budget=chi_budget,
        minimum_chi=minimum_chi,
        transaction_size_bytes=transaction_size_bytes,
        meter_execution=meter,
        charge_fees=charge_fees,
        protected_keys=list(protected_keys),
        protocol=protocol,
        estimate_chi_supplied=estimate_chi_supplied,
    )
    if outcome is None:
        return _refused_call(ValueError(reason))
    return TxRun(
        status_code=outcome["status"],
        result=native_error_result(
            outcome["status"], outcome["result"], exception=outcome["exception"]
        ),
        writes=dict(outcome["writes"]),
        events=outcome["events"],
        chi_used=outcome["chi_used"],
        contract_costs=outcome["contract_costs"],
        unprepared=outcome["unprepared"],
    )


def _refused_call(error: Exception) -> TxRun:
    """A call whose inputs the VM does not take: it fails before execution."""
    return TxRun(
        status_code=1,
        result=error,
        writes={},
        events=[],
        chi_used=0,
        contract_costs={},
        unprepared=False,
    )


def coerce_call_kwargs(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Keyword arguments of an external call, as the VM receives them.

    They pass through the network's numeric wire rules
    (``normalize_wire_numbers`` then ``decode_wire_numbers``), the same
    encoding a signed transaction carries. This is an off-chain convenience
    for Python callers: an exact ``decimal.Decimal`` becomes a
    ``ContractingDecimal`` (one that needs more than 30 places, or is not
    finite, is refused), and a binary ``float`` is refused. A
    ``decimal.Decimal`` itself never reaches the VM, whose boundary refuses
    it (one number model: int and ContractingDecimal).
    """
    return decode_wire_numbers(normalize_wire_numbers(kwargs))


def render_storage_key_part(value: Any) -> str:
    """Render one V2 hash dimension using the VM's bounded key renderer.

    Apply the external call conversion to collections and exact decimals.
    A tuple supplied as one dimension remains a tuple. The caller splits
    a multidimensional hash key before calling this function.
    """
    normalized = decode_wire_numbers(normalize_wire_numbers(value))
    if isinstance(value, tuple):
        normalized = tuple(normalized)
    return _render_storage_key_part(normalized)


def native_error_result(status_code: int, result: Any, *, exception=None) -> Any:
    """The receipt result of a native execution: the structured exception of
    a failure when there is one, else the value or failure text. Failure
    text is never interpreted: only the VM's structured exception selects a
    type; anything else remains an opaque message."""
    if int(status_code) == 0 or not isinstance(result, str):
        return result
    return _structured_native_exception(exception) or result


_NATIVE_EXCEPTION_TYPES: dict[str, type[BaseException]] = {
    "AssertionError": AssertionError,
    "TypeError": TypeError,
    "ValueError": ValueError,
    "RuntimeError": RuntimeError,
    "Exception": Exception,
    "KeyError": KeyError,
    "IndexError": IndexError,
}


def _structured_native_exception(exception) -> BaseException | None:
    if exception is None:
        return None
    name, args = exception
    exception_type = _NATIVE_EXCEPTION_TYPES.get(name)
    return None if exception_type is None else exception_type(*args)


__all__ = [
    "MAX_STORAGE_KEY_BYTES",
    "NEWEST_RELEASE_PROTOCOL",
    "BlockExecutor",
    "BlockSession",
    "BlockState",
    "LmdbEnvironment",
    "LmdbItems",
    "LmdbMapFullError",
    "LmdbReadSnapshot",
    "LmdbStorageError",
    "StateRootTree",
    "TransactionAdmissionCache",
    "VmIrValidationError",
    "VmRuntimeExecutionError",
    "TxRun",
    "admit_batch",
    "private_fee_admission",
    "private_fee_description",
    "charged_bytes",
    "coerce_call_kwargs",
    "contract_import_failure",
    "decode_account_candidate",
    "decode_and_validate_transaction",
    "decode_transaction_for_proposal",
    "execute_tx",
    "initial_schedule_json",
    "module_load_failure_json",
    "native_error_result",
    "protocol_components",
    "protocol_components_json",
    "render_storage_key_part",
    "required_chi",
    "runtime_info",
    "runtime_info_json",
    "schedule_apply_governance",
    "schedule_check_genesis",
    "schedule_protocol_at",
    "schedule_protocol_for",
    "schedule_status",
    "schedule_status_json",
    "select_proposal",
    "state_root_leaf_hash",
    "stored_value_bytes",
    "supports_execution_policy",
    "validate_module_ir",
    "validate_module_ir_json",
    "validate_nonce",
    "validate_storage_key",
    "validated_chi_minimums",
    "validated_chi_rate",
    "verify_account_proof",
]
