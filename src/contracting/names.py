from __future__ import annotations

# The compiler core owns the contract-name rule.
from xian_compiler_core import MAX_CONTRACT_NAME_BYTES as MAX_CONTRACT_NAME_LENGTH
from xian_compiler_core import is_safe_contract_name


def assert_safe_contract_name(name: object) -> str:
    assert isinstance(name, str) and name != "", "Contract name must be a non-empty string."
    assert len(name) <= MAX_CONTRACT_NAME_LENGTH, (
        f"Contract name length exceeds {MAX_CONTRACT_NAME_LENGTH} characters!"
    )
    assert is_safe_contract_name(name), (
        "Contract name must start with a lowercase ASCII letter and contain "
        "only lowercase ASCII letters, digits, and underscores."
    )
    return name
