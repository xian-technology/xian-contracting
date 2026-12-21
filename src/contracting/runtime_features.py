from __future__ import annotations

from collections.abc import Mapping
from typing import Any

RUNTIME_FEATURE_ZK = "zk"
RUNTIME_FEATURE_MATRICT = "matrict"
SUPPORTED_RUNTIME_FEATURES = frozenset({RUNTIME_FEATURE_ZK, RUNTIME_FEATURE_MATRICT})
RUNTIME_FEATURE_STATE_PREFIX = "__runtime_features."

DEFAULT_CHAIN_RUNTIME_FEATURES = {
    RUNTIME_FEATURE_ZK: False,
    RUNTIME_FEATURE_MATRICT: False,
}


def runtime_feature_state_key(feature: str) -> str:
    _assert_supported_feature(feature)
    return f"{RUNTIME_FEATURE_STATE_PREFIX}{feature}"


def normalize_runtime_features(
    features: Mapping[str, Any] | None = None,
    *,
    default: Mapping[str, Any] | None = None,
) -> dict[str, bool]:
    resolved = {
        feature: _coerce_runtime_feature_value(value, feature=feature)
        for feature, value in (default or DEFAULT_CHAIN_RUNTIME_FEATURES).items()
        if feature in SUPPORTED_RUNTIME_FEATURES
    }
    for feature, value in (features or {}).items():
        _assert_supported_feature(feature)
        resolved[feature] = _coerce_runtime_feature_value(value, feature=feature)
    for feature, value in DEFAULT_CHAIN_RUNTIME_FEATURES.items():
        resolved.setdefault(feature, value)
    return resolved


def _assert_supported_feature(feature: str) -> None:
    if feature not in SUPPORTED_RUNTIME_FEATURES:
        raise ValueError(f"unsupported runtime feature {feature!r}")


def _coerce_runtime_feature_value(value: Any, *, feature: str) -> bool:
    if isinstance(value, bool):
        return value
    if feature == RUNTIME_FEATURE_MATRICT:
        raise ValueError("runtime feature matrict must be a boolean")
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes", "on"}:
            return True
        if normalized in {"false", "0", "no", "off"}:
            return False
    if isinstance(value, int) and value in {0, 1}:
        return bool(value)
    raise ValueError(f"runtime feature {feature!r} must be a boolean")
