"""Runtime features normalized against the chain defaults."""

import pytest

from contracting.runtime_features import normalize_runtime_features


def test_features_are_normalized_with_the_chain_defaults():
    assert normalize_runtime_features({"zk": "false"}) == {"matrict": False, "zk": False}


def test_an_unsupported_feature_is_refused():
    with pytest.raises(ValueError, match="unsupported runtime feature"):
        normalize_runtime_features({"nope": True})
