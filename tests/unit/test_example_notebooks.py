"""Every example notebook runs against the current package."""

import pytest

from examples.validate_notebooks import execute_notebook, iter_notebooks


@pytest.mark.parametrize("path", list(iter_notebooks()), ids=lambda path: path.stem)
def test_example_notebook_runs(path):
    execute_notebook(path)
