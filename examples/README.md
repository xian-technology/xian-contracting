# Examples

## Purpose

Jupyter notebooks that teach contracts step by step with `ContractingClient`.

## Contents

- `01 A very simple Counter contract.ipynb` — a first contract
- `02 Ingredients of a Smart Contract.ipynb` — the parts of a contract
- `03 Interacting with the Client.ipynb` — deploying and calling from Python
- `04 Standard Library and Extending Contracting.ipynb` — the standard library
- `05 Imports and Advanced Data Storage.ipynb` — calling other contracts and storing data
- `Rock Paper Scissors Tutorial.ipynb` — a complete game
- `validate_notebooks.py` — runs the code of every notebook

## Notes

- Notebooks submit contracts as source strings, so they do not depend on reading the source
  of a live notebook cell.
- Contract names are lowercase and start with `con_`.
- Contract source is read through `__source__`. The executable VM IR is stored as
  `__xian_ir_v1__`.
- Outputs are cleared in git, so the notebooks stay easy to review and rerun.

Open them in Jupyter, or check the code cells without it:

```bash
uv run python examples/validate_notebooks.py
```

The script runs the code cells of each notebook in order, in a fresh namespace, and stops
at the first error.
