# xian-contracting

[![CI](https://github.com/xian-technology/xian-contracting/actions/workflows/validate.yml/badge.svg)](https://github.com/xian-technology/xian-contracting/actions/workflows/validate.yml)
[![PyPI](https://img.shields.io/pypi/v/xian-tech-contracting.svg)](https://pypi.org/project/xian-tech-contracting/)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](https://github.com/xian-technology/xian-contracting/blob/main/LICENSE)

`xian-contracting` is where Xian smart contracts are compiled and executed. It
holds the contract compiler, the native Xian VM, and a local test harness that
runs contracts on your machine exactly as validators run them.

The PyPI package
[`xian-tech-contracting`](https://pypi.org/project/xian-tech-contracting/) is
imported as `contracting`. The packages under [`packages/`](https://github.com/xian-technology/xian-contracting/blob/main/packages/README.md)
(compiler, VM, runtime types, accounts) are released on their own and used by the
node and the SDKs. To learn the contract language, start with the
[smart contract documentation](https://docs.xian.technology/smart-contracts/).

## Overview

```mermaid
flowchart LR
  Source["Contract source"] --> Compiler["Compiler and linter"]
  Compiler --> Artifact["Profile-tagged Xian IR"]
  Artifact --> VM["Native VM under the selected chain profile"]
  Executor["Local harness"] --> VM
  VM --> Storage["Deterministic storage"]
  VM --> Stdlib["Host bridge"]
  VM --> Events["LogEvent output"]
  Packages["Side packages"] --> VM
```

The chain's VM profile defines network execution. Fresh networks use
`xian_vm_v2`. The repo covers:

- compiling and linting contract source, and building and validating Xian VM IR
- native execution, metering and import restrictions
- storage drivers and encoding
- the contract-side standard library
- local clients for tests and tooling
- compatibility fixtures for historical chains

## Quick Start

You need Python 3.14, [uv](https://docs.astral.sh/uv/) and, for a source
checkout, a Rust toolchain.

```bash
uv add xian-tech-contracting   # in your project
uv sync                        # or, in this checkout
```

Compile a contract and run it on the native VM:

```python
from decimal import Decimal
from tempfile import TemporaryDirectory

from contracting.local import ContractingClient

contract_source = "@export\ndef half(amount: decimal):\n    return amount / 2"

with TemporaryDirectory() as home:
    with ContractingClient(storage_home=home) as client:
        client.submit(contract_source, name="con_math")
        result = client.get_contract_proxy("con_math").half(amount=Decimal("0.25"))
        assert result == Decimal("0.125")
```

## Testing Contracts Locally

`ContractingClient` compiles deployments and executes constructors, exported
functions and cross-contract calls. `submit` accepts source text or a Python
function that contains the contract definition. Pass fractional inputs as
`decimal.Decimal`.

- The client supports only `xian_vm_v2`, the profile of fresh-chain validators. It
  rejects an explicit V1 profile or a V1 driver with `ValueError`.
- Use a fresh storage directory for each test. With no `storage_home` or `driver`,
  the client refuses to open a default store marked with a node's execution
  policy. Keep test paths away from node data: `flush()` clears the entire
  selected store.
- If `submission` is missing and a supplied `driver` has pending writes,
  the client raises `ValueError` without changing the driver. Call
  `driver.commit()` or `driver.rollback()` first, or pass
  `submission_filename=None` to skip automatic installation. Once
  `submission` exists, opening another client leaves pending changes alone.
- `driver.iter_items(prefix, key_filter=...)` merges pending changes before
  calling the filter once per key in sorted order. A pending deletion hides
  the key. `driver.delete_contract(name)` immediately removes the contract
  from disk and clears its pending writes and transaction journal entries.
- If `driver.restore_state()` or `driver.attach_pending_state()` raises
  because a saved block is incomplete, the current block remains intact.
- A driver records event data and transaction writes at the time of the
  call. Reusing the input for a preview leaves earlier records intact.
- To preview several calls, use `with client.raw_driver.discarding_changes():`.
  Each local call sees earlier successful writes in the preview. Leaving
  the block restores the pending state, even if a call raises. A preview
  inside a system hook adds no events to the block's system receipt.
  Keep commits outside the block and use only one preview scope at a time.
- Pass `now=...` on a proxy call to override the client's clock for that
  call. A time supplied in the call's `environment` takes precedence.
  If the export declares a parameter named `now`, the keyword supplies
  that argument instead.
- A local `Hash` rejects slices in any key position. Use `ledger.all()`
  to read all values or `ledger.all(account)` to read a prefix.
- A top-level tuple in `ledger[account, key]` selects two dimensions.
  Collection-valued V2 dimensions use the VM's renderer, so a list
  such as `[Decimal("2.00"), b"'"]` reaches the same slot locally and
  through an exported function. Existing entries created with Python's
  previous spelling are left in place.
- Local `Variable` and `Hash` objects capture their defaults at declaration.
  Each missing read gets its own copy, including collections inside tuples.
  To keep a change, call `variable.set(value)` or assign `ledger[key] = value`.
- Local `ContractingSet` and `ContractingFrozenSet` use V2 equality.
  Supply a list such as `[True, 1]` to keep both members. A Python
  built-in set merges them before the wrapper receives them.
- Every contract call runs in the Rust VM. The Python package does not execute
  contracts through CPython.

The [testing guide](https://docs.xian.technology/smart-contracts/testing/) shows
complete test suites.

## Compiling Without a Node

```python
from contracting.artifacts import build_contract_artifacts

artifacts = build_contract_artifacts(module_name="con_math", source=contract_source)
```

`build_contract_artifacts` and `compile_contract_source` both call the Rust
compiler core, so a tool that only compiles can depend on
`xian-tech-compiler-core` alone. Local clients use the same compiler and accept no
`compiler=` override. Artifacts are for diagnostics and CI; a deployment always
submits source.

`build_compiler_fixture_from_path` reads UTF-8 files with their original
line endings so you can verify the artifact against the file as written.

For source-only inspection, `contracting.compilation.parser.methods_for_contract`
lists module exports with their declared arguments, including keyword-only
and variadic parameters. `variables_for_contract` finds module-level
`Variable` and `Hash` declarations before or after functions. Both can read
compiler-accepted source with a leading byte order mark or literal nulls.

### Compiler limits

| Limit | Value |
| --- | --- |
| Source size | 128 KiB |
| Syntax nodes and depth | 50,000 nodes, depth 64 |
| Tokens | 100,000 in total, 4,096 on one logical line |
| Canonical IR JSON | 1 MiB |
| Contract-handle inference | 512 passes |
| Whole-program analysis | 1,000,000 counted work units |

Every binding returns the same `xian.limit.*` diagnostic. A deployment pays
15,000,000 raw chi plus 100 per submitted source byte before its source is
compiled, so a source that fails to compile pays for its compilation too.

## Historical Chains

V1 compilation, IR validation and stored-value encoding remain for migration and
archival tooling. Current code does not execute V1 contracts; use the pinned older
release for that. The [compatibility guide](https://github.com/xian-technology/xian-contracting/blob/main/tests/compatibility/README.md) has the
pinned observations and how they were captured. For historical private payment
records, use the [archived wallet tooling](https://github.com/xian-technology/xian-contracting/blob/main/docs/HISTORICAL_PRIVATE_NOTES.md).

## Principles

- **Contracts use Python syntax, but are not general Python.** Execution rules
  are consensus-sensitive and narrower than the host language on purpose.
- **Consensus parity comes first.** Metering, storage encoding, import
  restrictions and runtime helpers must match across all validators.
- **The Xian VM is the execution target.** Validators accept cleartext source and
  derive canonical IR themselves before they store a contract.
- **Diagnostics refer to submitted source.** Ranges use one-based lines and
  zero-based Unicode character columns in the original input.
- **Public calls use wire identifiers.** Export names and their named arguments
  start with an ASCII letter and contain only ASCII letters, digits or
  underscores.
- **Compilation is bounded.** Limits are counted, not timed, so every machine
  stops at the same point.
- **Stay scoped.** Built-in helpers serve the execution model. They do not grow
  into a general convenience framework.
- **No node orchestration.** Operator workflow, genesis distribution and
  containers belong in `xian-abci`, `xian-cli` and `xian-stack`.
- **Security-sensitive.** Favor small, well-tested changes. A fix that changes
  execution semantics comes with regression tests.

## Key Directories

- `src/contracting/` — the Python package
  - `artifacts/` — source compiler, artifact builder and validator
  - `compilation/`, `compiler/` — compiler and linter logic, and the public
    import surface
  - `execution/` — shared native host context and execution errors
  - `local/` — `ContractingClient` for tests and tooling
  - `storage/` — drivers, ORM helpers, encoder and LMDB-backed state
  - `stdlib/` — contract-side standard library
  - `contracts/` — package-local contracts such as the built-in submission
    contract
- `packages/` — `xian-accounts`, `xian-compiler-core`, `xian-runtime-types` and
  `xian-vm-core`, which are released independently, and the Rust-only crates
  `xian-numeric`, `xian-contract-abi` (wire identifiers), `xian-fastpath-core`
  (transaction admission) and `xian-matrict` (experimental private XIAN)
- `tests/` — unit, integration, security, performance, compatibility and
  determinism suites
- `examples/` — notebook walk-throughs and a script that validates them
- `scripts/` — audit, fixture and release validation tools
- `docs/` — architecture, invariants, compiler release and backlog

## Validation

```bash
uv sync --group dev
uv run ruff check .
uv run ruff format --check .
uv run pytest --cov=contracting --cov-report=term-missing --cov-report=xml
```

The default `pytest` run leaves out the larger corpus marked `optional_native`.
The release gate runs it, together with compiler-core and VM checks, the WASM
compiler build, parity and fuzz coverage, and the Rust package checks:

```bash
./scripts/validate-release.sh
```

If you change metering, tracing, storage encoding or import restrictions, treat
the change as consensus-sensitive and run the relevant `tests/security/` and
`tests/integration/` paths explicitly.

The [determinism campaign](https://github.com/xian-technology/xian-contracting/blob/main/tests/determinism/README.md) compares exact metered
results across fresh processes and platforms, with generated stateful programs,
rollback and reopen checks. Run a larger local campaign with:

```bash
uv run --no-sync python -m tests.determinism.campaign \
  --output .artifacts/determinism-run --seed 20261103 --generated 256 --extended
```

The [published application corpus](https://github.com/xian-technology/xian-contracting/blob/main/tests/compatibility/applications/README.md)
pins token, nameservice, staking and DEX workflows over unchanged V1 sources. Its
observer runs only with the pinned older release; the current suite keeps the
provenance checks.

## Related Docs

- [AGENTS.md](https://github.com/xian-technology/xian-contracting/blob/main/AGENTS.md) — guidance for AI agents and contributors
- [docs/README.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/README.md) — index of internal design notes
- [docs/ARCHITECTURE.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/ARCHITECTURE.md) — components and dependency direction
- [docs/BACKLOG.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/BACKLOG.md) — open work and follow-ups
- [docs/RUST_COMPILER_CORE.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/RUST_COMPILER_CORE.md) — the compiler core
- [docs/COMPILER_RELEASE.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/COMPILER_RELEASE.md) — compiler package validation and publish order
- [docs/SAFETY_INVARIANTS.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/SAFETY_INVARIANTS.md) — invariants the runtime must preserve
- [docs/COMPILE_TIME_EXTENDS.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/COMPILE_TIME_EXTENDS.md) — contract import and extends model
- [docs/EXECUTION_BACKLOG.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/EXECUTION_BACKLOG.md) — execution-engine follow-ups
- [docs/HISTORICAL_PRIVATE_NOTES.md](https://github.com/xian-technology/xian-contracting/blob/main/docs/HISTORICAL_PRIVATE_NOTES.md) — historical wallet recovery

## License

`src/contracting`, published as `xian-tech-contracting`, derives from Lamden's
contracting and is licensed under the GNU General Public License, version 3 only
(`GPL-3.0-only`). The repository as a whole is GPL-3.0-only as well; see
[LICENSE](https://github.com/xian-technology/xian-contracting/blob/main/LICENSE). Copyright the Lamden authors and Xian Technology.

Xian-authored code in the shared packages is MIT licensed. The native VM also
links the 0BSD MatRiCT+ reference and vendors LMDB under OLDAP-2.8. The packages
have no runtime dependency on `xian-tech-contracting`. See the
[package notices](https://github.com/xian-technology/xian-contracting/blob/main/packages/README.md#license).
