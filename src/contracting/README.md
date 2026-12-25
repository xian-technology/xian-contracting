# contracting

## Purpose

This package is the core Xian contract toolkit. It compiles authored contract
source, builds source-plus-IR artifacts for inspection, provides the local test
harness, manages contract storage, and lists the names the contract stdlib offers.

## Contents

- `artifacts/`: public source compiler, artifact builder, and validator; each
  call delegates to the Rust compiler core (`xian_compiler_core`) after checking
  its host catalog against this runtime's host bindings
- `compiler/`: public compiler import surface
- `local/`: `ContractingClient` facade used by tests, tools, and local callers
- `compilation/`: Python compiler adapters and conformance checks; the language
  rules and lists, canonical parsing and IR lowering live in `xian-compiler-core`
- `execution/`: shared native host context and execution errors
- `storage/`: LMDB-backed driver and ORM objects
- `stdlib/`: manifest of the builtins and modules contracts can use; the Rust
  VM implements them
- `contracts/`: built-in submission contract source and bundled assets
- `constants.py` and `names.py`: shared runtime constants and contract-name
  validation
- `runtime_features.py`: checks and normalizes the runtime features of a chain

```mermaid
flowchart LR
  Client["ContractingClient"] --> Artifacts["artifacts"]
  Client --> Compilation["compilation"]
  Client --> Execution["execution"]
  Execution --> Storage["storage"]
  Execution --> Stdlib["stdlib"]
  Compilation --> Artifact["canonical source + Xian VM IR"]
  Artifacts --> Artifact
  Artifact --> Execution
  Contracts["built-in contracts"] --> Execution
```

## Notes

Every contract call runs in the Rust VM (`xian_vm_core.execute_tx` for the
local client), V2 only. V1 compilation, IR validation and stored-value encoding
serve migration and archival tooling; V1 execution and historical Python
observers use pinned archived packages.

This package is consensus-sensitive. Changes to compilation output, metering,
storage encoding, import restrictions, event semantics, or stdlib behavior can
be protocol-affecting and need targeted regression coverage.
