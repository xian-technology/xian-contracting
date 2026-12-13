# Central Rust/WASM Compiler Architecture

This document defines the architecture for contract compilation. Standalone
tools default to the fresh-chain execution profile, `xian_vm_v2`.

The Rust compiler core is authoritative for source validation and compilation.
The SDKs, CLI, browser IDE, CI, and node admission use the same compiler through
native bindings or WebAssembly.

Launch-readiness status is tracked in
`../xian-meta/docs/COMPILER_RUNTIME_LAUNCH_STATUS.md`. This document defines
the compiler architecture and authority criteria; the xian-meta page reconciles
those criteria with the current VM/runtime implementation state and release
tags.

## Goals

- Make `source -> normalized source -> profile-tagged IR` one canonical
  implementation used by validators and tooling.
- Keep the offline artifact contract stable:
  - `format = xian_contract_artifact_v1`
  - `module_name`
  - `vm_profile = xian_vm_v2` by default, or `xian_vm_v1` for explicit compatibility tests
  - `source`
  - `vm_ir_json`
  - `hashes.source_sha256`
  - `hashes.vm_ir_sha256`
- Give every public surface the same compiler behavior:
  - `xian_compiler_core` (Python) and `@xian-tech/compiler` (WASM)
  - `contracting.artifacts.compile_contract_source(...)` and
    `build_contract_artifacts(...)` (thin delegations)
  - node-side `source -> IR` deployment admission
  - `xian contract build-artifacts ...` and `xian-linter`
  - `xian-ide-web` and `xian-playground-web` lint/diagnostics
- Keep compiler output reproducible across operating systems, CPU
  architectures, Python versions, Node versions, and browsers.
- Retire the Python compiler from public and consensus surfaces after the Rust
  compiler is authoritative; do not keep two production compilers.

## Non-Goals

- Do not revive the Python VM.
- Do not implement a separate JavaScript compiler.
- Do not trust client-supplied IR for deployment.
- Do not make arbitrary CPython behavior the language spec. Xian contracts are a
  deterministic Python-like subset owned by Xian.
- Do not require SDKs, wallets, or browser clients to submit IR artifacts.

## Current State

The Rust `xian-compiler-core` package under `packages/xian-compiler-core/`
provides the compiler. The standalone linter and VM link it directly.
`xian contract build-artifacts` and `contracting.artifacts` use the Python
binding (`xian_compiler_core`). The browser apps and xian-js use its WASM
build (`@xian-tech/compiler`).

The crate owns everything between source and artifact: normalization, the
deploy pair (`compile_contract_source`: normalized source plus canonical IR,
which vm-core's deploy path and the contracting driver use), artifact assembly
and hashing, artifact validation including the expected execution profile, and
the profile constants. `contracting.artifacts` only adds a check that the native
host catalog matches the contract runtime's host bindings. Python and WASM
artifacts are byte-identical because both bindings serialize the same Rust
value. Structural IR validation stays in vm-core
(`xian_vm_core.validate_module_ir_json`), the VM's own admission rules; the
compiler does not duplicate them.

Current behavior:

- parses source through `rustpython-parser`
- normalizes source with Xian-owned Rust formatting
- runs lint and VM compatibility checks
- lowers accepted source to canonical profile-tagged JSON IR
- builds `xian_contract_artifact_v1` artifacts for offline inspection
- validates artifact shape, hashes, normalized source, and canonical compiler
  output for offline consumers. When given the original input, the validator
  also checks that it normalizes to the source recorded in the artifact.

Public compiler APIs use the Rust compiler. The Python facade supports source
normalization, diagnostics and IR/artifact tooling; it does not expose CPython
AST or bytecode compilation through `parse`, `compile` or `parse_legacy_runtime`.
V1 compilation and IR validation remain for archival tooling and migration;
current code executes only V2.

Validators compile submitted source in the Rust VM's deployment host and
persist the canonical IR. Python and JavaScript SDKs submit cleartext source. The
browser IDE submits source through the wallet provider and uses the WASM
compiler for diagnostics and optional artifact inspection.

Read the V2 admission revision from
`compiler_version()["admission_revisions"]["xian_vm_v2"]` in the selected Python
build. The compiler lowers `crypto.verify_ml_dsa_65` to a metered host call and scans f-strings using
UTF-8 byte offsets and records zero-based Unicode character columns in their
canonical IR spans.

Compiler admission uses fixed consensus defaults across every binding:

- 131,072 UTF-8 source bytes
- 50,000 statement/expression syntax nodes
- syntax nesting depth 64
- 100,000 lexical tokens
- 4,096 tokens on one logical line, where an f-string counts one token per
  character of its content (the expressions inside it reach the parser as one
  string token; counting them bounds their nesting before parsing)
- 1 MiB canonical IR JSON
- 512 contract-handle inference passes

Limit failures use stable `xian.limit.*` diagnostics before deployment work is
accepted.

## Compiler Integration

```mermaid
flowchart LR
  Source["Contract source"] --> Core["xian-compiler-core (Rust)"]
  Core --> Artifacts["offline artifacts"]
  Core --> Py["Python binding"]
  Core --> Js["JS/WASM package"]
  Core --> Cli["xian-cli artifact checks"]
  Core --> Ide["xian-ide-web diagnostics"]
  Core --> Node["validator deployment admission"]
  Py --> Contracting["xian-contracting public APIs"]
  Contracting --> XianPy["Optional Python SDK compiler helpers"]
  Js --> XianJs["Optional JavaScript SDK compiler helpers"]
  Cli --> CI["CI/release artifact builds"]
  Source --> Submit["submission.submit_contract(code)"]
  Submit --> Node
```

## Package Layout

Recommended first layout inside `xian-contracting`:

- `packages/xian-compiler-core/`
  - Rust library crate.
  - Owns parser, normalizer, diagnostics, lowerer, artifact builder, and
    source/IR/hash validation.
  - No filesystem, network, wall-clock time, randomness, or host callbacks.
- `packages/xian-vm-core/`
  - Continues to own VM execution and IR structural validation; artifact
    validation belongs to the compiler core.
  - May share schema constants with compiler core. If sharing grows, extract a
    tiny `xian-contract-schema` crate instead of creating circular ownership.
- `packages/xian-compiler-core/python/`
  - PyO3/maturin binding published as an importable native module.
  - `contracting.artifacts` delegates here once parity is proven.
- `packages/xian-compiler-core/npm/`
  - WASM package published as `@xian-tech/compiler`.
  - Browser and Node entrypoints use the same compiled core.

The public package names can be adjusted before release, but the ownership
boundary should stay: compiler core owns compilation; SDKs only adapt inputs and
outputs.

### Core Module Boundaries

The Rust core should stay small by keeping each layer explicit:

- `source`: immutable `module_name + source + vm_profile` input units.
- `diagnostic`: stable structured diagnostics used by IDEs, SDKs, and tests.
- `artifact`: `xian_contract_artifact_v1` builder/validator, hash rules, and
  IR identity checks.
- `fixture`: executable compiler-spec records generated from the current Python
  compiler and consumed by the Rust test suite.
- `compiler`: SDK-facing options, diagnostics entrypoint, and version metadata.
- `frontend`: deterministic parser adapter and syntax diagnostics for the Xian
  contract language subset. The first implementation uses `rustpython-parser`
  behind an opaque `ParsedModule` type so SDK APIs do not depend on that crate.
- `syntax`: compact Xian-owned syntax tree plus conversion diagnostics. It
  accepts only the Xian contract subset that later lint, normalization, and
  lowering stages should understand.
- `lint`: semantic rules over `SyntaxModule`, including decorators, exported
  function signatures, ORM assignment invariants, restricted names, imports, and
  disallowed builtins.
- `normalize`: deterministic canonical source formatting over `SyntaxModule`,
  independent of Python, Node, browser, OS, or locale.
- `lower`: `SyntaxModule`-to-`xian_ir_v1` lowering, host dependency discovery,
  and structural artifact payload generation with bounded host-surface metadata.

The first implementation slice deliberately avoids a temporary hand-written
parser. RustPython gives us a real Python grammar now, while the opaque parsed
module keeps that choice replaceable if dependency size or grammar control later
argues for an in-house parser.

## Public APIs

The Python binding exposes these operations. The
[WASM package reference](../packages/xian-compiler-core/npm/README.md)
lists the corresponding JavaScript exports.

```text
compile_contract_source(module_name, source, *, vm_profile=None) -> canonical_source_and_ir
compile_contract_artifact(module_name, source, *, vm_profile=None) -> artifact
validate_contract_artifact(module_name, artifact, *, input_source=None, vm_profile=None) -> canonical_source_and_ir
diagnose_contract(module_name, source, *, vm_profile=None) -> diagnostics
normalize_source(module_name, source, *, vm_profile=None) -> normalized_source
lower_source_to_ir(module_name, source, *, vm_profile=None) -> vm_ir
lower_source_to_ir_json(module_name, source, *, vm_profile=None) -> vm_ir_json
describe_vm_host_surface() -> host catalog metadata
compiler_version() -> version metadata
```

`vm_profile` defaults to `xian_vm_v2` for compilation and diagnostics. Select
`xian_vm_v1` explicitly for V1 fixtures. Artifact validation can enforce an
expected profile and, when supplied, the original input source.

There is no lint switch: lint rules are part of admission and always run. An
unknown option (for example `lint`) is rejected.
After a successful V2 compile, `diagnose_contract` also checks names used as
standalone statements. It flags undeclared names at their authored source
range. It recognizes function names, imports, locals, and runtime bindings.

Limits are not caller-configurable. They are consensus defaults published in
compiler version metadata so tooling can report the validator boundary without
creating a looser alternate policy.

Diagnostics must be deterministic and structured:

```json
{
  "severity": "error",
  "code": "xian.syntax.unsupported_lambda",
  "message": "lambda expressions are not supported",
  "range": {
    "start_line": 12,
    "start_column": 8,
    "end_line": 12,
    "end_column": 24
  }
}
```

The browser IDE should use diagnostics directly for editor markers instead of
parsing exception strings.

## SDK And Tooling Integration

### Python

Compile-only tools import the binding directly:

```python
import xian_compiler_core

artifact = xian_compiler_core.compile_contract_artifact("con_counter", source)
pair = xian_compiler_core.compile_contract_source("con_counter", source)
xian_compiler_core.validate_contract_artifact(
    "con_counter", artifact, vm_profile=xian_compiler_core.DEFAULT_VM_PROFILE
)
```

`contracting.artifacts` (`compile_contract_source`, `build_contract_artifacts`,
`validate_contract_artifacts`, `diagnose_contract_source`) keeps the same
operations for runtime code and delegates each call to the binding. `xian-py deploy_contract(...)` and `submit_contract(...)` submit
source directly; validators compile and persist canonical IR.

### JavaScript

SDK and browser tooling can build an offline artifact:

```ts
import { compileContractArtifactJson } from "@xian-tech/compiler";

const artifact = JSON.parse(compileContractArtifactJson("con_counter", source));
```

For network deployment, the SDK submits the source:

```ts
await client.deployContract({
  name: "con_counter",
  source,
  signer
});
```

Internally this submits source as `code` to `submission.submit_contract`.
Client-side artifact compilation remains an offline utility for CI and
inspection, not a network deployment payload.

### CLI

`xian contract build-artifacts` remains the offline artifact builder. It calls
`xian_compiler_core.compile_contract_artifact` directly; the CLI still installs
`xian-tech-contracting` through `xian-tech-abci` for node init and genesis.

`xian client tx submit-source` is the signed network submitter.

### xian-ide-web

The IDE imports `@xian-tech/compiler` directly:

1. the check action calls `diagnoseContractJson`
2. optional artifact inspection calls `compileContractArtifactJson`
3. wallet submission sends source as `code`
4. diagnostics are rendered from structured ranges

Source deployment and compiler-backed diagnostics are implemented. A visible
compiler provenance/debug surface remains optional follow-up IDE work.

### Nodes

Nodes must reject submitted deployment artifacts. Native deployment uses the
same Rust core to compile submitted `code` to canonical source plus
`vm_ir_json`.

That compilation must be bounded and explicit. It is an admission/deployment
check, not contract execution.

## Determinism Requirements

- Canonical JSON output must use one stable key ordering and whitespace policy.
- Hashes must be computed from canonical source and canonical IR bytes.
- No behavior may depend on locale, current time, host filesystem, environment
  variables, Python version, Node version, browser engine, or OS path rules.
- Compiler diagnostics must be stable enough for tests and IDE markers.
- Resource limits must produce deterministic errors instead of panics or host
  crashes.

## Original Migration Plan

1. Freeze the source-to-IR contract.
   - Document canonical source and canonical JSON IR settings.
   - Keep `xian_contract_artifact_v1` stable as an offline inspection format.

2. Build an executable compiler spec.
   - Add a fixture format that stores input source, expected normalized source,
     expected `vm_ir_json`, expected hashes, diagnostics, and rejection reason.
   - Generate fixtures from the current Python compiler.
   - Include authored contracts from core, configs, DEX, stable protocol,
     shielded flows, governance, token factory, and small language probes.

3. Implement Rust compiler core behind the fixtures.
   - Start with parser, diagnostics, normalization, then lowering.
   - Use the current Python compiler only as the parity oracle during migration.
   - Require byte-identical canonical source and IR before switching authority.

4. Add bindings.
   - Python binding through PyO3/maturin.
   - Browser/Node package through WASM.
   - Keep binding layers thin and test them against the same fixture corpus.

5. Integrate consumers.
   - `contracting.artifacts` delegates to Rust. Done.
   - `xian-py deploy_contract` stays unchanged externally. Done.
   - `xian-js deployContract` becomes available. Initial SDK surface done.
   - `xian-ide-web` compiles with browser-local WASM diagnostics and deploys source. Done.
   - `xian-cli` builds artifacts through the same public API. Done.

6. Switch authority and retire the old compiler from public surfaces.
   - Rust output and diagnostics are canonical. Done.
   - Python compiler implementation is retained only for the local harness and
     historical audit tooling. Done for public compiler/linter/node surfaces.
   - Five-node E2E deployments must pass using source submissions and
     validator-derived IR before this step is complete.

## Validation Gates

The Rust compiler authority is validated by:

- the shared fixture corpus is byte-identical for accepted contracts across
  Rust, Python, WASM/JavaScript, linter, and node admission
- rejected contracts produce fixture-identical stable diagnostics across the
  same surfaces
- deterministic source, token, syntax-node, and syntax-depth bounds are
  enforced by the core before node deployment admission
- `xian-cli` can build artifacts for offline inspection and submit source
- `xian-ide-web` can diagnose in browser and deploy source via wallet provider
- node-side deployment compiles source and rejects client-supplied artifacts
- five-node E2E deployment flows pass with validator-derived IR

## Risks And Decisions

- Parser choice is the biggest early decision. Reusing a Rust Python parser may
  speed up migration, but the accepted language must still be Xian-owned and
  explicitly restricted.
- Source normalization must be frozen before authority switches. Matching
  CPython `ast.unparse` forever is not a good long-term spec.
- WASM package size and initialization time matter for `xian-ide-web`; the core
  should stay dependency-light.
- Node-side compilation is the deployment authority and costs deployment
  admission time. It should stay bounded and measured.
- The Python local harness transformer is not a consensus compiler. New public
  tooling must call the Rust compiler rather than extending that transformer.

## Original First Implementation Slice

Do not begin by rewriting the whole compiler.

The first slice should be:

1. define the compiler fixture JSON schema
2. add a command to generate fixtures from the current Python compiler
3. add Rust test scaffolding that reads those fixtures
4. implement enough Rust parser/lowerer behavior to pass the smallest fixtures
5. add WASM packaging only after the core test harness is credible

That makes the current compiler behavior executable and gives the Rust rewrite a
clear definition of done.

The first fixture/spec slice lives in:

- `docs/compiler_fixture_v1.schema.json`
- `scripts/generate_compiler_fixtures.py`
- `src/contracting/compiler/fixtures.py`
- `packages/xian-compiler-core/`
