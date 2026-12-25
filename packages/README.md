# Packages

## Purpose

This folder contains smaller publishable packages shared by the Xian runtime
and node stack. They stay separate so `xian-tech-contracting` can depend on
small, purpose-built packages instead of growing one monolithic runtime.

## Contents

- `xian-contract-abi/`: identifier rules shared by contract compilation and transaction admission
- `xian-numeric/`: exact V2 decimal input grammar and bounds shared by the Rust compiler and VM
- `xian-runtime-types/`: deterministic shared value types and encoding
- `xian-accounts/`: shared signing and account primitives
- `xian-compiler-core/`: shared Rust/WASM compiler core, published as
  `xian-tech-compiler-core`
- `xian-fastpath-core/`: Rust crate with transaction wire decoding and the static
  admission rules; `xian-vm-core` links it and exposes admission to the node
- `xian-matrict/`: fixed experimental MatRiCT+ n50 verifier shared by the node and the
  wallets; [PROTOCOL.md](xian-matrict/PROTOCOL.md) describes the wire record and the proof
- `wasm-release.toml`: Cargo settings of the two browser builds
- `xian-vm-core/`: native `xian_ir_v1` validation (V1 and V2) and the V2
  execution engine (blocks and single calls), published as `xian-tech-vm-core`;
  its `npm/` folder builds the engine as WebAssembly (`@xian-tech/vm`, an
  in-memory chain for browsers)

```mermaid
flowchart LR
  Contracting["xian-tech-contracting"] --> RuntimeTypes["xian-runtime-types"]
  Contracting --> Compiler["xian-compiler-core"]
  Contracting --> VM["xian-vm-core"]
  ABCI["xian-abci"] --> VM
  VM --> MatRiCT["xian-matrict"]
  VM --> Fastpath["xian-fastpath-core"]
  SDK["xian-py"] --> Accounts["xian-accounts"]
  Compiler --> Numeric["xian-numeric"]
  VM --> Numeric
  VM --> Compiler
```

## Notes

Keep these packages small and purpose-built. Shared code belongs here only when
it has a clear runtime/node boundary and an independent package surface.

`xian-vm-core` links the compiler as a Rust library. The Python compiler
wheel exports a separate native module. Build each package in its own Cargo
target directory so their native artifacts remain distinct.

The compiler and VM freeze the [RustPython lexer character classes and
character names](xian-compiler-core/patches/README.md).
The VM and MatRiCT share a [Hax extraction patch](xian-matrict/patches/README.md).
Audit all four tracked Rust locks with `cargo audit --deny warnings`.
The local path packages are covered by the source commit. Review their
contents separately because Cargo records no registry checksum for them.

## License

Xian-authored code in these packages is MIT licensed. The MatRiCT+ C reference
is 0BSD. Its portable AES implementation carries Thomas Pornin’s MIT notice.
The native VM also vendors LMDB under OLDAP-2.8. The VM wheel includes all
three notices. The repository root and `src/contracting` are GPL-3.0-only.
The `test_mit_packages_independent.py` suite checks that these packages have
no runtime dependency on `contracting`.
