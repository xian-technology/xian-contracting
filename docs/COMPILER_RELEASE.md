# Compiler Package Release

This checklist keeps the central Rust compiler as one packaged dependency for
Python, JavaScript, the CLI, and the browser IDE.

## What Users Should Need

End users of `xian-tech-contracting`, `xian-py`, `xian-cli`, `xian-js`, and
`xian-ide-web` should install published packages only. They should not need a
Rust toolchain, `wasm-pack`, `maturin`, or a sibling checkout just to compile or
deploy contracts from source.

Rust, `wasm-pack`, `maturin`, and npm are maintainer/CI requirements for
building and publishing the compiler packages.

## Maintainer Prerequisites

- Rust 1.98 or newer (each crate's `rust-version`) with the
  `wasm32-unknown-unknown` target installed. CI and release builds pin the
  exact toolchain of the xian-stack node image (currently 1.100.0); when the
  image moves, update every `rust-toolchain` pin in `.github/workflows/`
  together (`tests/unit/test_rust_toolchain_pin.py` and the xian-meta
  `check_rust_toolchain_parity.py` check enforce this).
- `wasm-pack` on `PATH`.
- `uv` for Python release validation.
- `npm` authenticated for the `@xian-tech` organization.
- PyPI publishing credentials or trusted publishing configured for
  `xian-tech-compiler-core`.

## Validation

Run the release gate from this repository:

```bash
./scripts/validate-release.sh
```

The gate checks Python tests, Rust tests, native-extension builds, and the
browser/Node WASM compiler package build. CI and tagged releases also fail on
any npm advisory in the compiler or VM package, including dev dependencies.
Run the same audit from either package's `npm/` directory after `npm ci`:

```bash
npm audit --include=dev --audit-level=info
```

Run downstream consumers before publishing a breaking compiler change:

```bash
npm --prefix ../xian-js test
npm --prefix ../xian-ide-web test
npm --prefix ../xian-ide-web run build
uv run --project ../xian-py pytest
uv run --project ../xian-cli pytest
```

Run the 5-node E2E path from `xian-stack` after the packages are wired locally.

## Publish Order

1. Publish `xian-tech-compiler-core` to PyPI and `@xian-tech/compiler` to npm
   by pushing a `compiler-core-vX.Y.Z` tag from `xian-contracting`.
2. Publish `xian-tech-contracting`, which depends on
   `xian-tech-compiler-core`.
3. Publish dependent Python tools: `xian-py` and `xian-cli`.
4. Publish dependent JavaScript tools: `xian-js`.
5. Build/deploy `xian-ide-web` against the published `@xian-tech/compiler`
   package.

## Python Compiler Core

Build the native Python binding locally before tagging:

```bash
uvx maturin build \
  --release \
  --manifest-path packages/xian-compiler-core/Cargo.toml \
  --features python-extension
```

The GitHub Actions release workflow publishes through PyPI Trusted Publishing.
Configure the PyPI pending publisher with project `xian-tech-compiler-core`,
owner `xian-technology`, repository `xian-contracting`, workflow
`release.yml`, and environment `pypi-xian-compiler-core`.

## JavaScript/WASM Compiler

Build and test the WASM package locally before tagging:

```bash
npm --prefix packages/xian-compiler-core/npm test
```

The release workflow publishes it to npm from the same `compiler-core-vX.Y.Z`
tag as the Python package. Do not publish it by hand.

The published package must include only the package metadata, README, licence
files, generated TypeScript declarations, generated JavaScript glue, and WASM
binary under `dist/`.

## Versioning Rules

- Bump the compiler core whenever accepted source, diagnostics, normalized
  source, IR JSON, hashes, or artifact validation behavior changes.
- Keep `xian_contract_artifact_v1` stable unless the protocol deployment shape
  changes intentionally.
- Do not publish SDKs that depend on unpublished local compiler paths.
- Do not keep compatibility aliases in SDKs for removed deployment APIs.
