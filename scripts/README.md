# Scripts

## Purpose

This directory contains local audit and fixture-generation tools for
runtime/VM work. They are not node operation scripts.

## Contents

- `validate-release.sh`: release-grade validation gate for the local runtime,
  zk, and Xian VM paths.
- `audit_authored_conformance.py`: scans authored contracts against the
  contract-language conformance matrix.
- `audit_canonical_recompile.py`: recompiles each authored contract from its
  canonical source and reports artifacts whose canonical source, IR or hashes
  change (`xian.canonical_recompile.v1`).
- `generate_compiler_fixtures.py`: records authoritative Rust compiler source,
  normalization, artifact, IR, hash, and rejection behavior through the Python
  binding as `xian.compiler_fixture.v1` JSON.
- `capture-compatibility-baseline.py` and `capture-application-baseline.py`: run
  immutable observers with the pinned pre-VM Python installation, separately
  from current native execution. See `tests/compatibility/README.md`.
- `audit_runtime_surface.py`: prints the reviewed inventory of the contract
  surface; it does not run tests.
- `metering_calibration.py`: checks that every family of operations costs about
  as much CPU time per chi.
- `validate-matrict.sh`: compares the native private-payment engine and the
  shipped wallet module on one funded ledger.
- `generate-unicode-names.py`: packs the character names for `\N{NAME}` escapes,
  see the [compiler policy](../packages/xian-compiler-core/patches/README.md).
- `generate-decimal-digits.py`, `generate-unicode-string-tables.py` and
  `generate-value-formatting-vectors.py`: freeze digit, string and formatting
  behavior of the historical Python 3.12 runtime.
- `check_rust_patches.py`: finds dependency patches that can be retired, see
  [below](#check-rust-patch-retirement).

## Notes

- Most scripts expect to run from the repository root through `uv run`.
- The historical V1 parity fixtures were removed with the interpreter's V1
  execution (they remain in Git history). The retired Python fixture generator
  is available from the pinned pre-retirement Git revision; see
  [historical regeneration](../tests/compatibility/historical/README.md).
  The current VM must not generate its own expected parity results.
- Do not put node lifecycle, genesis, or operator workflow scripts here; those
  belong in `xian-stack`, `xian-cli`, or `xian-abci`.

## Release rehearsals

Build and check a commit on `main` as the release it is planned to be, before
its tag exists. Nothing is published:

```bash
gh workflow run release.yml --ref main -f rehearse_tag=compiler-core-vX.Y.Z
```

The orchestrator in `xian-stack` starts these runs for a coordinated release.
Start the one for `vm-wasm-vX.Y.Z` by hand.

## Release backfills

To recover an existing package tag after a release-infrastructure failure:

```bash
gh workflow run release.yml --ref main -f release_tag=compiler-core-v0.2.1
```

The workflow uses the current release infrastructure, checks out the requested
`refs/tags/...` source in every validation/build job, validates it again, and
publishes artifacts under that same tag. Do not move an existing release tag.
Native wheels use `macos-15` for ARM and `macos-15-intel` for Intel.

## Check Rust patch retirement

Run `python3.14 scripts/check_rust_patches.py` with Cargo and cargo-audit
installed. The script updates the advisory database and resolves fresh
locks in temporary directories without compiling candidates. It removes
one patch and its packaging references at a time under each relevant
build root. A second trial allows a newer parser or libcrux release.

- `KEEP` means the known unmaintained dependency family remains.
- `REVIEW` means the trial resolved and passed the audit. Review both
  roots and the complete dependency diff before removing a shared patch.
- `BLOCKED` means another advisory needs investigation. `ERROR` means
  the probe could not finish. Either fails the check.

For the lexer, compare character classes and tokenization against the
[compiler policy](../packages/xian-compiler-core/patches/README.md)
and rerun the native determinism comparison. For Hax, check both the
[MatRiCT extraction patch](../packages/xian-matrict/patches/README.md)
and the separate node build. Verify locked native and WASM builds and
wheels from unpacked source archives before accepting a change.
