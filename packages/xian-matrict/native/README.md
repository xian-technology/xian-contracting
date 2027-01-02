# MatRiCT+ n50 lattice engine

This package implements Xian's experimental fixed 50-row, two-input, two-output MatRiCT+ profile. Each row contains two distinct funded ledger records. The node resolves each record from committed state. The underlying proof hides which row the sender owns. Activation needs independent analysis of the fast reference prover’s combined rejection sampling and of the concrete parameters under quantum attacks. [MatRiCT+ paper](https://eprint.iacr.org/2021/545)

## Build and test

```sh
sh scripts/build-native.sh /tmp/xian-matrict
python3.14 native/tests/abi.py /tmp/xian-matrict/libxian_matrict.so /tmp/xian-matrict/native.bin
node native/tests/wasm.mjs wasm/xian_matrict_n50.wasm /tmp/xian-matrict/native.bin /tmp/xian-matrict/wallet.bin
cmp /tmp/xian-matrict/native.bin /tmp/xian-matrict/wallet.bin
```

Use the .dylib suffix for macOS. The native script requires a C11 compiler with Clang/GCC vector extensions. Cargo compiles the same files using native/build.rs. The freestanding Rust browser target supplies libm's correctly rounded fused multiply-add used exclusively in wallet proving. The integer consensus verifier uses its own fixed parameter seed and performs no random or floating-point operations.

The import-free wallet module uses a fixed 24 MiB memory. Its JavaScript wrapper copies only into the two published buffers, serializes calls per instance, and clears them after every operation. Isolate the instance with its wallet session. Dispose of the instance and caller-owned buffers on lock. The engine clears its persistent private witness structures and RNG schedules. Host-managed input buffers, stack, JS copies and the lifetime of the wallet process remain wallet responsibilities.

```sh
WASI_SYSROOT=/path/to/wasi-sysroot-34.0 WASM_CC=/path/to/llvm/bin/clang sh scripts/build-wasm.sh
```

The distributed module used Homebrew Clang 23.1.6, LLD 23.1.6 and the wasi-sdk-34 sysroot. The source archive wasi-sysroot-34.0.tar.gz has SHA-256 9d813544eeebe38b7b8f2244ed591de46b6db812c6dd1a257ff9f0d2a905a2be. Its wasm/NOTICE.txt accompanies every distributed copy. [Toolchain release](https://github.com/WebAssembly/wasi-sdk/releases/tag/wasi-sdk-34)

## Binary operations

All operation inputs have a single fixed length and a disjoint fixed-size output buffer. Unsigned amounts are little-endian u64 values. Serial numbers, private descriptor seeds and fresh proving/mint entropy are 32 bytes each. Read xian_matrict.h for the ABI and status values. The selected row is a little-endian u32 from 0 through 49. The wallet must obtain fresh private entropy for each mint/spend. Test vectors deliberately use public deterministic entropy.

| Op | Input | Output |
|---|---|---|
| 1 | Descriptor seed, serial | Public key (3,584 B) |
| 2 | Amount, fresh entropy | Coin (4,480 B), opening (461 B) |
| 3 | Amount, opening | Recomputed coin |
| 4 | Ledger, selected row, two witnesses, two output keys, two amounts, fresh entropy | Two coins, two openings, two serials, proof (66,864 B) |
| 5 | Ledger, two output keys, two coins, two serials, proof | Success/failure |
| 6 | Public key | Canonical encoding check |
| 7 | Public fee as u64 followed by op 4 input | Same layout as op 4, with a fee-bound proof |
| 8 | Public fee as u64 followed by op 5 input | Fee-bound verification result |

Operations 7 and 8 are restricted to the experimental [XPF2 profile](../SINGLE_PROOF.md).

A witness is descriptor seed, assigned serial, opening, amount in that order. The ledger is 50 rows in committed reference order with two public-key/coin pairs per row. Its encoding is 806,400 bytes. The signed transaction carries references and public output records. The ledger array itself is an in-memory verifier input. The lattice layer rejects equal input serials, malformed field/radix encodings, inconsistent input ownership/openings and unbalanced honest spending. The node must enforce distinct funded row indices, scope, public inflows/outflows, note authority attestations, fee charging, pool solvency and atomic nullifier consumption and appends.

Finite sampler buffers and prover retries have explicit bounds. A local concurrent-use error requires serialization/retry by the embedding host. A prover retry requires new entropy. An invalid proof is never eligible for fallback to another algorithm.

## Source and representation

The ref/ directory derives from the n50 directory of raykzhao/matrict_plus commit b24f3176d2db15ca55d91c8c9cbe1cef201c5d2d, distributed under 0BSD. The fixed public matrix seed is SHAKE256 of the ASCII bytes XIAN_MATRICTPLUS_N50_NATIVE_V1 followed by one zero byte. Xian corrects the challenge RNG key selection and the QHAT parameter in the public setup hash. The portable AES counter uses the same independent keys, IVs and low-word increments as the corrected reference. Fixed-bounds decoding and explicit failure propagation, caller-assigned serials, checked coin recomputation and private workspace clearing adapt the reference to repeated in-process calls. The proof's v1 residue is reduced to [0,Q) before Fiat–Shamir hashing and must round-trip in that exact representation. The verifier delegates no computation to process-global entropy or operating-system exits. [Pinned n50 source](https://gitlab.com/raykzhao/matrict_plus/-/tree/b24f3176d2db15ca55d91c8c9cbe1cef201c5d2d/n50)

Keys/coins pack canonical q coefficients into 28-bit little-endian fields. Openings pack five unsigned ternary digits per byte, including a bounded four-digit final group. Sixteen bounded Gaussian response coefficients use one 33-byte big-endian radix-76693 group. The exact polynomial/field sequence resides in codec.c. The arm64 and Linux AMD64 native builds and independent WASM instance produced the same seeded conformance record. A separately compiled corrected upstream verifier accepted it. These checks establish interoperability on the tested inputs.

The portable BearSSL-derived AES and public-domain SHAKE implementation originate in PQClean commit 0586a824fc0d49df0b6b6e9179d8d15d06d0974f. Only the allocation-free AES-256 and one-shot SHAKE256 primitives required by this suite are compiled. See licenses/ for attribution and distribution terms. [PQClean source](https://github.com/PQClean/PQClean/tree/0586a824fc0d49df0b6b6e9179d8d15d06d0974f/common)

To exercise real wallet and verification calls under Clang AddressSanitizer and UBSan, first generate both public conformance inputs. Use the native library built above, then link the supplied C test executable to the instrumented static archive.

```sh
python3.14 native/tests/abi.py /tmp/xian-matrict/libxian_matrict.so /tmp/native.bin /tmp/spend.bin
XMT_CFLAGS="-O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined" sh scripts/build-native.sh /tmp/xian-matrict-san
clang -std=c11 -fsanitize=address,undefined -fno-sanitize-recover=undefined -I native native/tests/sanitizer.c /tmp/xian-matrict-san/libxian_matrict.a -lm -o /tmp/xian-matrict-san/check
/tmp/xian-matrict-san/check /tmp/native.bin /tmp/spend.bin
```

## One spend in an isolated process

On a POSIX host the same build also produces `xian-matrict-prove`. The
executable links the local engine and handles only the spend operation.
Pass exactly 814,686 bytes over standard input, close input and read exactly
76,810 bytes from standard output. Use private pipes or socket pairs. Errors
return a nonzero status. Core dumps are disabled in the child. Never write
a real witness or result containing openings to a test fixture or log.

A native prover has access to the private witness. Build it from trusted
source on a trusted host, protect the installation and pin the resulting
SHA-256 in the wallet configuration. A digest only identifies a build.
The wallet must check the output openings, proof and input serials locally
before signing. Run `scripts/validate-matrict.sh` from the repository root
for a deterministic public test vector, malformed inputs and WASM parity.
