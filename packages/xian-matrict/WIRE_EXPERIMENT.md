# XPR2 private payment transport experiment

XPR2 tests how much smaller a fixed representation of the existing post-quantum payment suite can be. Only the Rust test binary knows how to expand these records. The Node encoder lives under `scripts/private-wire/` in the matching xian-js research checkout. Both components use disposable data. Keep [XMP1](PROTOCOL.md) as the sole admitted format.

## Scope

A frame in this experiment stands for the original signed XMP1 bytes. Its tag is ASCII `XPR2` followed by the same one-byte operation. Fields have fixed widths, independent of amounts, real input position, compressibility and wallet. The candidate pairs, 100 distinct u32 references in their original order, ring digest, serials, attestations, output keys, commitments and encrypted deliveries all survive reconstruction. The experiment makes no new query and adds no sender or recipient identifier.

| Operation | Original bytes | Packed bytes | Difference |
| --- | ---: | ---: | ---: |
| Deposit | 20,281 | 11,193 | 9,088 |
| Payment | 97,241 | 94,869 | 2,372 |
| Withdrawal | 97,742 | 89,365 | 8,377 |

The hybrid account tag, fee authorization, nonce and header are outside these numbers. The fixture uses an already enrolled fee payer. The original signed frame remains the only transaction identifier input. A receiver must restore that exact frame before signature, fee, replay or admission checks. Never hash a compact transport copy as a second transaction. The experiment checks byte equality. It provides no live transport negotiation, pool, consensus or wallet upgrade.

## Encoding

Use `native/codec.c` as the XMP1 digit layout. The packing step operates on the serialized public record after proof creation and signing. For each row below, take v1 unsigned digits least significant bits first, subtract the specified offset, and require every result in [0, radix). Encode each group of k digits as the sum of digit i times radix to the power i for zero-based i. Write that unsigned value in exactly the indicated bits, least significant bit first. Groups align to bytes at each field boundary. Reject an unused codeword if its quotient remains nonzero after k divisions.

| Field | Source bits | Offset | Radix | k | Group bits |
| --- | ---: | ---: | ---: | ---: | ---: |
| Public keys, coins, c, v, v2 | 28 | 0 | 167770241 | 2 | 55 |
| v1 | 32 | 2147483648 | 167770241 | 2 | 55 |
| x | 2 | 0 | 3 | 16 | 26 |
| f1 | 11 | 0 | 1131 | 6 | 61 |

- Public keys take 3,520 bytes and transmitted coins take 4,400. Deposits carry both existing disclosures in their original positions at the end. Withdrawal carries the public destination and disclosure in their existing order. Omit only coins with a public disclosure. The encoder must first reproduce and compare them using the pinned WASM operation 3. The decoder uses the same operation through the existing serialized native ABI. Restore the withdrawal's first delivery to 1,605 zero bytes, having checked every byte was zero. Keep all other deliveries verbatim.
- Keep the proof's original field order. The three initial runs of 5, 1 and 1 polynomials use the first two packing rules. Copy b and alpha verbatim. Encode x in 52 bytes. Each existing 33-byte response group represents 16 base-76693 digits in big-endian order, strictly below 76693^16. In each pair of groups place the two leading low nibbles in one byte, first in the high half, followed by each group's remaining 32 bytes. Reject out-of-range groups. Use this rule for the 49 response polynomials before f1 and the 10 after it. Pack the 51 f1 polynomials in 16,592 bytes. Copy the final 6,144 bytes unchanged. The packed proof occupies 64,780 bytes.
- Keep all remaining fields unchanged. Reject any other operation, length, trailing data, invalid disclosure or noncanonical packed field. Expansion confers no authority. The ordinary verifier still checks the entire record with the committed scope and the ledger-resolved ring.

## Reproduce

From the sibling workspace root with a built matching xian-js checkout and cached Rust dependencies, run the following in a disposable shell.

```sh
set -eu
umask 077
lab=$(mktemp -d)
trap 'rm -rf "$lab"' EXIT
node xian-js/scripts/private-wire/vectors.mjs "$lab/corpus" 50
cd xian-contracting/packages/xian-matrict
cargo test --release --locked --offline
XIAN_WIRE_CORPUS="$lab/corpus" cargo test --release --locked --offline --lib wire_experiment::corpus -- --ignored --nocapture
```

Choose 500 for the larger pool. Each comma-separated timing line contains a label, nonce, operation, round, P2 verification nanoseconds, expansion plus P2 verification nanoseconds and standalone expansion nanoseconds. The first pair is discarded. Order alternates. Ring lookups, disk I/O, signing, proving and network transfer are outside these timings. Both verification paths include canonical Base64 conversion and the same original Rust verifier.

The decoder reconstructs disclosed coins before ordinary verification recomputes them. Measure this duplicate work and its cost on untrusted traffic before considering deployment. Keep size and work limits on expanded data. Any future integration requires canonical transaction identity across relays and storage, independent review, resource accounting, mobile benchmarks, full validator replay and a coordinated upgrade decision. The [existing review requirements](INDEPENDENT_REVIEW.md) still apply.
