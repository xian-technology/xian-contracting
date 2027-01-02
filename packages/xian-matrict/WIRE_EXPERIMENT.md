# P3 private payment transport research (retired)

XPR2 was an offline experiment with a JavaScript encoder and a test-only
Rust decoder. Neither component shipped in the transaction path. The current
formats are documented in [the protocol](PROTOCOL.md) and
[single-proof transfers](SINGLE_PROOF.md).

**Decision.** Keep one canonical signed frame. The prototype saved 2,372 bytes
on each payment, added work at both ends and left the fee and block chi limit
unchanged. Revisit transport compression if network measurements show that
bandwidth limits actual throughput. Deposits had the largest byte savings but
approximately doubled verification time in this experiment.

## Single-proof transfers, 2 January 2027

The SDK generated 120 deposits and ten distinct invoice payments against 240
initial notes, covering exact funding and payments with change. A local harness
kept the 12-byte XPF2 fee header intact and packed only the 97,241-byte XMP1
payment. The encoder did not accept a whole XPF2 frame. All ten reconstructed
frames matched the original signed bytes exactly.

| Quantity | Original XPF2 | Hypothetical packed transport |
| --- | ---: | ---: |
| Bytes per payment | 97,253 | 94,881 |
| Payments in 8 MiB by bytes alone | 86 | 88 |
| Chi per payment | 45,000 | 45,000 |
| Payments within 3,000,000 chi | 66 | 66 |

The 2.44% saving excludes negotiation and block overhead. A transport layer
would still restore the original transaction for block accounting. The limits
above are arithmetic ceilings. No packed frame was submitted to a network.

After one warm-up per frame, 30 repetitions per frame and stage gave median
times of 2.659 ms to pack and copy the header in Node.js and 0.137 ms to expand
and reassemble the frame in release Rust. These are isolated serialization
times. They exclude proof generation, validation and network latency.

## Earlier account-paid transactions, 1 January 2027

The original experiment used an enrolled hybrid fee payer. The record sizes
below exclude its account header and authorization. Packed widths were fixed
per operation, independent of wallet, amount and input position.

| Record | Original bytes | Packed bytes | Saved bytes |
| --- | ---: | ---: | ---: |
| Deposit | 20,281 | 11,193 | 9,088 |
| Payment | 97,241 | 94,869 | 2,372 |
| Withdrawal | 97,742 | 89,365 | 8,377 |

The following medians include the full signed frame for size. Times are in
milliseconds. Both verification paths used the same release verifier after
canonical Base64 conversion. Expansion repeated some work on disclosed
outputs, particularly for deposits.

| Initial notes | Action | Frames | Original bytes | Packed bytes | JS pack | Verify | Expand + verify |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | Deposit | 50 | 23,899 | 14,811 | 0.779 | 0.174 | 0.348 |
| 100 | Payment | 8 | 100,856 | 98,484 | 2.643 | 7.710 | 7.797 |
| 100 | Withdrawal | 8 | 101,362 | 92,985 | 2.665 | 7.791 | 7.945 |
| 1,000 | Deposit | 500 | 23,900 | 14,812 | 0.771 | 0.180 | 0.357 |
| 1,000 | Payment | 8 | 100,857 | 98,485 | 2.660 | 8.288 | 8.374 |
| 1,000 | Withdrawal | 8 | 101,363 | 92,986 | 2.666 | 8.417 | 8.556 |

Two disposable histories supplied 582 frames. After warm-up, each frame had
five timed encodes and nine verification pairs in alternating order. The
harness compared reconstructed bytes and verification results. Timings
exclude signing, proving, outer account checks, ledger reads, disk and
network I/O. Measurements on one Apple M1 with Node.js 26.15.1 and Rust
1.101.0 do not establish mobile performance or end-to-end throughput.

## Candidate set sizing

A separate [sizing model and its sources](https://github.com/xian-technology/xian-js/blob/3b3647e9bb45a2a3bbb95e55f970ebfe6c3423bb/scripts/private-wire/README.md#why-model-the-set-description-too)
kept 33,592 bytes of a 100,856-byte account-paid payment and assumed a
30 KiB proof at 32,768 candidates. One explicit list of four-byte indices
gave 195,384 bytes and two lists gave 326,456 bytes. A hypothetical shared
48-byte catalog identifier gave 64,360 bytes while excluding distribution,
storage, updates, selection and lookup costs. Those projections assume an
already available catalog. No alternative proof system was implemented or
benchmarked.

## Reproduction and retained checks

The [archived SDK fixture and encoder](https://github.com/xian-technology/xian-js/tree/3b3647e9bb45a2a3bbb95e55f970ebfe6c3423bb/scripts/private-wire)
and [archived Rust layout and instructions](https://github.com/xian-technology/xian-contracting/blob/6ee226353a1f7f9c6f55b9df427c03c7a095cd6b/packages/xian-matrict/WIRE_EXPERIMENT.md)
describe the account-paid experiment. The XPF2 follow-up used a separate
temporary harness with the SDK's private-fee vectors. Use disposable keys
and local fixtures only. Signed frames are bearer authorizations.

The SDK's `npm run test:matrict` checks the real wallet output and exact
broadcast bytes against a local mock. The SDK's private-fee tests and
[Rust frame tests](tests/private_fee.rs) cover the canonical length, tags
and budget. Timing observations remain outside pass/fail criteria.

Future transport work must preserve a single transaction identity for
relays, storage and replay, and enforce limits on expanded data. Evaluate
resource accounting, mobile performance and full validator replay before
considering deployment. These experiments establish no security or privacy
improvement. The [independent review requirements](INDEPENDENT_REVIEW.md)
still apply.
