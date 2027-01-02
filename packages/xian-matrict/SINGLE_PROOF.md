# Experimental XPF2 single-proof payment

Use disposable funds on fresh local networks only. This profile needs independent cryptographic and implementation review. The previous review handoff describes the legacy artifact. It does not cover this variant. The feature is off by default and needs both private fee and single-proof genesis capabilities.

## Statement

Two distinct notes in one of 50 candidate pairs fund two hidden outputs plus a positive public fee. The ledger appends both ordinary encrypted outputs and consumes both serials. Only the fee leaves escrow. The two-output form is the same when no change is due. There is no public withdrawal, separate fee note or account authorization.

The canonical frame is `XPF2 || LE64(fee_atoms) || XMP1-pay-layout`, exactly 97,253 bytes. Only this tag selects the new proof and only this layout is accepted for it. The nested layout alone is not an ordinary authorized payment. Both [spend signatures](PROTOCOL.md#experimental-fees-from-private-notes) bind the complete header, payment body and existing scope. The node must check current fee policy and both capabilities, independently verify against the ledger, reject duplicate serials and keys, and update backing and rewards atomically.

## Changes requiring review

The native ABI adds operations 7 and 8. Prefix the ordinary spend or verification input with the eight fee bytes. Public matrices and note derivation stay the same. In the first transcript hash, the parameter identifier is replaced by 32 bytes of SHAKE256 over the NUL-terminated ASCII domain XIAN-MATRICT-N50-XPF2, the original 32-byte identifier and the exact little-endian fee. The fee is also a public summand of the checked relation.

- The prover checks the total in atoms before sampling. The verifier includes the fee bits in the balance equation independently of the wallet. With two inputs and three summands, binary carries can be −1, 0, 1 or 2. A two-output ternary carry cannot represent every valid transaction.
- Following the generalized corrector approach in [MatRiCT+](https://eprint.iacr.org/2021/545.pdf), this experimental specialization uses two bits H and L with carry 2H − L. The two existing selector bits encode the midpoint using the same weights. The initial and final carry are zero. The two commitment rows are projected to zero at both half boundaries. Nonzero boundary components are rejected.
- The two ordinary output digits and both carry digits are checked as binary values. With a binary constraint the cubic coefficient is unnecessary. The existing C and V2 fields commit the two digit vectors before challenge expansion. A second draw from the challenge stream supplies two additional independent weights. V1 contains the masked linear coefficient. Response dimensions, ring size, wire widths, norm cutoffs, challenge weights, entropy source and retry limit are unchanged.
- Both midpoint bits may be set together. The maximum number of selected response shifts becomes three rather than two. The fee variant uses a fixed rejection factor with phi 8 for every witness, rounded down from 10 times the square root of 2/3. The Gaussian width and verifier bounds stay fixed. This is a conservative engineering choice subject to review.

The [reference implementation](https://gitlab.com/raykzhao/matrict_plus) does not certify this specialization. Review the commitment layout and projections, challenge separation, bit constraints and balance soundness, concrete parameters, combined rejection distribution and timing leakage. Revisit the known-opening and ring-selection questions in [the review handoff](INDEPENDENT_REVIEW.md). Do not enable on a public network on the basis of conformance or timing tests.

## Reproduction

Run `bash scripts/validate-matrict.sh` from the contracting repository. It tests native and import-free WASM implementations against funded deterministic vectors including carry 2, the midpoint, maximum permitted total, no change, fee substitution, proof corruption and legacy separation. It also checks the one-shot helper. Test entropy is public. Production provers must use fresh private randomness for each attempt.

The WASM build uses the [existing pinned toolchain](native/README.md). The new artifact SHA-256 is `7d60127ebba680297bbeb5250a30f504148272d1b468c3c82de4a9634405d781`. The client must use that exact artifact. The native helper accepts the explicit `--fee` switch for operation 7 and reads the fee and witness only on its input pipe.
