# Native XIAN private payment record v1

This experimental suite uses the MatRiCT+ n50 lattice statement (two inputs, two
outputs, 50 candidate pairs), ML-DSA-65 spend authority and ML-KEM-768 delivery.
Each network enabling it commits a unique 32-byte pool ID at genesis. All
amounts are unsigned integers in units of 0.00000001 XIAN. The only pool is
`con_native_shielded_pool` and its only backing asset is `currency`. Public
networks require an independent review of anonymity for the optimized sampler.
The [independent review handoff](INDEPENDENT_REVIEW.md) identifies the exact
source, shipped artifacts, security assumptions and tests for that decision.

Every contract call has a single `record` argument in canonical padded standard
base64. From transaction admission revision 8 the strict wire carries one
binary XMP1 record for each operation. Deposit uses tag 1 and 20,281 bytes,
pay uses tag 2 and 97,241 bytes, withdrawal uses tag 3 and 97,742 bytes.
These sizes include XMP1 and the tag. The record follows the five-byte account
tag, 3,401-byte authorization and any opening keys. The remaining bytes are
canonical UTF-8 payload JSON with `kwargs` equal to `{"record":""}`.
Decoders require the matching function and tag, restore padded Base64 and
check the 131,072-byte signed payload limit before account verification.
The contract argument and proof transcripts stay unchanged. A JSON-only
body is invalid for these strict calls.

All concatenations below are bytes without delimiters. Integers use
little endian. No extensions or trailing data are accepted. An output is the
3,584-byte packed lattice public key, 4,480-byte coin and 1,605-byte delivery.
A public note in the ledger is the first 8,064 bytes of an output. References
are zero-based immutable note indices. Each proof uses 100 distinct references,
in row-major order. A ring is the concatenation of these 100 ledger notes.

| Operation | Binary layout |
| --- | --- |
| `deposit` | ASCII `XMP1`, byte 1, two outputs, then two disclosures in output order |
| `pay` | ASCII `XMP1`, byte 2, ring digest, references, serials, two outputs, lattice proof, two spend attestations |
| `withdraw` | ASCII `XMP1`, byte 3, ring digest, references, serials, two outputs, lattice proof, public destination, disclosure for output zero, two spend attestations |

A disclosure consists of the u64 amount and 461-byte canonical ternary opening.
Recomputing the coin must reproduce the submitted bytes. The ring digest is
SHA3-384 of the packed ring. References are 100 u32s, serials are two 32-byte
strings, the proof is 66,864 bytes and the public destination is 32 raw account
address bytes. Withdrawal output zero has an all-zero delivery, is opened for
the positive public payout, and never enters the ledger. Only output one is
enrolled as change. Deposits and private payments enroll both outputs. All
enrolled keys must be fresh. Deposit totals, public withdrawals and aggregate
pool backing are bounded by 2^63-1 atoms. A fee-paying zero deposit can
enroll ordinary private zero notes to complete a future two-input spend.

An attestation consists of a 1,952-byte ML-DSA-65 public key and its 3,309-byte
signature. For input slot i, the corresponding lattice serial must equal

    SHA3-256(b"XIAN-MATRICT-N50-SERIAL\x00\x01" || ml_dsa_public_key)

The owner signs the following SHA3-384 digest with pure ML-DSA-65 and empty
FIPS 204 context. The body ends immediately before the two attestations.

    SHA3-384(b"XIAN-MATRICT-N50-SPEND\x00\x01" ||
             u8(byte_length(chain_id)) || UTF8(chain_id) || pool_id ||
             b"con_native_shielded_pool\x00currency\x00" || u8(i) || body)

The serialized payment therefore binds both ciphertexts, references, proof,
public redemption and change. Fee payers separately sign ordinary account
transactions. The lattice verifier checks the actual committed ledger entries.
Consensus rejects a reused serial before updating escrow or notes.

Private delivery is a 32-byte one-time invoice tag, a 1,088-byte ML-KEM-768
encapsulation and 485 bytes of authenticated ciphertext including its tag.
The encrypted plaintext is a 461-byte opening and u64 amount. Wallets
verify recovered coins against finalized ledger entries before crediting them.


## Experimental fees from private notes

The separately gated [single-proof transfer](SINGLE_PROOF.md) uses XPF2.
The following XPF1 rules stay in force for two-proof payments and withdrawals.

The standalone frame is `XPF1 || u64_le(fee_atoms) || [payment] || redemption`.
A withdrawal redeems the net public payout plus the fee. With a payment,
the redemption is for exactly the fee, with a reserved all-zero destination.
Only its change enters the pool. The zero address receives nothing.
Each record has the ordinary proof and two owner attestations. All referenced
indices and all input serials must be distinct across the frame.

Let scope be the chain length, chain, pool and contract identifiers in the
ordinary digest above. The header consists of the magic and the fee. Use
the following binding in place of scope in each spend digest, retaining the
spend prefix, input slot and the record's own body.

    0x00 || SHA3-384(scope || header || [payment_body] || redemption_body)

Bodies exclude attestations. The initial zero cannot be an ordinary chain
length. This binds every owner to both records, their order, network and
exact fee. An ordinary payment record cannot authorize this fee. A verifier
must enforce the live fee schedule and check all inputs and outputs against
the ordered ledger before applying the frame atomically.

The fee, form of spend, candidate sets and change from the fee redemption
are recognizable. A public redemption exposes its destination and value.
This mode removes the need to identify an account payer on chain. It gives
no protection against traffic analysis or an unusually small pool.

## Wallet ring selection and visibility

Deposit and pay append a pair with output ordinals zero and one. A withdrawal only appends ordinal one. A co-created pair is therefore recognizable from public ledger data. Wallets sample fifty disjoint rows matching the real pair’s co-creation relationship and randomize each row’s orientation. They refuse to produce a payment when the matching set is insufficient. This wallet policy does not guarantee fifty independent or equally probable senders. Deposit disclosures, minimum-cover coin selection, ages, traffic, invoice disclosure and the identity of the outer payer can further reduce privacy.

The fee payer, public deposit amounts, public withdrawal destination and value, referenced notes, delivery tags, serials and timing are visible. Backups are pool-specific. History and wallet scans grow despite the fixed payment width. Wallets verify V4 inclusion paths for pool identity, counts and each indexed field against the committed root. The selected validating RPC remains trusted for canonical headers and freshness. Public production use remains subject to independent assessment of optimized rejection sampling, the known openings, and implementation side channels.
