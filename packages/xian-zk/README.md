# xian-tech-zk

Small native zero-knowledge verification and proving primitives for the Xian
workspace.

## Purpose
- This package exposes the narrow verifier surface used by the Xian runtime.
- It exposes an external proving toolkit for the shielded-note-token development
  flow.
- It is intentionally small. It is not a general-purpose zk framework.

## Current Scope
- Groth16 verification
- BN254
- Python bindings for tooling (the runtime verifies through `xian-tech-vm-core`,
  which links this crate)
- A pure Rust verifier core, linked into `xian-vm-core` and used for
  cargo-level testing and fixtures
- Shielded-note proving circuits and proof generation helpers
- Shielded scheduler-update authorization circuit and proof helpers
- Deterministic dev bundle generation for local shielded-note workflows
- Note math helpers for commitments, nullifiers, asset ids, and Merkle roots
- Trusted local prover-service support for note, command, and relay proof generation

```mermaid
flowchart LR
  Wallet["Shielded wallet"] --> Request["Proof request"]
  Request --> Prover["xian-zk prover toolkit"]
  Prover --> Proof["Groth16 proof and public inputs"]
  Proof --> Contract["Shielded contract"]
  Contract --> Registry["zk_registry verifying key"]
  Contract --> Bridge["contract-side zk bridge"]
  Bridge --> Verifier["xian-zk verifier"]
```

## API

Python module `xian_zk` exposes:

- raw and prepared Groth16 BN254 verification
- native public-input, payload-hash, tree, and command digest helpers
- shielded note request/result/prover/wallet types
- shielded command request/result/prover/wallet types
- shielded relay transfer request/result/prover/wallet types
- shielded scheduler authorization request/result/prover types
- registry manifest helpers for note, command, relay, and scheduler
  authorization verifying keys
- note encryption/decryption, discovery-tag, sync-hint, and wallet sync helpers
- local prover service clients and `ShieldedZkProverService`

CLI entrypoints:

- `uv run xian-zk-shielded-bundle generate-note --output-dir ...`
- `uv run xian-zk-shielded-bundle generate-command --output-dir ...`
- `uv run xian-zk-shielded-bundle import-note --bundle ... --output-dir ...`
- `uv run xian-zk-shielded-bundle import-command --bundle ... --output-dir ...`
- `uv run xian-zk-shielded-bundle validate-note --bundle ...`
- `uv run xian-zk-shielded-bundle validate-command --bundle ...`
- `uv run xian-zk-shielded-bundle promote --network ... --contract-name ...`
  `--note-bundle ... --relay-command-bundle ... --output-dir ...`
- `uv run xian-zk-prover-service --host 127.0.0.1 --port 8787 ...`

The Rust crate exposes the verifier core, shielded fixture builders, and proof
generation helpers used by the Python bindings and tests.

## Encoding
- Verifying keys: compressed canonical bytes as `0x`-prefixed hex
- Proofs: compressed canonical bytes as `0x`-prefixed hex
- Public inputs: 32-byte big-endian field elements as `0x`-prefixed hex

Bundle dimensions (`tree_depth`, `leaf_capacity`, `max_inputs`, `max_outputs`)
are JSON integers, with booleans rejected. Note and command bundles require
positive dimensions and sufficient capacity for the declared depth; capacity
validation does not allocate a tree or construct an exponential integer.

## Validation
- `cargo test --manifest-path packages/xian-zk/Cargo.toml --no-default-features`
- `cargo run --manifest-path packages/xian-zk/Cargo.toml --no-default-features --example generate_test_vector`
- `cargo run --manifest-path packages/xian-zk/Cargo.toml --no-default-features --example generate_shielded_note_fixture`
- `cd packages/xian-zk && uv sync --group dev && uv run maturin develop && uv run pytest -q`
- `cd packages/xian-zk && uv run pytest -q -m slow`

Build performance: the `[profile.dev]` block in `Cargo.toml` sets `opt-level = 3`,
so even a plain `maturin develop` produces optimized proving/setup. Without it an
unoptimized build is ~25x slower (Groth16 setup ~100s vs ~4s) — do not lower it.
Published/CI wheels build `--release` regardless.

## Notes
- The runtime-facing verifier surface is intentionally narrow.
- The shielded-note proving helpers are an external proving toolkit slice, not a
  broad proving framework.
- The shielded-note circuits use Merkle auth paths instead of witnessing the
  whole leaf set, and the shipped dev bundle / fixture ids are `v4` for the note
  family and `v5` for the command family. The circuits hash with Poseidon-BN254
  (see `src/poseidon.rs`).
- The scheduler authorization circuit is intentionally small: it proves
  knowledge of a hidden owner secret for a public owner commitment and derives
  an update nullifier from that secret plus the exact public update digest.
- Shielded outputs are addressed to `owner_public`, not to the recipient's
  spending secret. That lets senders create recipient outputs without learning
  the recipient's private shielded spend key.
- The Python toolkit separates spending and viewing authority. A wallet can
  disclose note contents by sharing only a viewing key or by adding explicit
  extra viewers to an encrypted note payload without exposing the spend key.
- The Python toolkit ships a first-class `ShieldedWallet` abstraction
  for seed backup, state snapshots, record sync, note selection, and request
  planning for deposit / transfer / withdraw flows.
- The package ships deployment CLI helpers that generate or import proving
  bundles, emit public registry manifests, write `register_and_bind.py`
  operator helpers, and create catalog snippets for promoted ceremony artifacts.
  Keep private bundles offline; only registry manifests should be used for
  `zk_registry` registration.
- The encrypted payload format supports owner delivery plus optional
  disclosed viewers inside a single on-chain payload blob.
- The encrypted payload format uses anonymous per-viewer discovery tags and
  ephemeral keys for payloads, so recipient viewing keys are not embedded in
  cleartext.
- `ShieldedWallet.sync_records(...)` prefilters candidate payloads before full
  decryption, and note records expose `payload_tags` so indexers can persist
  discovery metadata for later selective queries.
- `xian-zk-prover-service` is a trusted local proving companion, not a true
  split-prover protocol. It improves deployability and wallet ergonomics, but
  the service sees witness material.
- `xian-zk-prover-service` defaults to `127.0.0.1`. IPv6 literal binds are
  supported with `::1` or `[::1]`; non-loopback binds such as `::` still require
  `--unsafe-allow-remote-host` and `--auth-token`.
- Exact withdraws do not need a forced change note. A withdraw can spend a
  note set down to zero shielded outputs when value conservation closes exactly.
- The proving requests separate `old_root` from `append_state`, which lets a
  client prove against a recent accepted root while projecting the
  canonical post-state from the current append frontier.
- Python `pytest` excludes the slow proof-generation tests by default.
  Run `pytest -m slow` explicitly when you want the proving-toolkit path.
- The contract runtime prefers registry-backed verification by `vk_id`; this
  package exposes the lower-level raw and prepared-key verifier primitives that
  runtime builds on.
- `ShieldedNoteProver.build_insecure_dev_bundle()` is for local development and
  tests only. Its deterministic setup seed exposes toxic waste and must never
  be used for a real network.
- `ShieldedNoteProver.build_random_bundle(...)` and
  `xian-zk-shielded-bundle generate-note` generate a single-party random
  trusted setup. That is appropriate for deployment tooling, but it is not an
  MPC ceremony.
- Proof generation uses real randomness even when the proving bundle is a
  deterministic dev bundle.

## Prover-service diagnostics

Unexpected HTTP failures return a generic 500 error with an `incident_id`, also
included in the client-visible reference message. The `xian_zk.prover_service`
logger emits a UTC error record with that identifier, exception type and bounded
stack locations. It omits exception messages, locals, request paths, headers,
witnesses and proof material. The package does not configure global logging;
applications may attach their own handlers. A failed handler cannot prevent the
generic response. Expected validation/authentication errors retain their existing
HTTP statuses and are not logged as unexpected operator failures.

## Post-quantum note delivery for Python wallets

Install the optional `xian-tech-zk[pq-delivery]` extra on Python 3.14+. The
wallet requires a cryptography backend supporting ML-KEM-768. Generate a wallet
with a separate spending secret and viewing key, then deliver its entire
recipient descriptor through an authenticated channel.

```python
from xian_zk import ShieldedWallet, asset_id_for_contract
from xian_zk.pq_note_delivery import PQNoteRecipient

asset = asset_id_for_contract("con_shielded_note_token")
wallet = ShieldedWallet.generate_pq(asset_id=asset, chain_id="local-test")
descriptor = wallet.recipient.encode()
recipient = PQNoteRecipient.decode(descriptor)
# A funded v3 wallet prepares a transfer with sender_wallet.build_transfer(recipient=recipient, amount=1).
seed = wallet.export_seed_json()
restored = ShieldedWallet.from_seed_json(seed)
assert restored.recipient == recipient
```

The descriptor is `xian-note3:` plus lowercase hex of the 32-byte
owner field and independent 1,184-byte FIPS 203 public key. Import pins the
delivery scheme. Deposit, transfer, withdrawal, relayed transfer and command
change use the configured scheme. A v3 wallet rejects a legacy recipient.
Store the exported seed in encrypted storage. The seed contains both spending
and viewing material. For view-only access, a recipient can share the separate
64-byte ML-KEM seed. Compromise of a viewing key reveals previously recorded
notes encrypted to it. The proof system still uses Groth16 on BN254. The
optional delivery package alone makes no change to ledger activation. Supply a
unique chain ID per genesis. A different proof system or field representation
requires its own authenticated suite and native commitment check.

Scan complete, ordered transactions with `sync_transactions`, or pass records
to `sync_records` with each committed asset/commitment and its zero-based
transaction-local output index. Full scans try each slot. V3 publishes no static
recipient lookup hint. Legacy X25519 v2 wallets and payload decoding remain
available for historical data. Browser and mobile applications need their own
supported v3 wallet, backup and scanner integration.

### Wire encoding

The V3 binary field holds `header || nonce12 || slots || body`. The header
is the four bytes `58 4e 44 03` followed by one byte for the number of slots.
The context is `XIAN-NOTE-DELIVERY\0 || header || len(chain) || chain ||
asset32 || commitment32 || output_index`. The length and index are single
bytes, the chain is UTF-8 and the fields are canonical big-endian BN254
scalar encodings. The current pool's asset ID derives from its contract name.

Each 1,136-byte slot seals a fresh envelope's shared random 32-byte content key
to one viewer using HPKE Base mode. The suite identifiers are ML-KEM-768
`0x0041`, HKDF-SHA256 `0x0001`, and AES-256-GCM `0x0002`. Slot information
is `context || 0x4b || slot_index`. HPKE associated data is empty. Body
encryption uses AES-256-GCM with an independent random 12-byte nonce and
associated data `context || nonce12 || slots`. Both the header and full slot
order are authenticated. Every recipient can create new envelopes for any
public descriptor. The wallet checks the decrypted amount, asset and native
commitment against the selected ledger output. The pool binds its ordered
payload hashes to the transfer proof. The placement of ML-KEM into HPKE uses
the PQ extension to the RFC 9180 framework. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
and [HPKE PQ profile](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05).

Total raw bytes are `33 + 1136 × viewers + UTF8_plaintext_bytes`.
The 4,096-byte pool limit leaves 2,927, 1,791 and 655 plaintext bytes for
one, two and three viewers respectively. A larger memo can reduce the number
that fit. The transaction carries the result as lowercase `0x`-prefixed hex.
The independent Go fixture is in `tests/fixtures/note_delivery`. Run
`python examples/benchmark_note_delivery.py` to measure per-output wire size
and key generation, encryption and opening CPU for both delivery versions.
