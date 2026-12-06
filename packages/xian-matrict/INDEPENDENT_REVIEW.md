# Independent review of private XIAN payments

**Decision requested.** Can a public network safely enable this exact MatRiCT+ n50 suite for native XIAN deposits, payments and withdrawals? The ordinary local and draft mainnet genesis configurations omit the pool and disable the host capability. The opt-in local fixture exercises the implementation. Public activation remains open pending independent review, particularly of the optimized sampler used by every shipping wallet. [Genesis tests](https://github.com/xian-technology/xian-configs/blob/3c5b8b0e2bab8a7423c7b9373a876ec4a2138c4d/tests/test_private_pool_profiles.py)

## What to review

| Component | Frozen source or artifact |
| --- | --- |
| Paper and reference C | Esgin, Steinfeld and Zhao, [IACR 2021/545](https://eprint.iacr.org/2021/545), revised July 30, 2021. [Upstream n50](https://gitlab.com/raykzhao/matrict_plus/-/tree/b24f3176d2db15ca55d91c8c9cbe1cef201c5d2d/n50), commit `b24f3176d2db15ca55d91c8c9cbe1cef201c5d2d`, n50 Git tree `176204055e8e4fbfa25e04dd5411c020cce299bc`. |
| Consensus and wallet engine | [xian-contracting at 153a1d9](https://github.com/xian-technology/xian-contracting/tree/153a1d97f521b0c7f1c7c8a74698b61e78e60cdb/packages/xian-matrict), package tree `c98081ccd4fccee7401a0fd44b5d395cdd34b3d0`. Includes the C verifier/prover, Rust envelope and locked dependencies. The [VM host](https://github.com/xian-technology/xian-contracting/blob/153a1d97f521b0c7f1c7c8a74698b61e78e60cdb/packages/xian-vm-core/src/block_host/matrict.rs) resolves consensus state. |
| Distributed wallet binary | SHA-256 of `wasm/xian_matrict_n50.wasm` is `1b41d7091d8c1844bc8f4200794979b9eae2363a16d1f09038862fd76771a0d8`. SHA-256 of `wasm/NOTICE.txt` is `382473f63630a9f572a8a9e91fc79154030b57da3365689eed17e15cc3c8465f`. The [native build notes](native/README.md) identify PQClean, WASI and their licenses. |
| Wallet composition | [xian-js at 73e7416](https://github.com/xian-technology/xian-js/tree/73e74162cc9e1f9f052366e84c46ef56c463b807/packages/client/src/matrict) supplies wallet cryptography, ring selection, history and recovery. Its [distribution manifest](https://github.com/xian-technology/xian-js/blob/73e74162cc9e1f9f052366e84c46ef56c463b807/release-manifest.json) pins contracting `1944732fbf0d78b4c81b2f779b77b35815467e9b`. Between that pin and the consensus snapshot above, the only package difference is a Rust lockfile update. The distributed module and notice are byte-identical. |
| State transitions and node | [Canonical pool contract](https://github.com/xian-technology/xian-contracts/blob/0d52a2aedc7bff57fd7b18e3941bd47bda05760c/contracts/native-shielded-pool/src/con_native_shielded_pool.py), [node index and query surface](https://github.com/xian-technology/xian-abci/blob/a637ab61f6fd1578d7dc47caa5947689f3a71ab0/src/xian/matrict.py), [five-validator harness](https://github.com/xian-technology/xian-stack/blob/a5833ca595050866a708202b258dd910c4adf068/scripts/localnet_matrict.py). |

At enabled genesis the node requires strict v2 accounts, ML-DSA-65 validators, paid metering, the historical ZK feature off and a nonzero 32-byte pool ID. It checks the source hashes and compiled IR of both `currency` and the ownerless pool. A fresh pool starts with empty notes, serials and escrow. [Genesis validation](https://github.com/xian-technology/xian-abci/blob/a637ab61f6fd1578d7dc47caa5947689f3a71ab0/src/xian/matrict.py)

Wallet test records measure 97,241 bytes for a payment and 97,742 bytes for a withdrawal before base64 and the public account envelope. Each contains a 66,864-byte lattice proof. The 806,400 bytes of candidate public notes are resolved locally from ledger indices. The fixed v1 parser and verifier require the specified algorithms and reject verification failures. [Record format](src/wire.rs) · [Verification](src/lib.rs)

**Subsequent wallet fee-policy change.** SDK `0476680cc8c5e630fa0a81656da23331d3f755d1` adds a committed fee-policy lookup through the trusted validating RPC. Wallets can check budgets before creating the private record and before signing the outer transaction. The diff preserves the prover binary, cryptographic derivation, record encoding and encrypted backup semantics from the snapshot above. Review fees, policy freshness and wallet behavior when the cap falls as a separate transaction-policy gate. [SDK delta](https://github.com/xian-technology/xian-js/compare/73e74162cc9e1f9f052366e84c46ef56c463b807...0476680cc8c5e630fa0a81656da23331d3f755d1)

## Lattice assumptions and the open anonymity question

The fixed statement spends two inputs from one of 50 candidate pairs and creates two outputs. The paper's ring size is `N_SPENT = 50` in C. The module ranks are `N = N_BAR = K = 4`, `N_HAT = K_HAT = 5`. The polynomial degree is 256 with 64 factors, moduli 167770241 and 3489661057, and challenge weights 44 and 39. The numeric definitions in the two headers match upstream n50. Trace the precise rejection and verifier norm bounds as well as the two challenge spaces from those definitions. [Parameter bounds](native/ref/param.h) · [Ring parameters](native/ref/poly_param.h)

For balance, map Theorem 1 and all nine parts of Assumption 1 to the verifier, including the splitting and invertibility conditions, the M-SIS bounds at both moduli and the two M-LWE assumptions. Check the paper's key-generation hypotheses against the public keys the Xian ledger actually admits. Reassess the classical and quantum work factors using the concrete dimensions, norm bounds and deployment query volumes. Include the random-oracle model used in the paper and the justification for any claimed security against quantum oracle queries. The authors publish estimator and challenge-difference scripts alongside the [reference implementation](https://gitlab.com/raykzhao/matrict_plus/-/tree/b24f3176d2db15ca55d91c8c9cbe1cef201c5d2d).

**Appendix G, Theorem 2 covers Algorithm 1.** Xian's final rejection step calls the combined optimized `rej_op` of Algorithm 2. Section II-C discusses the sign of a witness-dependent inner product and an Extended M-LWE assumption. Appendix G leaves the anonymity analysis across note creation and spending with this optimization as future work. The deployed sampler also has finite buffers and a 512-attempt limit. Assess repeated and related transcripts, public deposit openings, recipient knowledge, entropy independence, observable timing and retries together. The missing argument leaves the anonymity claim unresolved. [Paper](https://eprint.iacr.org/2021/545.pdf) · [Shipping sampler call](native/ref/spend.c)

Diff the Xian port against the pinned n50 directory. Xian fixes the challenge RNG key and the second modulus in setup hashing, fixes the public parameter seed to a domain string, assigns serials from spend keys, canonicalizes Fiat–Shamir residues and adds bounded decoding and failure handling. Check domain separation, transcript coverage, arithmetic/encoding equivalence, and observable behavior of secret-dependent wallet operations on native and WASM targets. The integer consensus verifier and the floating-point wallet sampler have different review surfaces. [Port notes](native/README.md) · [Codec](native/codec.c) · [Engine](native/engine.c)

## Composition and trust boundaries

| Boundary | Property to adjudicate |
| --- | --- |
| Ledger and escrow | The host reads 100 distinct existing note indices in order. The wrapper checks the proof, openings as applicable and scoped spend attestations. The pool enforces fresh output keys, consumes both serials once and couples public native-currency movement to escrow atomically. Review deposits including zero, payouts, change, overflow, replay and transaction rollback. [Wire format and state rules](PROTOCOL.md) |
| Authorization and delivery | Two one-time ML-DSA-65 keys authorize each spend body, including both deliveries, chain ID, genesis pool ID and slot. The outer account independently authorizes its fee. Anyone holding a signed spend record can relay that same payment. Review when the wallets create or disclose it. ML-KEM-768, HKDF-SHA-256 and AES-256-GCM deliver the scoped amount and opening. Review invoice authenticity, sender entropy and serial/key binding separately from the lattice proof. [Wallet wire and key derivation](https://github.com/xian-technology/xian-js/blob/73e74162cc9e1f9f052366e84c46ef56c463b807/packages/client/MATRICT.md) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |
| Observers and recipients | Deposits disclose both openings and amounts. Withdrawals disclose the destination and paid amount. The fee payer, timing, note order, co-created pairs, selected references and tags are public. The SDK selects 50 rows with the same co-creation relation as the real pair. Measure how many owners remain plausible under adversarially funded decoys, known amounts and repeated activity. [Wallet ring selection](https://github.com/xian-technology/xian-js/blob/73e74162cc9e1f9f052366e84c46ef56c463b807/packages/client/src/matrict/ring.ts) |
| Recovery and infrastructure | A pre-invoice backup contains the scoped master needed to discover future receipts and derive spend authority. Recovery trusts a validating RPC for complete history because the ABCI index has no per-entry membership proofs. A compromised master exposes historical receipts. Device security, backup password strength, genesis trust, RPC transport, validator authorization and software distribution each need their own assurance. A localnet result applies to its configured validators and binaries. [SDK trust model](https://github.com/xian-technology/xian-js/blob/73e74162cc9e1f9f052366e84c46ef56c463b807/packages/client/MATRICT.md) |

## Reproduce the public evidence

Use the pinned sibling repositories and their lockfiles. Run from their shared parent. The first command needs Rust, a C compiler, Python and Node. The SDK fixture uses Go 1.27.4.

```sh
XIAN_MATRICT_PUBLIC_VECTOR="$(mktemp -d)"
export XIAN_MATRICT_PUBLIC_VECTOR
(cd xian-contracting && ./scripts/validate-matrict.sh)
(cd xian-js && npm ci && npm run build --workspace @xian-tech/types && \
  node scripts/verify-matrict-source.mjs && npm run test:matrict)
(cd xian-js && npx --no-install vitest run packages/client/tests/matrict-crypto.test.ts packages/client/tests/matrict-ring.test.ts)
(cd xian-js/packages/client/tests/fixtures/matrict && go test vector_test.go)
(cd xian-contracting && cargo run --locked --manifest-path packages/xian-matrict/Cargo.toml \
  --example verify_wallet -- "$XIAN_MATRICT_PUBLIC_VECTOR")
```

The native/WASM tests reproduce the same seeded 100-note spend, test malformed input and verify a changed proof is rejected. Both binaries share C source. The SDK test uses real proofs against an in-memory history and writes public test-chain payment and withdrawal records to the temporary directory. Go independently checks the delivery fixture and signatures on those records. The Rust example verifies the same records and checks scope, ring and tampering controls. To reproduce the shipped WASM, run the [documented build](native/README.md) with a temporary output path and compare using `cmp`. Homebrew clang/LLD 23.1.7 with the recorded wasi-sdk-34 sysroot also reproduced the distributed digest above on macOS arm64.

For committed receipts, run the [five-node instructions](https://github.com/xian-technology/xian-stack/blob/a5833ca595050866a708202b258dd910c4adf068/docs/MATRICT_LOCALNET.md). They cover default-off refusal, enabled deposit, payment, recovery from a pre-invoice backup, spending recovered funds, withdrawal and matching committed state. Save the resulting `matrict-receipts.json` with checkout and toolchain IDs. Functional tests and throughput measurements do not measure anonymity, bound side channels or establish cryptographic hardness.

On the subsequent SDK revision, run `npx --no-install vitest run packages/client/tests/matrict-product.test.ts packages/client/tests/matrict-rpc.test.ts` from the prepared `xian-js` checkout to exercise the separate fee-policy gates.

## Requested reviewer deliverables

1. A dated, attributable assessment naming the reviewed commits, artifact hashes, models and exclusions. Give separate conclusions for balance, spend authorization, recipient confidentiality, anonymity, implementation leakage and recovery trust.
2. A paper-to-code assumption map, reproducible parameter estimates with tool versions, and a reasoned result for optimized rejection across transcripts under Xian's disclosures. State residual uncertainties and which security claims operators may publish.
3. Findings with severity, affected revisions, suggested remediation and observable retest criteria. If a protocol or sampler change is necessary, identify compatibility, parameter and wallet requalification consequences before proposing a public activation.
4. An explicit recommendation to enable, enable subject to named prerequisites, or keep disabled. The network's release decision should cite the independent report and the disposition of every activation blocker.

Deliver the full report privately to the commissioning operator. For suspected vulnerabilities follow the organization's disclosure policy. Use GitHub private vulnerability reporting on the affected repository when available, or email `security@xian.technology`. Coordinate public disclosure with maintainers after mitigation. [Xian Technology security policy](https://github.com/xian-technology/.github/blob/d00d43cc96d148f2812475397fe6fc92021b6066/SECURITY.md)
