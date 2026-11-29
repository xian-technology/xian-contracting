# Read historical private notes

The retired Groth16/BN254 pool used Xian’s note wallet. Its final source
snapshot includes both historical X25519 delivery and opt-in XND3
ML-KEM-768 delivery. Replaying an old chain also requires that chain's
matching historical node, VM and checkpoint. A historical proof cannot
authorize an operation in the current pool.

Use an isolated Python 3.14 environment on a computer you trust with the
viewing keys. Install the toolkit from the exact Git commit below. The source
build requires a Rust toolchain. The distribution for this source is
`xian-tech-zk` 0.2.2. The older tagged release 0.2.1 can read earlier
X25519 envelopes. Use the pinned source for XND3.

```sh
uv venv --python 3.14 historical-note-reader
uv pip install --python historical-note-reader/bin/python \
  'xian-tech-zk[pq-delivery] @ git+https://github.com/xian-technology/xian-contracting@8325b99ef9e3fd45660826b9741dede986e5257c#subdirectory=packages/xian-zk'
```

Copy finalized historical output records from a trusted archive. Each record
requires the note commitment, ciphertext and ledger index. XND3 also requires
the transaction-local output index and the original chain and asset context.
The following example reads a backup produced by `ShieldedWallet.export_seed_json()`
and an array of those records. Run it with the isolated interpreter. It prints
the count while keeping the restored keys and recovered openings private.

```python
import json
from pathlib import Path
from xian_zk import ShieldedWallet

wallet = ShieldedWallet.from_seed_json(Path("wallet-seed.json").read_text())
records = json.loads(Path("finalized-output-records.json").read_text())
found = wallet.sync_records(records).discovered_notes
print(len(found))
```

The old package can build transactions and proving bundles. Keep historical
recovery offline and submit current transactions with a current wallet. An
old viewing key can decrypt its archived deliveries. Legacy BN254 pool
entitlements and current native private XIAN use distinct ledger histories.
A migration needs trusted pre-transition state and the protocol approved for
that chain.

[Archived package source and recovery APIs](https://github.com/xian-technology/xian-contracting/tree/8325b99ef9e3fd45660826b9741dede986e5257c/packages/xian-zk) · [Earlier tagged source](https://github.com/xian-technology/xian-contracting/tree/1534394452451267397286f8083b220dcfbb4717/packages/xian-zk)
