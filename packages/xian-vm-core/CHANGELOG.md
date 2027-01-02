# Changelog

The headings set the next version, see the
[changelog rules](https://github.com/xian-technology/xian-meta/blob/main/docs/REPO_CONVENTIONS.md#changelog).
Earlier releases are on [GitHub](https://github.com/xian-technology/xian-contracting/releases).

`@xian-tech/vm` is built from the same sources and has the same versions.

## Unreleased

### Added

- On explicitly enabled test pools, settle private payments and withdrawals together with the fee from private notes. Single-proof payments require a separate genesis opt-in.

### Breaking

- Require admission revision 8 for strict native pool records. Expose read-only V4 inclusion paths at a matching committed root.

## 0.5.0 - 2027-01-01

### Breaking

- Upgrade the VM and node together to `xvm-host-api-3`. Rust callbacks
  passed to `LmdbEnv::write` now receive `&mut Txn`. Finish using borrowed
  reads before calling `put`, `delete` or `clear`. The LMDB format is
  unchanged.

### Added

- Native validators can use `execution_fee` to quote a paid simulation
  with the same precision as fee settlement.
- Python tools can call `render_storage_key_part(value)` to render one
  V2 hash dimension exactly as the VM does, including nested collections.

### Fixed

- A fee-free call can run in a driver's preview without trying to open a
  second undo scope. Paid calls still reserve the sender's budget in their
  own scope. Events from discarded previews stay out of the block's
  system receipt.
- Hash scans skip stored `null` entries that the state root excludes. Such
  entries in imported storage can no longer change the chi cost of a scan.
- A complete storage key must contain at least one byte. The driver and
  state root reject empty keys before a commit can fail in LMDB.
- A panic in a native LMDB callback releases the read slot or write lock.
  Interrupted writes are discarded so the next writer can continue.

## 0.4.0 - 2026-12-28

### Added

- `module_load_failure_json` (Rust: `load_failure`) says why no transaction can
  load a compiled contract. It stays silent about code that depends on stored
  values, other contracts, the caller, the block or the chain.
- `contract_import_failure` (Rust: `import_failure`) says why no call can
  prepare the imports of a contract, such as an import cycle.
- `@xian-tech/vm` exports the functions of `@xian-tech/compiler`. A page that
  uses both only has to load the VM.

### Changed

- Execution has revision 23 and admission revision 11, transaction admission
  revision 7 and account authorization revision 4. Chi costs, some error
  texts and the set of accepted contracts change, so all nodes of a network
  have to switch together.
- The host API is `xvm-host-api-2`. A node has to call `record_chain` and
  offer `system_receipt`, which report what the chain itself changes in a
  block.
- The compiler rules of this release refuse more contracts. See the changelog
  of `xian-compiler-core`.
- Work is charged where it was free or too cheap: items of an iterator,
  rendered text, checks of annotated arguments, large literals, chained
  assignments, and objects whose size a contract chooses.
- Loading or emitting an event with many fields costs less. A contract with
  more than about 130 event fields could not be loaded before.
- Submitting a contract costs less chi. An empty or padded owner is refused.
- A deployment that would close an import cycle is refused. No call could run
  such contracts. The deployment also pays for the size of the contracts it
  imports, directly or through others.
- Names in a contract can have at most 511 bytes.
- `@xian-tech/vm` is about 20% smaller to download.
- A call no longer decodes the code of a contract that has not changed since
  the last call.
- A `Hash` entry costs the same in every form. Reading or writing it through
  another name, or writing it in a swap, a chained assignment or a loop, cost
  too little.
- The memory limit of a transaction covers the constructors it runs. Each
  constructor had its own limit before, so nested deployments could take
  gigabytes. It also covers the values a contract keeps from its storage.
- A contract whose code outside its functions fails is refused when it is
  submitted, also without a constructor. It was accepted before, and then every
  call of it failed. Submitting a contract without a constructor costs a few chi
  more.

### Fixed

- Reading a stored set, or checking a transaction with a set in its arguments,
  takes time in proportion to the size of the set. One unsigned transaction of
  85 KB could keep a node busy for a tenth of a second.
- Contracts could stop a network with an endless iterator, a list that
  contains itself, or a `bytearray` appended to itself.
- Validators could disagree about object identity, and about calls with many
  arguments when memory was almost full.
- `records[key()] = value()` evaluates the value before the key, like Python.
  With side effects in both it wrote to another entry.
- Entries of a `Hash` work as targets in swaps, chained assignments and `for`
  loops.
- One failed call could write a receipt of several megabytes.
- A damaged database gives a storage error that names the key, instead of a
  crash.
- Cached contracts take about a quarter of the memory.
- A contract with many globals and many statements outside its functions could
  make each call of it take seconds for little chi.
- A function called from a loop or a condition outside all functions sees the
  names that statement has bound so far. It saw older values.
- A large `default_value` of a `Hash` or `Variable` could make each read take
  milliseconds for little chi, and many of them could fill a node's memory. It
  now counts towards the memory limit of a transaction.
- `Hash.all()` stays fast after a transaction has written many entries.
- A `ForeignHash` can be read through another name, for example a parameter.
- An exported function can use types like `list[tuple[str, int]]`. Each position
  of the tuple has its own type. Every value was refused before.
- A node that finds a chain made for another release of the same protocol asks
  for that release. It named the protocol the node already had.
- `bytes(n)` with a very large `n` fails with the same text in the browser and
  on a node.
