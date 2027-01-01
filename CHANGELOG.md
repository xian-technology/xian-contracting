# Changelog

The headings set the next version, see the
[changelog rules](https://github.com/xian-technology/xian-meta/blob/main/docs/REPO_CONVENTIONS.md#changelog).
Earlier releases are on [GitHub](https://github.com/xian-technology/xian-contracting/releases).

## Unreleased

### Added

- Build a one-shot POSIX prover for opt-in local wallet use. Reuse decoded private records and support isolated payment verification in the native validator host.

### Breaking

- Strict native pool calls require the matching binary record at transaction admission revision 8. Use a matching VM and genesis schedule.

## 1.6.0 - 2027-01-01

### Changed

- Python `ContractingSet` and `ContractingFrozenSet` use V2 equality by
  default. Lists such as `[True, 1]` keep both members. Archived V1 sets
  retain their historical equality.
- `ContractingClient` refuses to install a missing `submission` contract
  on a supplied driver with pending writes. Commit or roll back the
  writes first, or pass `submission_filename=None` to skip installation.

### Fixed

- Local V2 hash reads, writes and prefix scans use the VM's rendering
  for collection keys, including decimals and binary data inside them.
- Python V2 storage encoding checks nested strings and keys for surrogate
  code points so stored JSON stays readable and keeps distinct keys.
- Compiler fixtures preserve the original file's line endings so their
  input hashes match UTF-8 sources with CRLF or CR line endings.
- Source metadata includes keyword-only and variadic export parameters
  and storage declarations after functions. It excludes nested functions
  and handles a leading byte order mark or literal nulls in valid source.
- Local contract calls can run inside `driver.discarding_changes()`,
  including metered calls and calls into another contract. Events from
  previewed calls stay out of the block's system receipt.
- Reusing mutable inputs during a local preview no longer changes earlier
  driver events or the V1 archival transaction journal. Stored bytes are
  unchanged.
- Python `ContractingDecimal` arithmetic rejects text and digit sequences
  that a V2 contract would refuse as operands. Convert decimal strings
  explicitly before using them in calculations.
- Local `Variable` and `Hash` defaults retain their declared values after
  callers mutate the original collection or a missing key's result.
- Local `Hash` access rejects single slices as well as slices in
  multidimensional keys. A slice can no longer overwrite a string key
  such as `"slice(None, None, None)"`.
- Python `ContractingSet.add` avoids repeating all pairwise comparisons
  for existing members of a V2 set.
- A local proxy call's `now` option overrides an inherited client clock
  without replacing other settings or affecting later calls.
- Restoring or reattaching an incomplete driver snapshot no longer
  replaces the live pending writes before reporting a missing event log.
- Python decimal arithmetic preserves full-width integer operands until
  the result is checked. Long decimal inputs convert on the 30-place grid
  independently of Python's integer string conversion limit.
- Local storage scans apply key filters once in merged order, so a filter
  that skips a pending write cannot expose its older value on disk.
- A successful `Driver.delete_contract` removes the deleted contract's
  pending transaction journal entries from subsequent snapshots.
- Python decimal formatting matches the VM's locale-independent `n`
  presentation and its width, precision and UTF-8 byte limits.
- Local V2 hash reads and writes match the VM when a `bytes` or
  `bytearray` key part contains a single quote.
- Python wire conversion rejects surrogate code points before transaction
  preparation can silently drop a dictionary entry.
- Opening a store without a submission contract ignores ordinary state
  keys ending in artifact names and stored nulls when detecting its VM profile.
- A failed local Python `Hash.clone_from()` leaves the destination and
  transaction journal intact when a copied key exceeds the storage limit.
- Python wire validation rejects binary tag payloads that cannot be
  serialized as JSON. Plain `bytes` and `bytearray` remain valid arguments.
- `ContractingClient.build_contract_artifacts()` rejects deployment names
  that the native VM cannot accept, including inferred function names.
- Local lint, compilation and deployment keep the opening `@` when a
  contract function starts with a multiline decorator.
- Replacing a contract through `Driver.set_contract` removes stale source
  or IR when the new deployment provides only one artifact.
- A failed `Driver.delete_contract` leaves pending writes intact for retry.
- `ContractingClient.get_contracts()` recognizes only exact artifact keys
  and skips decoding unrelated state such as account balances.
- Reinitializing a frozen Python set fails before changing its members or
  invalidating an existing dictionary key.
- Combining a VM or storage set with a locally constructed wrapper in
  Python keeps booleans distinct from integers in either operand order.
- `Driver.keys_from_disk(length=...)` stops at the requested page instead
  of loading every matching key into memory.
- A contract scanning a hash pays no chi for stored `null` entries that
  the state root treats as absent.
- Storage scans now decode only visible entries as they are read. Pending
  replacements and deletions hide the previous value just as in point reads.
- Opening a second `ContractingClient` on a driver that already has the
  submission contract leaves the caller's pending writes uncommitted.
- VM compatibility reports count features in accepted source files with a
  leading byte order mark or a null character in a string literal.
- Reading a variable or a single balance through a local contract proxy
  avoids scanning all of the contract's committed state.
- The storage driver refuses an empty key before staging a batch, so it
  cannot block the next commit. An empty hash key part remains valid.
- `ContractingClient.lint` and `compile` check a Python function for imports
  of its own inferred contract name. Unnamed source can import contracts
  called `con_lint` and `con_compile`.

## 1.5.0 - 2026-12-28

### Breaking

- These methods of the state storage are gone. Use instead:
  - `keys_from_disk` for `Driver.iter_from_disk`
  - `Driver.delete` and then `commit` for `Driver.delete_key_from_disk`
  - `delete_contract` for `Driver.flush_file`
  - `flush_cache` for `Driver.clear_transaction_writes` and
    `Driver.clear_events`. It drops all pending changes
  - `batch_set({key: None})` for `LMDBStore.delete`
- `VmCompatibilityError`, the names of decorators and storage classes as
  constants, and the keys `AUTHOR_KEY` and `TYPE_KEY` are gone. Nothing used
  them any more.

### Changed

- Contracts run with execution revision 23 of `xian-tech-vm-core`. All nodes
  of a network have to switch together.
- `methods_for_contract` lists only the functions a transaction can call. It
  also returned helpers and the constructor.
- On a network with the strict account policy, the first transaction of an
  account can carry its public keys. The engine keeps them once the fee is
  paid. The keys cost nothing: the first transaction uses the same chi as any
  later one.
- The engine no longer accepts the account registration `create`. New accounts
  start with the transaction above, old Ed25519 accounts with `enroll`.
- `select_proposal` no longer takes the prefix of compact transactions.
- Submitting a contract costs less chi. An empty or padded owner is refused.
- A contract that would close an import cycle can no longer be deployed.
- The strict account policy may carry `enrollment_open`. Ed25519 signatures
  stay invalid in contracts either way.
- The Python copies of the hash and key functions in
  `contracting.stdlib.bridge` and the `Contract` helper in
  `contracting.storage` are gone. Contracts use the VM for both.
- The package no longer installs `cachetools` and `pynacl`.
