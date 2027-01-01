# xian-vm-core

`xian-vm-core` is the Rust-side consumer of the versioned `xian_ir_v1` contract IR emitted by the Xian compiler.

```mermaid
flowchart LR
  Source["Contract source"] --> Compiler["xian-compiler-core"]
  Compiler --> IR["xian_ir_v1"]
  IR --> Validator["Rust IR validator"]
  Validator --> VM["Native VM interpreter"]
  VM --> Host["Block host: storage and syscalls"]
  Host --> State["Deterministic state and events"]
  Fixtures["Golden fixtures and vectors"] --> Validator
  Fixtures --> VM
```

Supported scope:

- deserialize the structural JSON IR
- validate its top-level invariants and recursive node shapes
- instantiate validated modules and execute their IR using the chain-selected numeric rules
- provide one Rust-owned contract for the Python frontend to target
- run transactions for the node (`BlockExecutor` for blocks, `execute_tx` for
  one call) and expose the Python-facing surface `xian-abci` and
  `contracting` use via `xian_vm_core._native`

The experimental native XIAN pool calls `matrict.verify(action, record)`. The
VM reserves 4,000 chi for a deposit or 40,000 for pay and withdrawal before
decoding the record. Storage and execution cost additional chi. Only the
canonical pool contract can use this syscall on an enabled chain.
The executor retains up to 512 decoded notes per run. It rereads and charges
each ledger entry, reuses bytes only for an exact match at the same index
and verifies every proof. No verification result is cached.
[Record format and authorization](https://github.com/xian-technology/xian-contracting/blob/main/packages/xian-matrict/PROTOCOL.md)

## Native validator host

Enable the opt-in `validator` Cargo feature to use `xian_vm_core::validator`
from a native Rust application. It enables the shared engine and LMDB
without pulling in Python. This interface is for matching source checkouts.
The host supplies live policy and authorization checks, block order and the
commit boundary. The engine executes prepared transactions against the host's
overlay. The application must discard an interrupted run before retrying.

For paid simulations, pass the estimated chi and the rate returned by
`valid_chi_rate` on the same committed parent to `execution_fee`. The amount
is in XIAN, truncated to 30 fractional digits. On free metered chains the
host reports zero regardless of the chi used.

For hybrid transactions, the host reads the committed record and policy and
passes the keys, epoch, role, signed payload and frame to
`verify_account_proof`. After authorization use
`prepared_cached_tx` for ordinary transactions and openings. Only call
`prepared_transition` for an authenticated lifecycle operation, using the
signed wire bytes and the committed transition cost. Both paths use
`with_minimum` for the chain fee floor.

For governed patch files, `parse_wire_json` checks V2 JSON numbers and
preserves object order and tagged values for hashing. It accepts UTF-8,
UTF-16 and UTF-32 files with Unicode scalar text and uses the VM JSON
nesting limit. Validate actual state values with `decode_stored_value`
after canonicalizing them. Storage remains UTF-8. Use `is_truthy` for
stored flags and `valid_chi_rate` for changes to `CHI_RATE_KEY`.

For contract views and simulation, use `QueryCall::execute` with the
host's input hash and block metadata. Use an unmetered, fee-free policy
and `None` for views. For each simulation round pass an `Estimate` with
the proposed supply, the simulation budget, the fee floor and the metered
transaction size. Each call forks the overlay, returns its writes and
events, and leaves the original state unchanged. Keep the same committed
store for every round by pinning a snapshot or serializing the query with
commits. A query never distributes fee rewards.

Run the external Rust host tests with
`cargo test --locked --no-default-features --features validator --test validator`.
They exercise nonce staging, root rollback, both signature components, compact
call preparation, lifecycle fees, isolated views and simulation estimates.

## Numeric profiles

The chain selects a profile for artifact admission and execution. Every module
in a call uses that profile. `runtime_info(vm_profile="xian_vm_v2")` reports
execution revision `xvm-execution-23`, bytecode version `xvm-2` and gas schedule
`xvm-gas-8`. It also reports the admission revision of the compiler linked
into the VM. Every execution entry point runs V2. `runtime_info` and
`supports_execution_policy` know only `xian_vm_v2`. The interpreter has no
V1 numeric rules: it refuses to instantiate a module whose `vm_profile` is not
`xian_vm_v2`. V1 IR still validates with its own constant rules (for migration
and archival tooling), but current code does not execute V1; replaying earlier
execution semantics requires the corresponding pinned release.

`runtime_info` also reports `host_api_revision` (`xvm-host-api-3`), the
revision of the interface a node calls in this crate. It changes whenever a
binding or crate API the node uses is added, removed or changes signature or
semantics; xian-abci refuses to start unless it matches exactly.

A `Hash` entry is an assignment target wherever a dict entry is one: in
`h[a], h[b] = h[b], h[a]`, `h[a] = h[b] = v`, `for h[a] in values` and through
a local name or a parameter of the same contract. Every write is recorded and
charged like `h[k] = v`. A value loaded from storage stays a copy, so
`h[k][x] = v` changes no storage. Foreign hashes stay read-only.

An exported `*args: T` checks and promotes each extra positional argument
as `T`, and `**kwargs: T` each extra keyword value; an unannotated star
parameter takes any value.

V2 external entrypoints must be exported functions. Constructors execute only
through trusted deployment. Code-hash inspection accepts only the `runtime`,
`ir` and `source` selectors; other kinds fail.

V2 failures carry their exception type and arguments as structured data from
the VM, including exceptions raised by a constructor during deployment and
builtin exceptions raised by host syscalls. The failure text is never parsed:
contract data inside a message cannot select an exception type, and a failure
without structured data remains an opaque message.

A local `Variable.get()` returns its declared default immediately after
`set(None)`, including within the same call. Foreign reads see the deletion
as `None`. A hash key or prefix that exceeds the rendering limits fails the
transaction before accessing storage.

For Python tools, `render_storage_key_part(value)` applies the VM's
rendering and separator checks to one V2 hash dimension. For example,
`render_storage_key_part([Decimal("2.00")])` returns `"[2]"`. Split
multidimensional keys first. The caller checks the total key length,
including the contract, variable and separators.

V2 `Hash.all(*prefix)` and `Hash.clear(*prefix)` select the whole hash only
when called without arguments; `""` is an ordinary first dimension. V2
`crypto.key_is_valid` accepts exactly 64 lowercase hex characters.

The `xvm-gas-8` schedule retains the charges for element work: every value comparison (including identical
members) and dictionary key probe, every member of a container that is copied
or allocated, and every node of a value passed across a contract boundary costs
one unit of 24 raw chi, in addition to the operation's own gas. Text and binary
payloads count by size: one unit per 64 bytes copied, per 128 bytes compared
(`==`, `<`, sorting), per 8 bytes searched or copied by a string operation
(`find`, `count`, `in`, `replace`, `split(sep)`, `join`, slicing, indexing,
`decimal(text)`), and per 2 bytes of per-character work (`upper`, `lower`,
`isalpha`, `isdigit`, `islower`, `isalnum`, `split()`, `int(text)`). Each entry a
whole-hash scan (`Hash.all`, `clear`, `clone_from`) visits costs 2,560 raw chi
on top of its read bytes. Pending element work is charged before the next
expression or statement; one operation may perform at most 2^20 units before it
is charged, and exceeding that fails the transaction. CPU time per charged chi
of every operation family stays within a small constant factor of plain
interpreter work (`tests/metering_bounds.rs`, `scripts/metering_calibration.py`).

Declaring or emitting an event costs the work of its schema and payload, which
grows with the square of the field count (`tests/event_metering.rs`).

V2 dictionaries use a hash index. A lookup,
membership test, `get`, insert, overwrite, `setdefault`, `update` entry, `pop` or
`popitem` hashes the key (one unit per key node and per 8 payload bytes),
compares the key only with entries of the same hash (one unit each, as before)
and changes the dictionary in place, so lookup and update costs do not grow
with the dictionary size. Removing an entry also costs one unit per 16 later entries it moves
up. Dictionary displays, comprehensions, `dict()`, `fromkeys()` and `|` build
through the same index. Insertion order, the retained first key, iteration and
the errors are unchanged. Equal keys hash equally under V2 equality: integers
by value (`True` and `1` are different V2 keys), text and bytes by payload,
tuples by their items and frozensets by their size.

V2 storage keys are bounded to LMDB's 511-byte maximum
(`MAX_STORAGE_KEY_BYTES`). An oversized write fails its transaction, including
constructor writes and `clone_from`. A hash key longer than 511 bytes is invalid
for reads too; a whole key that exceeds the limit only after its contract/hash
prefix is added finds nothing. Compiler admission (`xian.lint.E024`) limits
variable names to 446 bytes and hash names to 445 bytes so declarations fit under
a 64-byte contract name. Hash entry keys remain checked at runtime.

Canonical timedelta wire values use `{"__delta__":[days,seconds]}`, exactly two
safe integers; datetimes use `{"__time__":[...]}`, three to seven safe integers.
The block executor settles timedelta and bytearray writes and events natively.

`xvm-gas-7` (`xvm-execution-15`) charges module preparation before parsing or
traversing its IR: the existing read tariff of 2 raw chi per UTF-8 IR byte and
storage-key byte, once per module per transaction. Static imports, dynamic
imports, metadata IR reads and nested constructors share the execution budget
and loaded-module allowance; cache warmth does not change the price. A failed
preparation pays for the work charged before failure and retains no contract
effects. Every transaction, including unmetered system calls, loads at most
512 modules and 16 MiB of aggregate IR text, with the existing depth bound of
128. The block's IR-read cache is also bounded so failed calls cannot retain an
unlimited number of different modules until the block ends.

One V2 transaction may use at most 1,000,000 chi (`max_tx_chi` in
`runtime_info()`); a larger or zero budget is capped there. Node fee policies set
their per-transaction caps at or below this ceiling.

F-string output is limited to 128 KiB in UTF-8 bytes across the complete result, including literal text and every interpolated field. The VM checks each append before allocating the aggregate output.

Each transaction permits at most 128 active interpreter frames. Function entry, recursive expression and block evaluation, comprehension generators, assignment traversal and lazy iterator advancement share this bound across contracts, module initialization and constructors. The bound also applies without chi metering. Exceeding it returns an execution error and rolls back transaction effects; frames unwind so later executions can proceed.

The VM has one number model: `int` and `decimal` (ContractingDecimal). It holds
no binary floats and no raw `decimal.Decimal` values; its Python boundary refuses
both ("binary float and raw Decimal are unavailable in xian_vm_v2").

A V2 numeric annotation promotes integers to exact decimal values at the
contract boundary. A promoted set or frozenset uses canonical member order
for the new types, including for iteration and persistence.

V2 integers have a maximum magnitude of 512 bits. Fixed decimals have 30 fractional places and magnitude below `10**61`. Fractional literals carry exact decimal text. Numeric `/` returns a decimal, truncating toward zero at the smallest representable unit. Decimal multiplication uses the same rule. Integer `//` rounds down and `%` follows the divisor's sign. Integer exponentiation requires a nonnegative integer exponent. Boolean values are distinct from numbers.

`quantize(value, places, mode)` supports 0 through 30 places with `toward_zero`, `floor`, `ceil` and `half_even`. `sqrt(value)` returns the floor of the square root on the decimal grid. `round(x)` and `round(x, n)` follow Python: `round(decimal)` is an int rounded half to even (as `Decimal.__round__`); `round(decimal, n)` is a decimal rounded half to even to `n` places (`n` may be negative; past 30 places it changes nothing); `round(int)` is the int and `round(int, n)` an int (negative `n` rounds to tens, hundreds, ... half to even). A bool is neither number, `n` must be an int or `None`, arguments are positional, a result outside the V2 ranges fails, and the work is bounded for any `n`; `round` costs one numeric operation, like `quantize`.

`random.random()` returns a decimal in `[0, 1)` on the 30-place grid: `randbelow(10**30) / 10**30`, drawn from the transaction's SHA3 random stream exactly as `randrange(10**30)` draws, and charged like the other random syscalls. Python's `random()` returns a 53-bit binary float; Xian's returns an exact 30-digit decimal, usable wherever a decimal is. `mul_div_floor(a, b, d)` and `mul_div_ceil(a, b, d)` use an exact intermediate integer product and require a positive divisor. The bounded numeric formatter truncates discarded decimal places toward zero. Apply `quantize` first to select a different display rounding mode. Fixed decimal values and large integers use exact tagged JSON at the network boundary.

## Node storage

The node's state lives in one LMDB environment per directory, opened through
`xian_vm_core.LmdbEnvironment` (LMDB 0.9.37 vendored under `vendor/lmdb`).
`contracting.storage` uses it for every read and write; the py-lmdb package is
only used by contracting's tests that prove file and lock compatibility.

Rust readers, including pinned snapshots, receive `&Txn`. A callback passed
to `LmdbEnv::write` receives `&mut Txn`. The `get` and `scan_from` methods
borrow LMDB's bytes directly. Finish using those bytes before any update,
even to a different key. Copy a value with `to_vec()` if you need it after
calling `put`, `delete` or `clear`. A scan must finish before the same
transaction can update any key.

The block's pending writes live in `xian_vm_core.BlockState` (`src/block_state.rs`),
owned by the contracting `Driver`: a key-ordered map from key to the stored value
bytes LMDB will hold (or a pending deletion), and one discarding scope that
undoes a transaction's changes. A commit
writes the bytes unchanged in one LMDB transaction and clears the overlay only
when the write succeeded.

`LmdbEnvironment.snapshot()` pins a read-only MVCC view for a complete query or
simulation, accepted by `execute_tx` in place of the live environment. Its
point reads and scans see one committed state even across worker threads. A
map resize or environment close invalidates existing snapshots and cursors;
retry the complete query on a fresh snapshot. This lets storage grow without
mixing commits in a query or holding consensus behind a long-running reader.
Close a snapshot explicitly when its query finishes; `close()` is idempotent
and releases its reader slot even if the Python object is retained. Persistent
snapshots and cursors share `max_pinned_readers()`, derived from the store's
actual `max_readers()` with 16 slots reserved for short consensus reads.

Under V2 the VM reads contract state itself: a `Variable` or `Hash` key is read
from the block overlay, else from LMDB, and decoded in Rust
(`src/stored_value.rs`), giving the same value Python's `decode` gives; keys the
transaction's own host syscalls staged are read from its host writes first. A
stored value the reader rejects is a host fault (`LmdbStorageError`), never a
transaction outcome. Tooling that hashes or stores values outside execution
uses `stored_value_bytes(value)`, the bytes `BlockState.write_value` stores.

The overlay also records what the chain itself changes in a block
(`src/chain_record.rs`): system calls, governed patches and the node's own
records. `StateView::record_chain` says whether the next writes belong to the
chain or to the block's transactions, and the last writer of a key answers for
it. Calls in a driver's preview contribute neither writes nor events to the
record. `take_chain_receipt` ends the record. It returns `{"events":[...],"state":[...]}`
in the format of transaction receipts, or nothing when the chain changed
nothing. `state` holds the final value of each key that differs from what the
committed state and the transaction receipts already say.

### State root (`xian-state-root-v4`)

The application hash is the root of a binary Merkle trie over the hashed
state keys (`src/state_root.rs`; which keys are hashed is the node's
`HashedKeys`). It is a function of the set of (key, stored bytes) only:

- `path = sha256("xian-state-root-v4:path:" | key)`, 256 bits read most
  significant bit first; bit `d` picks the side at depth `d` (0 left, 1 right);
- `leaf = sha256("xian-state-root-v4:leaf:" | len8(key) | key | len8(stored) | stored)`,
  `stored` being the exact LMDB value bytes and `len8` a big-endian u64; a
  stored JSON `null` is an absent key;
- the hash of the entries whose paths share a `d`-bit prefix is
  `sha256("xian-state-root-v4:empty")` for none, the leaf for one, else
  `sha256("xian-state-root-v4:node:" | hash(next bit 0) | hash(next bit 1))`;
  the root is that hash at `d = 0`.

A leaf sits one level below the longest path prefix it shares with any other
key, so the trie is about `log2(keys)` deep. Sinking a key `k` levels deeper
costs about `2^k` key grinds, and no path is longer than 256. Writes mark their
branches stale; the root hash rehashes each stale branch once per block. The
v3 treap it replaces let ground keys make the tree as deep as they were many.
xian-abci's `tests/unit/state_root_reference.py` computes the definition in
plain Python as the test oracle.

## Committed stores and builds

Execution reads committed state through one trait, `CommittedStore`
(`src/committed_store.rs`): the stored bytes at a key, and an ordered scan from
one snapshot. Keys are ordered by their bytes (LMDB's `memcmp` order). Two
backends implement it: the node's `LmdbEnv` and `MemoryStore`
(`src/memory_store.rs`, a `BTreeMap` over key bytes) for the browser build and
tests. Writes are staged in the block overlay either way; its `commit` hands
them to the backend's own writer. The 511-byte key bound is a consensus rule
of the engine, not of a backend.

Cargo features:

- `lmdb` (default): the vendored LMDB (a C build) and `lmdb_env`;
- `engine`: the block executor, block host and state view;
- `python-extension` = `engine` + `lmdb` + PyO3 (the node's wheel, unchanged);
- `wasm` = `engine` + wasm-bindgen, built with `--no-default-features`
  and the C verifier for [`@xian-tech/vm`](https://github.com/xian-technology/xian-contracting/blob/main/packages/xian-vm-core/npm/README.md). It exposes a
  chain in memory (`src/sandbox/`) that runs transactions with the code
  `execute_tx` runs and commits them into a `MemoryStore`.

The scenario in `tests/vectors/sandbox` pins that both backends agree: its
transcript (`transcript.txt`, every outcome, the exported store and the state
root) is written by the LMDB backend (contracting
`tests/integration/test_vm_sandbox_parity.py`) and reproduced byte for byte by
the in-memory store in Rust (`sandbox::tests`) and by the WebAssembly build
under Node (`npm/tests/vm.test.mjs`).

## Execution coverage

- local function calls and builtin calls such as `len`, `range`, `str`, and
  `isinstance`
- aggregate/container helpers such as `sorted`, `sum`, `min`, `max`, `all`,
  `any`, `reversed`, and `zip`
- explicit storage ops for `Variable` and `Hash`
- foreign storage reads for `ForeignVariable` and `ForeignHash`, including
  function-local references with dynamic contract/variable targets
- arbitrary-precision integer values instead of `i64`-only VM integers
- fixed-precision `decimal(...)` construction and arithmetic
- native `datetime.datetime` / `datetime.timedelta` values, including
  `datetime.datetime.strptime(...)`, arithmetic, comparison, and common field
  access
- bigint-oriented builtins, including
  `int(..., base)`, `pow(base, exp, mod)`, and `format(value, "064x")`
- `hashlib.sha3(...)` and `hashlib.sha256(...)`
- `crypto.verify(...)` and `crypto.key_is_valid(...)`
- `LogEvent` emission
- static-import and dynamic-import contract export calls
- native container method calls used by contracts today, including
  `dict.keys()`, `dict.values()`, `dict.items()`, `dict.get()`, and the common
  mutable list helpers `append`, `extend`, `insert`, `remove`, and `pop`
- native string helpers, including
  `lower()`, `isalnum()`, `startswith(...)`, and `join(...)`
- Python-style subscript slicing for `list`, `tuple`, and `str`, including
  slices such as `value[2:]`
- sequence repetition for `list`, `tuple`, and `str`

Contract ownership is enforced on both direct transactions and cross-contract
calls. A non-null stored owner must match the immediate caller: the sender for
an entry call, or the calling contract for a nested call. Unowned contracts
remain publicly callable.

Only the currently executing `submission` contract may deploy contracts or
change owner/developer metadata. Constructors and other user contracts cannot
invoke those privileged syscalls directly. An owning contract can call
`submission.change_owner`; the submission contract still checks its immediate
caller before applying the change. Developer changes use the same pattern.

These ownership and metering rules affect transaction outcomes and charges.
Validators must activate a runtime version with these rules together.

Custom `importlib.enforce_interface` predicates receive an immutable
`InterfaceSubject` containing only `kind`, `name`, `args` and `storage_type`.
Function arguments are positional-name tuples; storage types are family-name
strings. The subject never contains a live foreign callable, storage handle or
class. Standard Func/Var matchers accept it for delegation. Local predicates
run in the inspecting contract's frame under the ordinary transaction budget;
their result is tested for truthiness and errors propagate normally. Missing or
None members and ordinary values retain their existing callback-free behavior.
Subjects cannot be persisted, exposed as public results or passed between
contracts. See the [surface coverage contract](https://github.com/xian-technology/xian-contracting/blob/main/tests/surface/README.md#metadata-only-interface-predicates)
for the exact fields and complementary boundary tests.

The crate includes curated historical Python observations with pinned
provenance, plus independent semantic expectations and model-based tests. Rust
checks preserve those expected results without executing a maintained Python
contract engine or deriving oracle values from the VM under test.

Metering covers both host-side data costs and VM execution:

- one transaction budget is shared by the entry executor, host operations, and
  every serial or nested constructor; starting a constructor never resets it
- metered storage keys and values and event fields together must use less
  than 128 KiB per transaction, including all constructors. The host charges
  deployment metadata separately. The entry return value has its own 128 KiB
  exclusive limit
- constructors share the caller's pending storage writes in execution order.
  A deployment reserves its name while the constructor runs. A failed
  constructor rolls back the transaction, including earlier factory writes
- metered execution uses the supplied budget capped at the profile's ceiling
  (1,000,000 chi); a zero budget uses that cap, while explicitly unmetered execution remains available for trusted
  local tooling
- failed execution discards writes and events but retains measured work and
  contract cost attribution, including failed constructors
- developer reward weights count each contract's own work once. A caller
  excludes the full cost of every nested call, including its descendants
- storage reads, writes, transaction bytes, and return-value bytes are charged
  directly in the VM host path
- execution cost is driven by the explicit gas schedule (`xvm-gas-8`) over VM
  statements, expressions, calls, and loop iterations
- module initialization is metered, so first-load authored contracts do not get
  free global-declaration and module-body execution
- `contract.exists(...)`, `contract.has_export(...)`, `contract.info(...)`, and
  related contract metadata syscalls resolve directly against chain state and
  IR in the block host
- authored contract storage persists `__xian_ir_v1__`, and the block host
  requires that validator-derived artifact for execution; stored
  `__source__` remains available for dashboards, BDS, and other inspection
  tooling
- native deployment accepts cleartext source only, rejects submitted
  `deployment_artifacts`, charges the deployment (15,000,000 raw plus 100 per
  submitted source byte) before compiling, and derives `vm_ir_json` through
  the pinned compiler before staging writes
- native deployment requires explicit deterministic `now` context from the
  caller; the host does not fall back to local wall-clock time for submission
  metadata
- the native deployment path validates the compiler-produced IR before staging
  writes or executing constructors
- source deployment and offline artifact tooling use the canonical Rust
  compiler and validate source-to-IR identity; the block host does not compile
  or execute contract source as Python bytecode
- the five-node localnet exercises native execution and prefix-scan access patterns

That parity corpus covers:

- storage/event flows
- range/list/dict control-flow helpers
- foreign storage reads
- fixed-precision decimal semantics
- datetime/timedelta behavior
- bigint parsing, modular arithmetic, and hex formatting
- hashing and ed25519 verification helpers
- static-import and dynamic-import nested contract calls
- real authored token, registry, game, and oracle flows across repos, including:
  `currency.transfer(...)`, `stable_token.burn(...)`,
  `reflection_token.transfer(...)`, `profile_registry.create_channel(...)`,
  `turn_based_games.join_match(...)`, and `oracle.price_info(...)`

The Xian VM and canonical compiler are Rust-owned. Independent semantic models
and pinned historical evidence define checks on observable execution behavior;
host-language implementation details are not a language specification.

The crate ships a small PyO3/maturin surface for integration work:

- `runtime_info()` / `runtime_info_json()`
- `supports_execution_policy(...)`
- `validate_module_ir(...)` / `validate_module_ir_json(...)`
- `decode_and_validate_transaction(raw, chain_id)`: transaction admission
- `TransactionAdmissionCache(chain_id, max_entries=..., max_bytes=...)`:
  application-scoped reuse of successful static admission for exact wire
  bytes. `decode(raw)` returns a fresh Python document. The caller still
  applies its raw transaction size and live-state rules. The cache evicts
  least-recently-used entries against both limits and can be disabled with a
  zero limit. `stats()` reports hits, misses, evictions, entries and the
  conservative byte charge for retained wire bytes and native documents.
- `select_proposal(raws, batch, byte_limit)` and
  `admit_batch(raws, batch, on_error, on_success)` use a fresh admission
  context for each pass. The host resolves current authority and fee rules.
  Selection tracks byte and chi budgets and orders contiguous compact spends.
  Ordered validation stops at the first rejection when `on_success` is absent.
  During finalization it reports deterministic refusals and propagates host
  faults.
- `BlockSession(driver)` coordinates one block at a time. `begin` orders
  evidence, clock services and admission, and captures admitted nonces.
  Run the executor to completion before calling `receipts`. This stages
  nonces even for failed calls. `finalize` runs penalty and epoch services
  and asks the host to prepare updates and the root before detaching the
  overlay. A block in which the chain changed something also calls the host's
  `system_receipt(response, receipt)`. `commit` persists the marker with that overlay, then commits the
  staged root. A failed atomic write keeps the overlay hidden for retry.
  On interrupted execution, wait for the worker and call `rollback` before
  using the driver again. The host supplies the chain-specific services,
  owns serialization of requests and controls publication.
- `BlockExecutor`: a block's transactions from their wire bytes, with fees,
  rewards and receipts. Fees and rewards use `ContractingDecimal` arithmetic
  (`settlement.rs`, `tx_rewards.rs`): paid mode charges execution chi plus half
  of unused supplied chi, rounded down, divided by `chi_rate`. Reward shares
  use execution chi alone, are truncated, and never exceed that execution fee.
  Unused-chi charges, the burn share and dust are burned. Invalid paid ratios
  (negative or totaling more than one) pay no rewards. Free mode creates no
  fee debit or fee-derived reward.
  `run_receipts` and `run_receipts_profiled` produce the same ordered
  receipt bytes in both detail modes. With `include_details=False`, the VM
  releases each successful result and reward breakdown after encoding it.
  The Python projection still carries writes and events for ABCI. Failures
  retain their structured details for the host's error formatter.
  `add_batch` accepts already admitted document and wire pairs and queues
  them together. It may reuse a cached document for the exact wire bytes.
  Execution context, fee minimums and transition charges are rebuilt for
  the current block.
- `execute_tx(environment, overlay, ...)`: one call by the block executor's
  rules over any `BlockState` (pass `overlay.snapshot()` to drop the
  effects); the simulator, contract views, genesis deploys and the local
  `ContractingClient` use it
- Fee-free calls can share a driver's open preview scope. A call that
  charges fees needs its own scope for the temporary reservation. Run
  paid simulations on a separate overlay.
- `LmdbEnvironment`, `BlockState`, `StateRootTree`, `state_root_leaf_hash`,
  `stored_value_bytes(value)`
- `validated_chi_rate(value)`: the chain chi rate rule (a positive integer
  whose fee arithmetic is representable), which admission, genesis building
  and state patches apply before the executor would refuse the rate

Node-side code uses the capability surface to check exact runtime policy before
executing transactions through the Rust engine. There is no Python execution
host.

Execution and its host operations run in Rust. Follow
[the runtime backlog](https://github.com/xian-technology/xian-contracting/blob/main/docs/EXECUTION_BACKLOG.md) for pending work; the
parity corpus is evidence for its recorded cases, not full language coverage.

## Releases

Push a `vm-core-vX.Y.Z` tag with matching versions in `pyproject.toml` and
`Cargo.toml` after `../../scripts/validate-release.sh` passes. The release
workflow builds native wheels for Linux, macOS Intel/ARM and Windows, and a
source distribution. PyPI Trusted Publishing uses project `xian-tech-vm-core`,
owner `xian-technology`, repository `xian-contracting`, workflow `release.yml`
and environment `pypi-xian-vm-core`.

Runtime semantics are consensus-sensitive. Validators must use the same
accepted VM version; existing histories containing previously failed dynamic
foreign-storage calls need an explicit upgrade boundary.

## Private payment verification

On Unix, the native Python extension overlaps verification of adjacent
private payments by default. The application and one isolated helper run
the same native verifier. The application still resolves the current notes,
checks the inputs and applies spends, fees and writes in order. A missing
helper or an unusable result falls back to local verification.

For serial verification, set `XIAN_MATRICT_VERIFY_PROCESSES=1` in the
application environment before startup. Unset it or set it to `2` to enable
the helper. Other values select serial verification. Compare publication
times under load when several validators share CPU. This local setting
leaves consensus rules, fees and block capacity unchanged.

## Local VM diagnostics

Setting `XIAN_VM_TRACE_CALLS` or `XIAN_VM_TRACE_STATEMENTS` enables best-effort
UTC diagnostic lines on stderr. Each VM instance reads both flags when
it starts. Records contain bounded contract/function names,
operation kinds, success/error status and the process ID for worker correlation.
They omit caller/signer identifiers,
arguments, return values, storage contents and exception text. Diagnostic sink
errors are ignored so a closed stderr cannot change execution results or chi.
These timestamps are operator metadata; they are never part of VM outputs.

### Contract account proofs in execution revision 22

`crypto.verify_account(owner, msg, signature)` uses the node-owned registry
view under account policy v1 or v2. The lowercase 64-hex owner identifies
the record. Its active key pair and epoch authenticate the 3,401-byte hybrid
frame supplied in lowercase hex. Missing authority or a mismatched proof
returns `False`. The proof uses the signing role `contract_proof`. Its
payload is one byte with the length of the verifying contract's name
(`ctx.this`), that name, the decoded owner and the UTF-8 message (up to
65,536 bytes). A proof for one contract fails in every other contract and in
every other role. The caller must bind the chain, purpose, terms, deadline
and nonce. The host
reserves 645,000 raw units plus 8 per message byte before decoding the proof.

### Account authorization in execution revision 16

`decode_account_candidate(raw, chain_id)` checks the canonical V2 wire
grammar and returns a candidate. ABCI verifies the account proofs against
the current registry and policy before calling the block executor.
`verify_account_proof(ed_public, pq_public, epoch, role, payload, frame)` is the
one account proof verifier of the node and the VM. It checks the frame tag and
epoch, builds the role-bound signing transcript and verifies strict Ed25519 and
pure ML-DSA-65 with the empty context. Both must verify. The shared vectors in
`tests/fixtures/account_proofs.json` pin the transcript and every refusal. Ordinary
hybrid calls retain their sender and use the full framed signature for
`__input_hash` and meter the complete wire form. Strict-policy ordinary spends use
five tag/version bytes (`5849414e01` in hex), 3,401 raw signature bytes and
the canonical UTF-8 V2 payload. Byte metering counts the actual compact
wire length. The migration envelope keeps its canonical ASCII document size.
The first spend of an account is an opening: the tag ends in `02`, and 3,968
bytes of public keys stand before the payload. The decoder refuses an opening
whose sender is not the address of its keys. `charged_bytes(raw)` is the wire
without these keys. Every price uses it, so a first spend costs what a later
one costs. The executor stores the record of the keys once the fee was
reserved, also when the call fails, and never replaces a stored record.
Lifecycle operations use `add_account_transition(raw, transition_chi)` only
after authorization. They settle fees, rewards, receipts and the one account
record in the normal ordered block overlay.

Both spellings of the VM's Ed25519 verification primitive consult consensus
state before accepting a signature. A recorded owner always requires hybrid
transaction authority. Strict account policy v2 also disables Ed25519
verification for unknown owners and disables the zk host, including raw and
registered BN254 proof verification. The migration policy v1 retains legacy
verification for accounts without a record. A strict policy may also carry the
boolean `enrollment_open`: the node then lets the addresses that genesis listed
under `_accounts.legacy:` register keys once. The VM treats both strict forms
alike. The node owns policy activation.


After verifying a strict spend, ABCI passes the exact committed record and
policy bytes as `authority` to `TransactionAdmissionCache.check_account_live`.
The native check reads that authority, nonce, balance and chi rate in one
LMDB snapshot and applies current fee limits. Only successful admissions
enter the bounded LRU. With `proven=False` the check retains nothing: the
application uses it to refuse an opening without money before it verifies the
signatures. The record in `authority` is `None` for an account without one. An overlay or irregular state requires the application
checks before `remember_account`. A changed authority invalidates a hit.

The cache belongs to one application and chain ID. For an exact wire match,
`account_document` returns a fresh copy of the decoded document. Proposal and
execution paths always authorize it against their own account registry.

## WebAssembly builds and releases

In `npm/`, run `npm ci` and `npm test` with Node.js 24.5 or newer, Rust with
the `wasm32-unknown-unknown` target, wasm-pack, Clang and llvm-ar. On macOS
the build detects Homebrew LLVM. For custom toolchains set
`CC_wasm32_unknown_unknown` and `AR_wasm32_unknown_unknown`. The tests run
the shared parity scenario and install the packed module in an empty project.

Publish the native `vm-core-vX.Y.Z` release first. Keep the Cargo, Python
and npm versions identical. After GitHub checks pass, push `vm-wasm-vX.Y.Z`
on the validated commit. The release workflow compares the engine sources
with the native tag, checks the packed module's runtime version and exercises
deployment and a call before publishing. The WASM tag only publishes npm
and GitHub artifacts.

Configure the npm trusted publisher for `@xian-tech/vm` with repository
`xian-technology/xian-contracting`, workflow `release.yml`, environment `npm`
and permission to publish. The workflow requests an OIDC token and publishes
with provenance. To retry a failed publication, rerun the failed jobs on the
existing tag.
