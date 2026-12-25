# @xian-tech/vm

Deploy and call Xian contracts locally in a browser worker or Node.js. The
WebAssembly package includes the compiler and runs transactions with the
native VM's execution engine. Each `VmChain` holds its own state in memory.

## Quick start

```sh
npm install --save-exact @xian-tech/vm
```

Save this as `demo.mjs` and run `node demo.mjs` with Node.js 24.5 or newer.
For browsers, use a bundler that loads WebAssembly modules, such as webpack
with `experiments.asyncWebAssembly` enabled. Serve WASM as `application/wasm`.

```js
import { VmChain, runtimeInfo } from "@xian-tech/vm";

const environment = { now: { __time__: [2026, 1, 1, 0, 0, 0, 0] }, chain_id: "local" };
const request = { sender: "alice", environment, chi_budget: 100_000 };
const chain = new VmChain(JSON.stringify({ environment }));
try {
  const deployment = JSON.parse(chain.deploy(JSON.stringify({
    ...request, name: "con_demo", source: "@export\ndef double(value: int):\n    return value * 2\n",
  })));
  if (deployment.status !== 0) throw new Error(deployment.error);

  const outcome = JSON.parse(chain.call(JSON.stringify({
    ...request, contract: "con_demo", function: "double", kwargs: { value: 21 },
  })));
  if (outcome.status !== 0) throw new Error(outcome.error);
  console.log(JSON.parse(runtimeInfo()).version, outcome.result); // VM version and "42"
} finally {
  chain.free();
}
```

TypeScript consumers can use `import type { CallRequest, DeployRequest,
TxOutcome } from "@xian-tech/vm/types"`.

## Compatibility and isolation

The pre-1.0 JavaScript API is experimental. Pin the exact version matching
`xian-tech-vm-core` on your target node. Check `JSON.parse(runtimeInfo())`
for the version, VM profile, execution revision, gas schedule and compiler
admission revision. Recheck snapshots and replay tests before upgrading.
Local execution uses the supplied sender and environment. It does not
authenticate a signer, submit a transaction or establish consensus.

Metering defaults to on. Set a positive `chi_budget` on both deployments and
calls to bound execution. Zero selects the VM ceiling. With `metering: false`
there is no step limit. Use `commit: false` for a dry run.

For untrusted contracts, limit input sizes and run the VM in a dedicated
worker. Enforce a wall-clock deadline from the parent, terminate the worker
on timeout and restore the last trusted snapshot in a new worker. A timer
inside a worker cannot interrupt a synchronous call. Treat imported state as
privileged and keep secrets out of the worker.

## API

`VmChain` (all requests and results are JSON strings; shapes in `types.d.ts`):

| method | |
| --- | --- |
| `new VmChain(options?)` | a chain holding the `submission` contract (`CreateOptions`) |
| `clone()` | an independent copy |
| `exportState()` / `exportStateBytes()` | the committed state (`StateSnapshot`, keys in byte order) |
| `VmChain.importState(text)` / `importStateBytes(bytes)` | a chain from a snapshot; every key and value is checked |
| `deploy(request)` | `DeployRequest` -> `TxOutcome` (`submission.submit_contract`) |
| `call(request)` | `CallRequest` -> `TxOutcome` |
| `get(key)` | the wire JSON text at a full key, or `undefined` |
| `items(prefix, limit?)` | `[[key, wireText], ...]` in key order |
| `setValue(key, wireText?)` | store a value, or delete the key |
| `removeContract(name)` | delete every key of a contract |
| `contracts()` / `contract(name)` | names; `ContractInfo` (source, IR, exported functions and their arguments) |
| `stateRoot()` | hex state root over every key not starting with `__` |

Functions: `runtimeInfo()` (engine versions), `canonicalDecimal(text)`, and
every function of [`@xian-tech/compiler`](https://github.com/xian-technology/xian-contracting/blob/main/packages/xian-compiler-core/npm/README.md)
with the same name and result. A page that uses this package does not need to
load the compiler package as well.

A malformed request or snapshot throws; a transaction that fails returns a
`TxOutcome` with `status` 1.

## Values

Values use the node's wire format (the transaction and stored-value encoding):
safe integers as JSON numbers, larger ints as `{"__big_int__": "..."}`,
decimals as `{"__fixed__": "1.5"}` (canonical text), datetimes as
`{"__time__": [y, m, d, h, mi, s, us]}`, timedeltas as `{"__delta__": [days, seconds]}`,
bytes as `{"__bytes__": "hex"}`, sets in the `xian-set-1` codec. Request
arguments are canonicalized and decoded strictly, as a signed transaction is:
a JS float is refused. Results carry every value as wire JSON *text*; a value
the wire format cannot carry appears as `{"__repr__": "..."}`.

## License

The sandbox uses MIT-licensed Xian code and includes the 0BSD MatRiCT+ reference. The bundled third-party notices identify the native verifier components. [Third-party notices](THIRD_PARTY_NOTICES.txt)
