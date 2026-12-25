import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  VmChain,
  canonicalDecimal,
  compileContractSourceJson,
  compilerVersionJson,
  diagnoseContractJson,
  runtimeInfo,
} from "../dist/xian_vm_core.js";

const vectors = new URL("../../tests/vectors/sandbox/", import.meta.url);
const read = (name) => readFile(new URL(name, vectors), "utf8");

const environment = {
  now: { __time__: [2026, 11, 15, 12, 0, 0, 0] },
  block_num: 7,
  chain_id: "xian-sandbox-1",
};

async function deployed() {
  const chain = new VmChain(JSON.stringify({ environment }));
  const outcome = JSON.parse(
    chain.deploy(
      JSON.stringify({
        sender: "alice",
        name: "con_token",
        source: await read("con_token.py"),
        constructor_args: { supply: 500 },
        environment,
      }),
    ),
  );
  assert.equal(outcome.status, 0, outcome.error);
  return chain;
}

function call(chain, fn, kwargs, extra = {}) {
  const request = { sender: "alice", contract: "con_token", function: fn, kwargs, environment, ...extra };
  return JSON.parse(chain.call(JSON.stringify(request)));
}

// The same scenario as the LMDB backend (xian-contracting
// tests/integration/test_vm_sandbox_parity.py) and vm-core's Rust test.
test("the WebAssembly build matches the LMDB backend byte for byte", async () => {
  const scenario = JSON.parse(await read("scenario.json"));
  const chain = new VmChain(JSON.stringify(scenario.create));
  const lines = [];
  for (const step of scenario.steps) {
    const [[kind, original]] = Object.entries(step);
    const request = { ...original };
    if (request.source_file !== undefined) {
      request.source = await read(request.source_file);
      delete request.source_file;
    }
    lines.push(kind === "deploy" ? chain.deploy(JSON.stringify(request)) : chain.call(JSON.stringify(request)));
  }
  lines.push(chain.exportState(), chain.stateRoot());
  assert.equal(lines.join("\n") + "\n", await read("transcript.txt"));
  chain.free();
});

test("a call reports its result, writes and events as wire text", async () => {
  const chain = await deployed();
  const outcome = call(chain, "transfer", { amount: { __fixed__: "1.5" }, to: "bob" });
  assert.equal(outcome.status, 0);
  assert.equal(outcome.result, '{"__fixed__":"1.5"}');
  assert.deepEqual(outcome.writes[1], ["con_token.balances:bob", '{"__fixed__":"1.5"}']);
  assert.equal(outcome.events[0].data, '{"amount":{"__fixed__":"1.5"}}');
  assert.equal(chain.get("con_token.balances:bob"), '{"__fixed__":"1.5"}');
  assert.equal(chain.get("con_token.balances:nobody"), undefined);
});

test("a JS float is refused, as the node refuses it", async () => {
  const chain = await deployed();
  assert.throws(() => call(chain, "add", { a: 0.1, b: 0.2 }), /arguments the VM does not take/);
  const exact = call(chain, "add", { a: { __fixed__: "0.1" }, b: { __fixed__: "0.2" } });
  assert.equal(exact.result, '{"__fixed__":"0.3"}');
});

test("a failed call reports its message and commits nothing", async () => {
  const chain = await deployed();
  const before = chain.exportState();
  const outcome = call(chain, "transfer", { amount: 501, to: "bob" });
  assert.equal(outcome.status, 1);
  assert.equal(outcome.error, "Insufficient balance.");
  assert.equal(chain.exportState(), before);
});

test("snapshots round-trip as text and bytes; clones are independent", async () => {
  const chain = await deployed();
  const snapshot = chain.exportState();
  assert.equal(VmChain.importState(snapshot).exportState(), snapshot);
  assert.equal(VmChain.importStateBytes(chain.exportStateBytes()).stateRoot(), chain.stateRoot());
  const copy = chain.clone();
  call(copy, "transfer", { amount: 5, to: "bob" });
  assert.equal(chain.exportState(), snapshot);
  assert.notEqual(copy.exportState(), snapshot);
  assert.throws(() => VmChain.importState('{"format":"xian-vm-state/1","entries":[["a","1.5"]]}'), /snapshot value/);
});

test("contract metadata gives the call forms", async () => {
  const chain = await deployed();
  assert.deepEqual(JSON.parse(chain.contracts()), ["con_token", "submission"]);
  const info = JSON.parse(chain.contract("con_token"));
  assert.equal(info.construct.name, "seed");
  assert.deepEqual(info.methods[0].arguments.map((argument) => argument.name), ["amount", "to"]);
  assert.equal(chain.contract("con_missing"), undefined);
  chain.setValue("con_token.metadata:note", '"hi"');
  assert.equal(chain.get("con_token.metadata:note"), '"hi"');
  chain.setValue("con_token.metadata:note");
  assert.equal(chain.get("con_token.metadata:note"), undefined);
  chain.removeContract("con_token");
  assert.deepEqual(JSON.parse(chain.items("con_token.")), []);
});

test("the package exports the compiler its deployments use", async () => {
  const chain = await deployed();
  const compiled = JSON.parse(compileContractSourceJson("con_token", await read("con_token.py")));
  const stored = (key) => JSON.parse(chain.get(`con_token.${key}`));
  assert.equal(compiled.vm_ir_json, stored("__xian_ir_v1__"));
  assert.equal(compiled.source, stored("__source__"));
  assert.equal(JSON.parse(diagnoseContractJson("con_broken", await read("con_broken.py")))[0].severity, "error");
  assert.equal(JSON.parse(compilerVersionJson()).admission_revisions.xian_vm_v2, JSON.parse(runtimeInfo()).compiler_admission_revision);
});

test("helpers: canonical decimals and runtime info", () => {
  assert.equal(canonicalDecimal("1.50"), "1.5");
  assert.throws(() => canonicalDecimal("abc"));
  assert.equal(JSON.parse(runtimeInfo()).execution_revision, "xvm-execution-23");
  assert.equal(JSON.parse(runtimeInfo()).compiler_admission_revision, "xian-admission-11");
  assert.equal(JSON.parse(runtimeInfo()).zk, false);
  assert.equal(JSON.parse(runtimeInfo()).matrict, true);
});

function deployProbe(chain, contract, expression) {
  return JSON.parse(chain.deploy(JSON.stringify({
    sender: "alice",
    name: contract,
    source: `@export\ndef check():\n    return ${expression}`,
    environment,
  })));
}

test("the historical pairing host cannot be enabled on a current sandbox", () => {
  const chain = new VmChain(JSON.stringify({ environment }));
  chain.setValue("__runtime_features.zk", "true");
  const probe = deployProbe(chain, "con_pairing_probe", "zk.is_available()");
  if (probe.status === 0) {
    const before = chain.exportState();
    const result = call(chain, "check", {}, { contract: "con_pairing_probe" });
    assert.equal(result.status, 1);
    assert.equal(chain.exportState(), before);
  } else {
    assert.equal(probe.status, 1);
    assert.equal(chain.contract("con_pairing_probe"), undefined);
  }
  chain.free();
});

test("only the canonical pool can call the private XIAN verifier", () => {
  const chain = new VmChain(JSON.stringify({ environment }));
  chain.setValue("__runtime_features.matrict", "true");
  const contract = "con_private_probe";
  const probe = deployProbe(chain, contract, 'matrict.verify("deposit", "")');
  assert.equal(probe.status, 0, probe.error);
  const before = chain.exportState();
  const result = call(chain, "check", {}, { contract });
  assert.equal(result.status, 1);
  assert.match(result.error, /pool/);
  assert.equal(chain.exportState(), before);
  chain.free();
});

// usize is 32 bits in WebAssembly. Counts and widths past 2^32 must not wrap:
// the native node reads them as 64-bit values (vm review, 21 Dec 2026).
test("counts and widths past 2^32 behave as on the node", () => {
  const chain = new VmChain(JSON.stringify({ environment }));
  const cases = [
    ["con_wide_replace", "b'aaaa'.replace(b'a', b'b', 2**32 + 1)", 0, '{"__bytes__":"62626262"}'],
    ["con_wide_str_replace", "'aaaa'.replace('a', 'b', 2**32 + 1)", 0, '"bbbb"'],
    ["con_wide_split", "b'a,b,c'.split(b',', 2**32 + 1)", 0, '[{"__bytes__":"61"},{"__bytes__":"62"},{"__bytes__":"63"}]'],
    ["con_wide_str_split", "'a,b,c'.split(',', 2**32 + 1)", 0, '["a","b","c"]'],
    ["con_wide_rsplit", "'a,b,c'.rsplit(',', 2**32 + 1)", 0, '["a","b","c"]'],
    ["con_wide_ljust", "'a'.ljust(2**32 + 5)", 1, "string allocation limit exceeded"],
    ["con_wide_zfill", "'5'.zfill(2**32 + 3)", 1, "string allocation limit exceeded"],
  ];
  for (const [contract, expression, status, expected] of cases) {
    const probe = deployProbe(chain, contract, expression);
    assert.equal(probe.status, 0, probe.error);
    const outcome = call(chain, "check", {}, { contract });
    assert.equal(outcome.status, status, `${expression}: ${outcome.error}`);
    assert.equal(status === 0 ? outcome.result : outcome.error, expected, expression);
  }
  chain.free();
});
