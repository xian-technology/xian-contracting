// Run from a fresh project that only has the release tarball installed.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { VmChain, runtimeInfo } from "@xian-tech/vm";

const manifest = JSON.parse(readFileSync("node_modules/@xian-tech/vm/package.json", "utf8"));
assert.equal(manifest.name, "@xian-tech/vm");
assert.equal(JSON.parse(runtimeInfo()).version, manifest.version, "WASM and npm versions differ");
assert.ok(!manifest.private, "VM tarball is marked private");
assert.equal(manifest.publishConfig.access, "public");

const environment = { now: { __time__: [2026, 1, 1, 0, 0, 0, 0] }, chain_id: "local" };
const chain = new VmChain(JSON.stringify({ environment }));
try {
  const request = { sender: "alice", environment, chi_budget: 100_000 };
  const deployment = JSON.parse(chain.deploy(JSON.stringify({
    ...request, name: "con_demo", source: "@export\ndef double(value: int):\n    return value * 2\n",
  })));
  assert.equal(deployment.status, 0, deployment.error);
  const outcome = JSON.parse(chain.call(JSON.stringify({
    ...request, contract: "con_demo", function: "double", kwargs: { value: 21 },
  })));
  assert.equal(outcome.status, 0, outcome.error);
  assert.equal(outcome.result, "42");
} finally {
  chain.free();
}
