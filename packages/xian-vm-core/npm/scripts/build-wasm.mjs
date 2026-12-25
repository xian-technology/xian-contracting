import { dirname, delimiter, join } from "node:path";
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";

const env = { ...process.env };
const rustc = spawnSync("rustup", ["which", "rustc"], {
  encoding: "utf8",
  stdio: ["ignore", "pipe", "ignore"],
});

if (rustc.status === 0) {
  env.PATH = `${dirname(rustc.stdout.trim())}${delimiter}${env.PATH ?? ""}`;
}

// Apple's host archiver silently drops wasm objects. Use the LLVM tools for
// the wasm target only, honoring explicit cross-compilation settings.
let llvmBin = "";
if (process.platform === "darwin") {
  const brew = spawnSync("brew", ["--prefix", "llvm"], { encoding: "utf8" });
  if (brew.status === 0) {
    const bin = join(brew.stdout.trim(), "bin");
    if (existsSync(join(bin, "llvm-ar"))) llvmBin = bin;
  }
}
env.CC_wasm32_unknown_unknown ??= join(llvmBin, "clang");
env.AR_wasm32_unknown_unknown ??= join(llvmBin, "llvm-ar");

// The browser build: no LMDB (C) and no Python, only the engine over its
// in-memory store. Arguments after `--` go to cargo.
const result = spawnSync(
  "wasm-pack",
  [
    "build",
    "..",
    "--target",
    "bundler",
    "--out-dir",
    "npm/dist",
    "--out-name",
    "xian_vm_core",
    "--no-pack",
    "--features",
    "wasm",
    "--no-default-features",
    "--locked",
    "--config",
    join(import.meta.dirname, "../../../wasm-release.toml"),
    ...process.argv.slice(2),
  ],
  {
    env,
    stdio: "inherit",
  }
);

if (result.error) {
  console.error(result.error.message);
  process.exit(1);
}

process.exit(result.status ?? 1);
