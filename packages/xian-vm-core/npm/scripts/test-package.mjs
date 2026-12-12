import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const project = mkdtempSync(join(tmpdir(), "xian-vm-consumer-"));
try {
  // CI passes the exact release archive. Local tests pack the build they just tested.
  const npm = process.env.npm_execpath;
  const tarball = process.argv[2] ? resolve(process.argv[2]) : join(project,
    execFileSync(process.execPath, [
      npm, "pack", "--silent", "--ignore-scripts", "--pack-destination", project,
    ], { encoding: "utf8" }).trim(),
  );
  const options = { cwd: project, stdio: "inherit" };
  writeFileSync(join(project, "package.json"), '{"private":true}\n');
  execFileSync(process.execPath, [
    npm, "install", "--offline", "--ignore-scripts", "--no-fund", "--no-audit", tarball,
  ], options);
  copyFileSync(new URL("../tests/consumer.mjs", import.meta.url), join(project, "consumer.mjs"));
  execFileSync(process.execPath, ["consumer.mjs"], options);
} finally {
  rmSync(project, { recursive: true, force: true });
}
