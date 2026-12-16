"""Audit fresh Rust resolutions in temporary directories without compiling candidates."""

import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

PACKAGES = Path(__file__).resolve().parents[1] / "packages"
COMPILER = "xian-compiler-core"
VM = "xian-vm-core"
MATRICT = "xian-matrict"
HAX = "hax-lib-macros"
ROOTS = {"unic-ucd-ident": (COMPILER, VM), "unic-emoji-char": (COMPILER, VM), HAX: (MATRICT, VM)}
UNIC = {
    "unic-char-property": "RUSTSEC-2025-0081",
    "unic-char-range": "RUSTSEC-2025-0075",
    "unic-common": "RUSTSEC-2025-0080",
    "unic-ucd-version": "RUSTSEC-2025-0098",
    "unic-ucd-ident": "RUSTSEC-2025-0100",
    "unic-emoji-char": "RUSTSEC-2025-0090",
}


def parents(name):
    return ("libcrux-ml-dsa",) if name == HAX else ("rustpython-parser", "rustpython-ast")


def relax_parents(text, expected, name):
    for parent in parents(name):
        spec = expected.get("dependencies", {}).get(parent)
        if spec:
            text = re.sub(
                rf'(?m)^({re.escape(parent)}\s*=\s*\{{[^\n]*?version\s*=\s*")[^"]+"',
                r'\g<1>*"',
                text,
            )
            spec["version"] = "*"
    return text


def candidate(text, root, name, upgrade):
    expected = tomllib.loads(text)
    patches = expected.get("patch", {}).get("crates-io", {})
    if name in patches:
        owner = ROOTS[name][0]
        prefix = "" if root == owner else f"../{owner}/"
        source = {"path": f"{prefix}patches/{name}"}
        if patches.pop(name) != source:
            raise ValueError(f"{root}: unexpected patch source for {name}")
        for table in (
            expected.get("dev-dependencies", {}),
            expected.get("target", {}).get("cfg(hax)", {}).get("dependencies", {}),
        ):
            if name in table and table.pop(name) != source:
                raise ValueError(f"{root}: unexpected direct source for {name}")
        text = re.sub(rf"(?m)^{re.escape(name)}\s*=.*$", "", text)
    if upgrade:
        text = relax_parents(text, expected, name)
    if tomllib.loads(text) != expected:
        raise ValueError(f"{root}: unexpected manifest layout")
    return text


def prepare(work, name, upgrade):
    for manifest in PACKAGES.glob("*/Cargo.toml"):
        root = manifest.parent.name
        target = work / root
        # Cargo only needs the manifests and target paths to generate a lock.
        for path in [manifest, *manifest.parent.glob("patches/*/Cargo.toml")]:
            dest = target / path.relative_to(manifest.parent)
            (dest.parent / "src").mkdir(parents=True, exist_ok=True)
            (dest.parent / "src/lib.rs").touch()
            if path == manifest:
                dest.write_text(candidate(path.read_text(), root, name, upgrade))
            else:
                shutil.copyfile(path, dest)


def only_known(warnings, name):
    known = {"proc-macro-error2": "RUSTSEC-2026-0173"} if name == HAX else UNIC
    if set(warnings) != {"unmaintained"}:
        return False
    group = warnings["unmaintained"]
    return bool(group) and all(
        known.get(item["package"]["name"]) == item["advisory"]["id"] and item["advisory"]["id"]
        for item in group
    )


def verdict(result, name):
    report = json.loads(result.stdout)
    warnings = report.get("warnings")
    vulnerabilities = report.get("vulnerabilities", {}).get("list")
    if (
        result.returncode not in (0, 1)
        or not isinstance(warnings, dict)
        or not isinstance(vulnerabilities, list)
    ):
        raise ValueError("invalid cargo audit result")
    if vulnerabilities:
        return "BLOCKED"
    if warnings:
        return "KEEP" if only_known(warnings, name) else "BLOCKED"
    if result.returncode:
        raise ValueError("audit did not complete successfully")
    return "REVIEW"


def probe(name, root, upgrade):
    with tempfile.TemporaryDirectory(prefix="xian-rust-") as directory:
        work = Path(directory)
        prepare(work, name, upgrade)
        cwd = work / root
        subprocess.run(["cargo", "generate-lockfile", "--quiet"], cwd=cwd, check=True, timeout=180)
        packages = tomllib.loads((cwd / "Cargo.lock").read_text())["package"]
        if any(p["name"] == name and "source" not in p for p in packages):
            raise ValueError(f"still using the local {name} patch")
        result = subprocess.run(
            ["cargo", "audit", "--no-fetch", "--deny", "warnings", "--json"],
            cwd=cwd,
            stdout=subprocess.PIPE,
            timeout=180,
            check=False,
        )
        status = verdict(result, name)
        relevant = {name, *parents(name), "proc-macro-error2"}
        versions = " ".join(
            f"{p['name']}@{p['version']}" for p in packages if p["name"] in relevant
        )
        print(
            status,
            root,
            name,
            "parent upgrade" if upgrade else "current constraints",
            versions,
            flush=True,
        )
        if status == "BLOCKED":
            report = json.loads(result.stdout)
            print(report["warnings"], report["vulnerabilities"]["list"], file=sys.stderr)
        return status


def main():
    subprocess.run(["cargo", "audit", "update-db"], check=True, timeout=180)
    failed = False
    for name, roots in ROOTS.items():
        for root in roots:
            manifest = tomllib.loads((PACKAGES / root / "Cargo.toml").read_text())
            if name not in manifest.get("patch", {}).get("crates-io", {}):
                continue
            for upgrade in (False, True):
                try:
                    status = probe(name, root, upgrade)
                    failed |= status == "BLOCKED"
                    if status == "REVIEW":
                        break
                except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
                    print("ERROR", root, name, error, file=sys.stderr)
                    failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
