import json
import subprocess
import tomllib

import pytest

from scripts import check_rust_patches as probe


@pytest.mark.parametrize("name", ["unic-emoji-char", "unic-ucd-ident", "hax-lib-macros"])
def test_candidate_drops_only_selected_patch_and_its_packaging_dependency(tmp_path, name):
    probe.prepare(tmp_path, name, True)
    for root in probe.ROOTS[name]:
        manifest = tomllib.loads((tmp_path / root / "Cargo.toml").read_text())
        assert name not in manifest["patch"]["crates-io"]
        assert name not in manifest.get("dev-dependencies", {})
        assert name not in manifest.get("target", {}).get("cfg(hax)", {}).get("dependencies", {})
    vm = tomllib.loads((tmp_path / "xian-vm-core/Cargo.toml").read_text())
    assert set(vm["patch"]["crates-io"]) == {*probe.ROOTS, "unicode_names2"} - {name}
    compiler = tomllib.loads((tmp_path / "xian-compiler-core/Cargo.toml").read_text())
    assert compiler["dependencies"]["rustpython-parser"]["version"] == (
        "0.4" if name == "hax-lib-macros" else "*"
    )
    assert vm["dependencies"]["libcrux-ml-dsa"]["version"] == (
        "*" if name == "hax-lib-macros" else "=0.0.12"
    )
    assert not list(tmp_path.rglob("Cargo.lock"))


def result(warnings, vulnerabilities=None, code=1):
    return subprocess.CompletedProcess(
        [],
        code,
        json.dumps({"warnings": warnings, "vulnerabilities": {"list": vulnerabilities or []}}),
    )


def test_known_unicode_family_only_and_no_hidden_blockers():
    patch = "unic-ucd-ident"
    issue = {"package": {"name": patch}, "advisory": {"id": "RUSTSEC-2025-0100"}}
    warnings = {"unmaintained": [issue]}
    assert probe.verdict(result(warnings), patch) == "KEEP"
    assert probe.verdict(result(warnings, [{}]), patch) == "BLOCKED"
    assert probe.verdict(result({"yanked": [issue]}), patch) == "BLOCKED"
    assert probe.verdict(result({}, code=0), patch) == "REVIEW"
    with pytest.raises(ValueError):
        probe.verdict(result({}), patch)
    with pytest.raises(ValueError):
        probe.verdict(subprocess.CompletedProcess([], 0, "{}"), patch)


def test_probe_never_builds_and_rejects_local_fallback(monkeypatch):
    commands = []

    def run(args, cwd, **kwargs):
        commands.append(args[:2])
        if args[1] == "generate-lockfile":
            (cwd / "Cargo.lock").write_text(
                '[[package]]\nname="unic-emoji-char"\nversion="0.9.0"\n'
            )
        else:
            pytest.fail("audit of the local replacement would give a false positive")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(ValueError, match="still using"):
        probe.probe("unic-emoji-char", probe.VM, False)
    assert commands == [["cargo", "generate-lockfile"]]


def test_trials_continue_after_errors_and_stop_after_review(monkeypatch):
    calls = []

    def trial(name, root, upgrade):
        calls.append((name, root, upgrade))
        if name == probe.HAX:
            raise OSError("offline")
        return "REVIEW" if root == probe.COMPILER else "KEEP"

    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(probe, "probe", trial)
    assert probe.main() == 1
    assert len(calls) == 10
    assert (probe.HAX, probe.MATRICT, True) in calls
    assert ("unic-emoji-char", probe.COMPILER, True) not in calls


def test_unrelated_advisory_for_known_crate_still_blocks():
    issue = {"package": {"name": "proc-macro-error2"}, "advisory": {"id": "unrecognized"}}
    warnings = {"unmaintained": [issue]}
    assert probe.verdict(result(warnings), probe.HAX) == "BLOCKED"


@pytest.mark.parametrize(
    "report",
    [
        {"warnings": [], "vulnerabilities": {"list": []}},
        {"warnings": {}, "vulnerabilities": {}},
    ],
)
def test_incomplete_audit_cannot_recommend_retirement(report):
    with pytest.raises(ValueError, match="invalid cargo audit"):
        probe.verdict(subprocess.CompletedProcess([], 0, json.dumps(report)), probe.HAX)
