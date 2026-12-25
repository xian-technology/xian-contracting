"""A rehearsal runs the release build on a commit that has no tag yet, and publishes nothing."""

import re
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
AUDITS = ("rust-audit", "npm-audit", "windows-proof")


def jobs():
    text = WORKFLOW.read_text().split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z][a-z-]*):\n", text, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def condition(body):
    found = re.search(r"^    if: (?:\|\n)?((?:.*&&\n)*.*)$", body, re.MULTILINE)
    return found.group(1) if found else ""


def test_jobs_that_can_publish_do_not_run_in_a_rehearsal():
    publishing = {name: body for name, body in jobs().items() if ": write" in body}
    assert set(publishing) == {"publish", "publish-npm", "github-release"}
    for name, body in publishing.items():
        assert "!inputs.rehearse_tag &&" in condition(body), name
        assert "||" not in re.sub(r"\([^()]*\)", "", condition(body)), name


def test_a_rehearsal_runs_every_other_job_on_its_own_commit():
    text = WORKFLOW.read_text()
    assert "ref: refs/tags/" not in text
    assert text.count("inputs.rehearse_tag && github.sha") == 1
    for name, body in jobs().items():
        if "actions/checkout@" in body:
            assert "ref: ${{ env.SOURCE_REF }}" in body, name
        if name in AUDITS:
            assert "release_tag: ${{ !inputs.rehearse_tag && " in body, name


def test_the_run_title_names_the_rehearsed_tag():
    """The orchestrator in xian-stack finds a rehearsal by this title."""
    assert "format('Rehearsal of {0}', inputs.rehearse_tag)" in WORKFLOW.read_text()
