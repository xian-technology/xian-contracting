"""One-shot prover contract. Run after abi.py with its two public output files."""

import subprocess
import sys
from pathlib import Path


def check(program, spend_file, wire_file):
    spend = Path(spend_file).read_bytes()
    wire = Path(wire_file).read_bytes()

    def run(data):
        return subprocess.run([program], input=data, capture_output=True, timeout=30)

    proof = run(spend)
    assert proof.returncode == 0 and not proof.stderr
    assert len(proof.stdout) == 76810
    assert proof.stdout[:8960] + proof.stdout[9882:] == wire[806400 + 7168 :]
    for invalid in (b"", spend[:-1], spend + b"\0", bytes(len(spend))):
        result = run(invalid)
        assert result.returncode and not result.stdout and not result.stderr


if __name__ == "__main__":
    check(*sys.argv[1:])
