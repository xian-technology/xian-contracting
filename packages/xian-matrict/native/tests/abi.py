"""Test the public binary API with a ledger assembled from funded fixture notes."""

import ctypes
import hashlib
import sys

lib = ctypes.CDLL(sys.argv[1])
invoke = lib.xmt_call
invoke.argtypes = [
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_uint32,
]
invoke.restype = ctypes.c_int


def try_call(op, data, size):
    out = ctypes.create_string_buffer(size) if size else None
    status = invoke(op, data, len(data), out, size)
    return status, out.raw if out else b""


def call(op, data, size):
    rc, result = try_call(op, data, size)
    assert rc == 0, (op, rc)
    return result


def seed(i):
    return hashlib.sha256(f"public conformance example/{i}".encode()).digest()


def amount(n):
    return n.to_bytes(8, "little")


def exercise():
    assert try_call(1, b"", 3584)[0]
    for n in (0, (1 << 64) - 1):
        minted = call(2, amount(n) + seed(9999), 4941)
        assert call(3, amount(n) + minted[4480:], 4480) == minted[:4480]
    notes = []
    for i in range(100):
        key = seed(4 * i)
        serial = seed(4 * i + 1)
        value = amount(i + 1)
        pk = call(1, key + serial, 3584)
        coin_open = call(2, value + seed(4 * i + 2), 4941)
        assert call(3, value + coin_open[4480:], 4480) == coin_open[:4480]
        notes.append((pk + coin_open[:4480], key + serial + coin_open[4480:] + value))
    ledger = b"".join(n[0] for n in notes)
    row = 17
    keys = b"".join(call(1, seed(600 + i) + seed(700 + i), 3584) for i in range(2))
    witness = notes[2 * row][1] + notes[2 * row + 1][1]
    spend = (
        ledger + row.to_bytes(4, "little") + witness + keys + amount(27) + amount(44) + seed(999)
    )
    assert len(spend) == 814686
    wrong_sum = spend[:-48] + amount(28) + spend[-40:]
    assert try_call(4, wrong_sum, 76810)[0]
    wrong_owner = bytearray(spend)
    wrong_owner[806404] ^= 1
    assert try_call(4, bytes(wrong_owner), 76810)[0]
    result = call(4, spend, 76810)
    coins, openings = result[:8960], result[8960:9882]
    assert call(3, amount(27) + openings[:461], 4480) == coins[:4480]
    assert call(3, amount(44) + openings[461:], 4480) == coins[4480:]
    wire = ledger + keys + coins + result[9882:]
    call(5, wire, 0)
    # This corpus also pins agreement with an independent corrected reference verifier.
    assert (
        hashlib.sha256(wire).hexdigest()
        == "140fc456b645c2e7670b841c2a821de1ffb4770a843df64c2d279c5415e37781"
    )
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=4) as executor:
        statuses = list(executor.map(lambda _: try_call(5, wire, 0)[0], range(12)))
    assert 0 in statuses and set(statuses) <= {0, 4}
    call(5, wire, 0)
    assert try_call(5, wire[:-1], 0)[0]
    assert try_call(5, bytes([wire[0] ^ 1]) + wire[1:], 0)[0]
    assert try_call(5, wire[:-1] + bytes([wire[-1] ^ 1]), 0)[0]
    assert try_call(3, amount(1) + bytes([255]) * 461, 4480)[0]
    assert try_call(6, bytes([255]) * 3584, 0)[0]
    if len(sys.argv) >= 3:
        from pathlib import Path

        Path(sys.argv[2]).write_bytes(wire)
        if len(sys.argv) == 4:
            Path(sys.argv[3]).write_bytes(spend)
    print(
        "100 funded notes, genuine spend, revealed amounts, deterministic verify and negative controls passed"
    )


if __name__ == "__main__":
    exercise()
