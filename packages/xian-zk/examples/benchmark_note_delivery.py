"""Run with xian-tech-zk[pq-delivery]. Prints wallet CPU and per-output wire sizes."""

import json
import platform
import statistics
from importlib.metadata import version
from time import thread_time_ns

from cryptography.hazmat.backends.openssl.backend import backend
from xian_zk import (
    ShieldedNote,
    ShieldedViewingKeyBundle,
    asset_id_for_contract,
    decrypt_note_message,
)
from xian_zk.pq_note_delivery import PQNoteRecipient, PQNoteViewingKey, seal_note

SAMPLES = 200


def timing(operation):
    samples = []
    for i in range(SAMPLES + 10):
        start = thread_time_ns()
        operation()
        if i >= 10:
            samples.append((thread_time_ns() - start) / 1000)
    return dict(
        median_us=round(statistics.median(samples), 2), mean_us=round(statistics.mean(samples), 2)
    )


def measure():
    asset = asset_id_for_contract("con_pq_fixture")

    def field(i):
        return f"0x{i:064x}"

    out = ShieldedNote(field(7), 137, field(11), field(13)).to_output()
    opts = dict(chain_id="local-note-test", asset_id=asset, output_index=1)
    result = dict(
        platform=platform.platform(),
        cpu=platform.machine(),
        python=platform.python_version(),
        cryptography=version("cryptography"),
        openssl=backend.openssl_version_text(),
        pynacl=version("pynacl"),
        samples=SAMPLES,
        warmups=10,
        unit="thread CPU microseconds",
        memo="Δ",
        plaintext_bytes=len(out.to_message(asset, "Δ").to_json().encode()),
        rows=[],
    )
    for suite in ("legacy-v2", "mlkem-v3"):
        cls = PQNoteViewingKey if suite == "mlkem-v3" else ShieldedViewingKeyBundle
        views = [cls.generate() for _ in range(3)]
        for count in (1, 2, 3):
            if suite == "mlkem-v3":
                recipient = PQNoteRecipient(out.owner_public, views[0].public_key)
                extras = [v.public_key for v in views[1:count]]

                def seal():
                    return seal_note(out, recipient, viewers=extras, memo="Δ", **opts)

                def open_note(v, wire):
                    return v.open(wire, commitment=commitment, **opts)
            else:

                def seal():
                    return out.encrypt_for(
                        asset_id=asset,
                        viewing_public_key=views[0].viewing_public_key,
                        viewers=[v.viewer for v in views[1:count]],
                        memo="Δ",
                    )

                def open_note(v, wire):
                    return decrypt_note_message(wire, viewing_private_key=v.viewing_private_key)

            commitment = out.commitment(asset)
            wire = seal()
            assert open_note(views[count - 1], wire).commitment == commitment
            result["rows"].append(
                dict(
                    suite=suite,
                    recipients=count,
                    raw_bytes=(len(wire) - 2) // 2,
                    payload_text_bytes=len(wire),
                    within_pool_limit=len(wire) <= 8194,
                    keygen=timing(cls.generate),
                    seal=timing(seal),
                    open_first=timing(lambda: open_note(views[0], wire)),
                    open_last=timing(lambda: open_note(views[count - 1], wire)),
                )
            )
    return result


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
