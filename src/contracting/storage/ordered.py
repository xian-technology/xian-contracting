"""Ordered storage overlays; values are consumed lazily and tombstones win."""

from heapq import merge
from operator import itemgetter


def iter_overlay_items(overlay, base, prefix=""):
    """Merge a mapping over a sorted iterator without materializing disk values."""
    keys = sorted(key for key in overlay if key.startswith(prefix))
    local = ((key, overlay[key]) for key in keys)
    previous = None
    # Stable merge puts a local replacement or tombstone before the disk entry.
    for key, value in merge(local, base, key=itemgetter(0)):
        if key == previous:
            continue
        previous = key
        if value is not None:
            yield key, value
