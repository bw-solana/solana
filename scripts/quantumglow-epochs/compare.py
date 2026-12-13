#!/usr/bin/env python3
"""Compare completed full-table and rolling Ax runs from the validator logs."""

import argparse
from collections import deque
from datetime import datetime, timezone
import json
from pathlib import Path
import re

from monitor import check


CACHE = re.compile(r"Ax active cache at_slot=(\d+) slots=(\d+) bytes=(\d+)")
SENT = re.compile(r"Ax gossip sent packets=(\d+) bytes=(\d+)")
FALLBACK = re.compile(r"Ax fallback broadcast slot=(\d+) proof_bytes=(\d+)")


def peak_second(frames):
    """Largest sum of Ax gossip payloads in any sliding one-second interval."""
    recent = deque()
    total = peak = 0
    for stamp, size in sorted(frames):
        while recent and recent[0][0] <= stamp - 1:
            total -= recent.popleft()[1]
        total += size
        recent.append((stamp, size))
        peak = max(peak, total)
    return peak


def node_stats(log, slots, epochs, rolling, count):
    peak, rows, frames, packets, proofs = 0, 0, [], 0, 0
    by_epoch = [0] * epochs
    with log.open(errors="replace") as lines:
        for line in lines:
            if "Ax active cache" in line:
                slot, entries, size = map(int, CACHE.search(line).groups())
                if rolling:
                    check(entries <= count * 1000 and 0 <= size - entries * 104 <= count * 63 * 64,
                          f"Cache exceeded rolling bounds at {log}, slot {slot}")
                else:
                    check(size == entries * 312 + entries // slots * 64,
                          f"Unexpected baseline cache at {log}, slot {slot}")
                if slot < slots * epochs:
                    peak, rows = max(peak, size), max(rows, entries)
                    by_epoch[slot // slots] = max(by_epoch[slot // slots], size)
            elif "Ax gossip sent" in line:
                n, size = map(int, SENT.search(line).groups())
                stamp = datetime.fromisoformat(line[1:27]).replace(tzinfo=timezone.utc).timestamp()
                frames.append((stamp, size))
                packets += n
            elif "Ax fallback broadcast" in line:
                _, proof_size = map(int, FALLBACK.search(line).groups())
                proofs += proof_size

    check(peak and packets, f"Missing cache or gossip metrics in {log}")
    stats = dict(peak_cache_bytes=peak, peak_slot_rows=rows, peak_by_epoch_bytes=by_epoch,
                 gossip_bytes=sum(size for _, size in frames), gossip_packets=packets,
                 busiest_second_bytes=peak_second(frames), broadcast_proof_bytes=proofs)
    return stats, frames


def summarize(directory, rolling):
    config = json.loads((directory / "config.json").read_text())
    result = json.loads((directory / "result.json").read_text())
    check(("pages" in result) == rolling, f"Unexpected distribution scheme in {directory}")
    slots, epochs = config["slots_per_epoch"], config["epochs"]
    nodes = config["votes"]
    check(len(result["checkpoints"]) == epochs and min(result["roots"].values()) >= slots * epochs,
          f"Incomplete run in {directory}")
    stake = {value for epoch in result["stake_by_epoch"].values() for value in epoch.values()}
    check(len(stake) == 1 and min(stake) > 0, f"Unequal active stake in {directory}")
    settings = dict(validators=len(nodes), active_lamports_each=min(stake),
                    target_slot_ms=config["target_slot_ms"], slots_per_epoch=slots, epochs=epochs)
    per_node, frames = {}, []
    for node in nodes:
        per_node[node], batches = node_stats(directory / node / "validator.log", slots, epochs,
                                             rolling, len(nodes))
        frames.extend(batches)
    stats = list(per_node.values())
    after_startup = datetime.fromisoformat(result["started"]).timestamp() + 60
    later = [batch for batch in frames if batch[0] >= after_startup]
    return dict(settings=settings, per_node=per_node, timing=result["timing"]["overall"],
                skipped=sum(len(c["skipped"]) for c in result["checkpoints"]),
                cluster_busiest_second_after_first_minute_bytes=peak_second(later) if later else None,
                peak_cache_bytes_per_node=max(s["peak_cache_bytes"] for s in stats),
                gossip_bytes=sum(s["gossip_bytes"] for s in stats),
                gossip_packets=sum(s["gossip_packets"] for s in stats),
                cluster_busiest_second_bytes=peak_second(frames),
                broadcast_proof_bytes=sum(s["broadcast_proof_bytes"] for s in stats))


def compare(baseline, rolling):
    previous = summarize(baseline, False)
    current = summarize(rolling, True)
    check(previous["settings"] == current["settings"], "Different validator or epoch settings")
    measures = ("peak_cache_bytes_per_node", "gossip_bytes", "gossip_packets",
                "cluster_busiest_second_bytes")
    later = "cluster_busiest_second_after_first_minute_bytes"
    if previous[later] and current[later]:
        measures += (later,)
    reduction = {key: round(100 * (1 - current[key] / previous[key]), 4) for key in measures}
    return dict(baseline=previous, rolling=current, reduction_percent=reduction)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("rolling", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.baseline, args.rolling), indent=2))
