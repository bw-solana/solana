#!/usr/bin/env python3
"""Run a two-validator local Quantumglow transfer saturation test."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time

import run
from monitor import BLOCK, FINAL, FROZEN, PORTS, check, check_stakes, configure_ports, rpc


def prepare(directory, binaries, scheme, ramp):
    directory.mkdir(parents=True, exist_ok=False)
    signer = binaries / "examples/pq-tps"
    subprocess.run([signer, "prepare", scheme, "512"], cwd=directory, check=True)
    votes = run.prepare(directory, binaries, binaries / "solana-genesis", 10_000, "transfers.yaml")
    genesis = re.search(r"Genesis hash: (\w+)", (directory / "genesis.log").read_text())[1]
    count = sum(rate * seconds for rate, seconds in ramp)
    config = dict(scheme=scheme, votes=votes, genesis=genesis, count=count, ramp=ramp)
    (directory / "test.json").write_text(json.dumps(config, indent=2) + "\n")
    print(f"Signing {count} {scheme} transfers with blockhash {genesis}", flush=True)
    print(f"Follow signing progress in {directory / 'sign.log'}", flush=True)
    with (directory / "sign.log").open("x") as log:
        subprocess.run([signer, "sign", genesis, str(count)], cwd=directory, check=True,
                       stdout=log, stderr=subprocess.STDOUT)
    return config


def wait_for_cluster(processes, height, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for node, process in processes.items():
            check(process.poll() is None, f"{node} exited, see validator.log")
        try:
            if min(rpc(node, "getBlockHeight", FINAL) for node in PORTS) >= height:
                return
        except OSError:
            pass
        time.sleep(0.25)
    raise TimeoutError(f"Failed to reach finalized height {height}")


def load(directory, sender, config, processes):
    wait_for_cluster(processes, 14, 90)
    stake = check_stakes(config["votes"])
    print(f"Verified active stake {stake}", flush=True)
    command = [sender, "wire.bin", ",".join(f"{r}x{s}" for r, s in config["ramp"])]
    contacts = {peer["pubkey"]: peer["tpuQuic"] for peer in rpc("a", "getClusterNodes")}
    for node, peer in [("a", "b"), ("b", "a")]:
        address = contacts[rpc(node, "getIdentity")["identity"]]
        check(address.startswith("127.0.0.1:"), f"Expected loopback TPU, got {address}")
        command.extend([address.split(":")[1], f"{peer}/identity.json"])

    def snapshot():
        values = {}
        for node in PORTS:
            valid = rpc(node, "isBlockhashValid", config["genesis"], {"commitment": "processed"})
            values[node] = dict(slot=valid["context"]["slot"], valid=valid["value"],
                                height=rpc(node, "getBlockHeight", {"commitment": "processed"}))
        print(values, flush=True)
        return values

    before = snapshot()
    check(all(v["valid"] for v in before.values()), "Expired before load")
    print("Sending", command[2], "to both validators", flush=True)
    with (directory / "sender.jsonl").open("x") as log:
        result = subprocess.run(command, cwd=directory, stdout=log, timeout=60)
    after = snapshot()
    check(all(v["valid"] for v in after.values()), "Blockhash expired during load")
    rows = [json.loads(line) for line in (directory / "sender.jsonl").read_text().splitlines()]
    check(rows and rows[-1]["event"] == "summary", f"Sender exited {result.returncode}")
    print(rows[-1], flush=True)
    if result.returncode or rows[-1]["partial"] or rows[-1]["failures"]:
        print("Warning: incomplete QUIC delivery. See sender.jsonl.", flush=True)
    (directory / "load.json").write_text(json.dumps(dict(before=before, after=after, stake=stake)))
    # Wait for expiration on both rooted chains, including any backlog at the end of the ramp.
    wait_for_cluster(processes, 154, 180)
    check(not any(rpc(n, "isBlockhashValid", config["genesis"], FINAL)["value"] for n in PORTS),
          "Recent hash still valid after drain")
    return rows


def read_blocks(directory, config, sent):
    ids = (directory / "ids.txt").read_text().splitlines()
    check(len(ids) == config["count"] == len(set(ids)), "Wrong count or duplicate transaction IDs")
    offered = {sig: i for i, sig in enumerate(ids[:sent])}
    targets = (directory / "targets.txt").read_text().splitlines()
    expected = [100_000_000_000] * len(targets)
    last = min(rpc(node, "getSlot", FINAL) for node in PORTS)
    slots = rpc("a", "getBlocks", 1, last, FINAL)
    check(slots == rpc("b", "getBlocks", 1, last, FINAL), "Different rooted slots")
    blocks = {}
    for slot in slots:
        options = dict(**FINAL, maxSupportedTransactionVersion=2, rewards=False)
        a = rpc("a", "getBlock", slot, dict(**options, transactionDetails="accounts"))
        b = rpc("b", "getBlock", slot, dict(**options, transactionDetails="signatures"))
        txs = a.get("transactions", [])
        signatures = [tx["transaction"]["signatures"][0] for tx in txs]
        check(a["blockhash"] == b["blockhash"] and signatures == b.get("signatures", []),
              f"Different finalized blocks at {slot}")
        ok = errors = 0
        for tx, sig in zip(txs, signatures):
            if sig not in offered:
                continue
            i = offered.pop(sig)
            if tx["meta"]["err"] is None:
                ok += 1
                expected[i % len(targets)] += 1 + i // len(targets)
            else:
                errors += 1
        blocks[slot] = dict(successes=ok, errors=errors)
    for node in PORTS:
        actual = []
        for k in range(0, len(targets), 100):
            accounts = rpc(node, "getMultipleAccounts", targets[k:k + 100],
                           dict(**FINAL, encoding="base64"))["value"]
            actual.extend(row["lamports"] for row in accounts)
        check(expected == actual, f"Recipient balance mismatch on {node}")
    (directory / "blocks.json").write_text(json.dumps(blocks))
    print("Reconciled finalized blocks and recipient balances on both RPCs", flush=True)
    return blocks


def experiment(directory, binaries, sender, config):
    run.RUST_LOG += ",solana_core::sigverify_stage=info,solana_metrics::metrics=info"
    processes = {}
    try:
        for i, node in enumerate(PORTS):
            processes[node] = run.launch(directory, binaries / "agave-validator", i, node)
        rows = load(directory, sender, config, processes)
        return read_blocks(directory, config, rows[-1]["submitted"])
    finally:
        run.stop(processes)


def finalization_times(directory, slots):
    hashes = {}
    stamps = {}
    for node in PORTS:
        frozen = {}
        events = {}
        with (directory / node / "validator.log").open() as log:
            for line in log:
                if m := FROZEN.search(line):
                    frozen[int(m[1])] = m[2]
                if (m := BLOCK.search(line)) and m[1] == "Finalized":
                    stamp = datetime.fromisoformat(line[1:27]).replace(tzinfo=timezone.utc)
                    events.setdefault(int(m[2]), (m[3], stamp.timestamp()))
        for slot in slots:
            block, stamp = events[slot]
            pair = block, frozen[slot]
            check(hashes.setdefault(slot, pair) == pair, f"Different finalized state at {slot}")
            stamps[slot] = max(stamps.get(slot, 0), stamp)
    return stamps


def report(directory):
    config = json.loads((directory / "test.json").read_text())
    blocks = {int(k): v for k, v in json.loads((directory / "blocks.json").read_text()).items()}
    sender = [json.loads(row) for row in (directory / "sender.jsonl").read_text().splitlines()]
    total = sender.pop()
    start = total["start_unix_ms"] / 1000
    warmup = config["ramp"][0][1]
    duration = sum(seconds for _, seconds in config["ramp"])
    check(len(sender) == duration, "Expected one sender sample per second")
    stamps = finalization_times(directory, blocks)
    times = {slot: t - start for slot, t in stamps.items()}

    def count(lo, hi):
        return sum(blocks[slot]["successes"] for slot, t in times.items() if lo <= t < hi)

    seconds = [count(i, i + 1) for i in range(duration)]
    sent = total["submitted"]
    ok = sum(row["successes"] for row in blocks.values())
    errors = sum(row["errors"] for row in blocks.values())
    check(ok and ok + errors <= sent, "No successful transfers or inconsistent counts")
    last = max(t for slot, t in times.items() if blocks[slot]["successes"])
    elapsed = max(last, total["elapsed_ms"] / 1000)
    busy_slots = sorted(slot for slot, t in times.items() if warmup <= t < duration)
    check(busy_slots, "No finalizations during the saturation window")
    wire = (directory / "wire.bin").stat().st_size // config["count"] - 4
    # Epoch zero has a 20 MiB slot budget. The default greedy scheduler sends
    # each of these transfers alone, reserving 48 bytes per entry + 8 per batch.
    capacity = (20 * 1024 * 1024) // (wire + 56)
    busy_count = sum(seconds[warmup:])
    result = {
        "scheme": config["scheme"],
        "ramp": config["ramp"],
        "wire_bytes": wire,
        "submitted": sent,
        "transport_failures": total["failures"],
        "transport_partial": total["partial"],
        "successful": ok,
        "execution_errors": errors,
        "unlanded": sent - ok - errors,
        "submitted_per_second": [s["submitted"] for s in sender],
        "finalized_per_second": seconds,
        "finalized_after_offering": ok - sum(seconds),
        "elapsed_with_drain_s": round(elapsed, 4),
        "overall_tps_with_drain": round(ok / elapsed, 1),
        "busy_seconds": duration - warmup,
        "busy_successful": busy_count,
        "busy_tps": round(busy_count / (duration - warmup), 1),
        "busy_blocks": len(busy_slots),
        "busy_skipped_between_blocks": busy_slots[-1] - busy_slots[0] + 1 - len(busy_slots),
        "estimated_max_per_block": capacity,
        "busy_full_blocks": sum(blocks[s]["successes"] == capacity for s in busy_slots),
        "busy_fill_percent": round(100 * busy_count / (len(busy_slots) * capacity), 2),
        "best_5s_tps": max(sum(seconds[i:i+5]) for i in range(warmup, duration - 4)) / 5,
        "best_1s_tps": max(seconds[warmup:]),
        "max_transfers_per_block": max(row["successes"] for row in blocks.values()),
        "agreed_blocks": len(blocks),
    }
    output = json.dumps(result, indent=2)
    print(output)
    (directory / "result.json").write_text(output + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scheme", choices=("ml", "slh", "report"))
    parser.add_argument("directory", type=Path, help="New private directory, or existing run for report")
    parser.add_argument("--bin-dir", type=Path, default=Path(__file__).resolve().parents[2] / "target/release")
    parser.add_argument("--base-port", type=int, default=27899)
    args = parser.parse_args()
    configure_ports(2, args.base_port)
    directory = args.directory.resolve()
    binaries = args.bin_dir.resolve()
    os.umask(0o077)
    if args.scheme != "report":
        # Approximately equal offered wire bytes per second for both schemes.
        scale = 2 if args.scheme == "ml" else 1
        ramp = [(3500 * scale, 3), (15000 * scale, 8), (20000 * scale, 4)]
        config = prepare(directory, binaries, args.scheme, ramp)

        def interrupt(signum, frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, interrupt)
        experiment(directory, binaries, binaries / "examples/pq-send", config)
    report(directory)


if __name__ == "__main__":
    main()
