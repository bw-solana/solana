"""Read the local RPCs and timestamped validator logs for the epoch run."""

import base64
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import time
from urllib.request import build_opener, ProxyHandler, Request


PORTS = {}


def configure_ports(count=3, base=47899):
    PORTS.clear()
    PORTS.update({chr(ord("a") + i): base + 1000 * i for i in range(count)})


configure_ports()
FINAL = {"commitment": "finalized"}
REGISTRY = "GP6WT43mjqV4SaEeFQPJpwziEoAw93ZhuR9YAmrdP5hc"
HTTP = build_opener(ProxyHandler({}))
AUTH = re.compile(
    r"Ax (?:page|table) authenticated vote=(\w+) epoch=(\d+) root=(\w+) address=(\w+) at_slot=(\d+)"
)
PROOF = re.compile(r"(Signed|Verified) Ax leader commitment slot=(\d+) id=(\w+)")
FROZEN = re.compile(r"bank frozen: (\d+) hash: (\w+)")
LEADER = re.compile(r"new fork:(\d+) parent:\d+ \(leader\)")
BLOCK = re.compile(r": (Block|Finalized) Block \{ slot: (\d+), block_id: BlockId\((\w+)\)")


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def utc():
    return datetime.now(timezone.utc).isoformat()


def rpc(node, method, *params):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    req = Request(f"http://127.0.0.1:{PORTS[node]}", json.dumps(body).encode(),
                  {"Content-Type": "application/json"})
    with HTTP.open(req, timeout=5) as response:
        reply = json.load(response)
    if "error" in reply:
        raise OSError(f"{node} {method} failed {reply['error']}")
    return reply["result"]


def check_stakes(votes):
    stakes = {}
    for node in PORTS:
        data = rpc(node, "getVoteAccounts", FINAL)
        accounts = data["current"] + data["delinquent"]
        amounts = {row["votePubkey"]: row["activatedStake"] for row in accounts}
        check(set(amounts) == set(votes.values()), f"Unexpected stake set on {node}: {amounts}")
        check(len(set(amounts.values())) == 1 and min(amounts.values()) > 0,
              f"Unequal or zero stake on {node}: {amounts}")
        check(not stakes or stakes == amounts, "RPCs disagree on stake")
        stakes = amounts
    return stakes


def base58(data):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    value = int.from_bytes(data, "big")
    result = ""
    while value:
        value, digit = divmod(value, 58)
        result = alphabet[digit] + result
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + result


def table_root(data, epoch, slots):
    """Independently recompute the two-level Merkle root and rotation commitment."""
    def sha(data):
        return hashlib.sha256(data).digest()

    def tree(domain, hashes):
        while len(hashes) > 1:
            hashes = [sha(domain + left + right)
                      for left, right in zip(hashes[::2], hashes[1::2])]
        return hashes[0]

    check(len(data) == 64 + 312 * slots, "Incorrect Ax table size")
    roots = []
    padding = [sha(b"AGAVE_AX_EMPTY_KEY_V1")] * 3
    for start in range(32, len(data) - 32, 312):
        keys = [sha(b"AGAVE_AX_OTS_LEAF_V1" + data[i:i + 24])
                for i in range(start, start + 312, 24)]
        roots.append(tree(b"AGAVE_AX_SLOT_NODE_V1", keys + padding))
    roots.extend([sha(b"AGAVE_AX_EMPTY_SLOT_V1")] * ((1 << (slots - 1).bit_length()) - slots))
    digest = tree(b"AGAVE_AX_EPOCH_NODE_V1", roots)
    schedule = struct.pack("<QI", epoch * slots, slots)
    root = sha(b"AGAVE_AX_EPOCH_ROOT_V1" + data[:32] + schedule + digest)
    return base58(sha(b"AGAVE_AX_EPOCH_ROOT_V2" + root + data[-32:]))


def registrations(directory, votes, slots, epochs):
    observed = defaultdict(dict)
    for node in PORTS:
        with (directory / node / "validator.log").open(errors="replace") as log:
            for line in log:
                if "authenticated vote=" in line and (match := AUTH.search(line)):
                    vote, epoch, root, address, slot = match.groups()
                    observed[vote, int(epoch)].setdefault(node, (root, address, int(slot)))

    results = []
    for epoch in range(epochs + 1):
        for vote in votes.values():
            reports = observed[vote, epoch]
            check(reports.keys() == PORTS.keys(), f"Missing E{epoch} table for {vote}: {reports}")
            root, address, _ = reports["a"]
            at = {node: item[2] for node, item in reports.items()}
            check(epoch == 0 or all(slot // slots == epoch - 1 for slot in at.values()),
                  f"Table {vote} E{epoch} did not arrive in preceding epoch: {at}")
            for node, (got, account, _) in reports.items():
                check((got, account) == (root, address), f"Conflicting table for {vote} E{epoch}")
                info = rpc(node, "getAccountInfo", address, {**FINAL, "encoding": "base64"})["value"]
                check(info and info["owner"] == REGISTRY
                      and base58(base64.b64decode(info["data"][0])) == root,
                      f"{node} root mismatch at {address}")
            result = dict(vote=vote, epoch=epoch, root=root, address=address, authenticated_at=at)
            if epoch > 0:
                history = rpc("a", "getSignaturesForAddress", address, FINAL)
                creation = [tx for tx in history
                            if tx["err"] is None and tx["slot"] // slots == epoch - 1]
                check(creation, f"Missing registration transaction for {vote} E{epoch}")
                result["registered_at"] = creation[-1]["slot"]
                result["signature"] = creation[-1]["signature"]
            results.append(result)
    return results


def verify_cached_tables(directory, records, slots):
    for record in records:
        root = record["root"]
        path = f"ledger/ax-tables/{root}.ax-public"
        table = (directory / "a" / path).read_bytes()
        check(table_root(table, record["epoch"], slots) == root, f"Incorrect Merkle root {root}")
        for node in list(PORTS)[1:]:
            check((directory / node / path).read_bytes() == table, f"Different Ax table on {node}")


def checkpoint(epoch, slots):
    start = max(1, epoch * slots)
    end = (epoch + 1) * slots - 1
    blocks = [rpc(node, "getBlocks", start, end, FINAL) for node in PORTS]
    check(blocks[0] and all(b == blocks[0] for b in blocks),
          f"Missing or inconsistent finalized slots for epoch {epoch}")
    last = blocks[0][-1]
    options = {**FINAL, "transactionDetails": "none", "rewards": False,
               "maxSupportedTransactionVersion": 2}
    blocks_by_node = {node: rpc(node, "getBlock", last, options) for node in PORTS}
    if not all(blocks_by_node.values()):
        raise OSError(f"Waiting for block histories to reach {last}")
    hashes = {node: block["blockhash"] for node, block in blocks_by_node.items()}
    check(len(set(hashes.values())) == 1, f"Blockhash mismatch at {last}: {hashes}")
    return dict(epoch=epoch, last_slot=last, blockhashes=hashes, finalized=len(blocks[0]),
                skipped=sorted(set(range(start, end + 1)).difference(blocks[0])))


def monitor(directory, processes, votes, slots, epochs):
    started = utc()
    last = -1
    progress = time.monotonic()
    next_update = 0
    stakes = {}
    checkpoints = []
    with (directory / "rpc.jsonl").open("x", buffering=1) as log:
        while len(checkpoints) < epochs:
            for node, process in processes.items():
                check(process.poll() is None, f"Validator {node} exited, see {node}/validator.log")
            check(time.monotonic() - progress < 180, f"No shared root progress in 180s at {last}")
            try:
                states = {node: rpc(node, "getEpochInfo", FINAL) for node in PORTS}
                for node, state in states.items():
                    check(state["slotsInEpoch"] == slots and
                          state["epoch"] == state["absoluteSlot"] // slots,
                          f"Incorrect epoch schedule at {node}: {state}")
                roots = {node: state["absoluteSlot"] for node, state in states.items()}
                if min(roots.values()) > last and last < slots * epochs:
                    last = min(roots.values())
                    progress = time.monotonic()
                if time.monotonic() >= next_update:
                    print(utc(), "finalized", roots, flush=True)
                    next_update = time.monotonic() + 60
                log.write(json.dumps({"utc": utc(), "finalized": roots}) + "\n")
                epoch = last // slots
                if epoch not in stakes:
                    stakes[epoch] = check_stakes(votes)
                while len(checkpoints) < min(epoch, epochs):
                    info = checkpoint(len(checkpoints), slots)
                    checkpoints.append(info)
                    print(utc(), "checkpoint", info, flush=True)
                    log.write(json.dumps({"utc": utc(), "checkpoint": info}) + "\n")
            except OSError as error:
                log.write(json.dumps({"utc": utc(), "rpc_error": str(error)}) + "\n")
                time.sleep(1)
                continue
            if len(checkpoints) < epochs:
                time.sleep(1 if slots < 1000 else 2)
    check(set(range(epochs)) <= stakes.keys(), "Missing stake evidence for a measured epoch")
    result = dict(started=started, finished=utc(), roots=roots, stake_by_epoch=stakes,
                  checkpoints=checkpoints)
    result["registrations"] = registrations(directory, votes, slots, epochs)
    (directory / "rpc.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def stats(values):
    values = sorted(values)
    n = len(values)
    if not n:
        return {"samples": 0}
    return {"samples": n, "mean_ms": round(sum(values) / n, 3),
            **{f"p{p}_ms": round(values[math.ceil(n * p / 100) - 1], 3)
               for p in (50, 95, 99)}, "max_ms": round(values[-1], 3)}


def timing_report(directory, slots, epochs, checkpoints=None):
    """Use the first Finalized event per (block, node), including fast upgrades only once."""
    starts, ready, final, block_ids = {}, {}, defaultdict(dict), {}
    proofs, frozen = defaultdict(dict), defaultdict(dict)
    for node in PORTS:
        with (directory / node / "validator.log").open(errors="replace") as log:
            for line in log:
                if "Ax leader commitment" in line and (match := PROOF.search(line)):
                    kind, slot, block_id = match.groups()
                    proofs[int(slot), block_id][node] = kind
                    continue
                if "bank frozen:" in line and (match := FROZEN.search(line)):
                    slot, bank_hash = int(match[1]), match[2]
                    check(frozen[slot].setdefault(node, bank_hash) == bank_hash,
                          f"Conflicting bank hashes for slot {slot} on {node}")
                    continue
                leader = LEADER.search(line)
                event = BLOCK.search(line)
                if not (leader or event):
                    continue
                stamp = datetime.fromisoformat(line[1:27]).replace(tzinfo=timezone.utc).timestamp() * 1000
                if leader:
                    starts[int(leader[1])] = (node, stamp)
                elif event[1] == "Block":
                    ready.setdefault((int(event[2]), node, event[3]), stamp)
                else:
                    slot, block_id = int(event[2]), event[3]
                    check(block_ids.setdefault(slot, block_id) == block_id,
                          f"Conflicting finalizations at slot {slot}")
                    final[slot].setdefault(node, stamp)

    if checkpoints is not None:
        skipped = {s for checkpoint in checkpoints for s in checkpoint["skipped"]}
        for slot in range(1, slots * epochs):
            if slot not in skipped:
                check(len(final.get(slot, ())) == len(PORTS),
                      f"RPC-finalized slot {slot} lacks a finalization event on a validator")
            else:
                check(slot not in final, f"Finalized slot {slot} absent from RPC block history")

    def summarize(start, stop):
        gaps, to_final, after_ready = [], [], []
        window, within = [], []
        shared = 0
        for slot in range(start, stop):
            if slot in starts and slot - 1 in starts:
                gap = starts[slot][1] - starts[slot - 1][1]
                gaps.append(gap)
                (window if slot % 4 == 0 else within).append(gap)
            if len(final.get(slot, ())) != len(PORTS):
                continue
            shared += 1
            check(frozen[slot].keys() == PORTS.keys() and len(set(frozen[slot].values())) == 1,
                  f"Missing or inconsistent frozen bank hashes at slot {slot}: {frozen[slot]}")
            check(slot in starts, f"Missing leader start at slot {slot}")
            proof = proofs[slot, block_ids[slot]]
            check(proof.keys() == PORTS.keys() and list(proof.values()).count("Signed") == 1
                  and proof.get(starts[slot][0]) == "Signed",
                  f"Missing leader signature or replay verification at slot {slot}: {proof}")
            leader, time_ms = starts[slot]
            completed = max(final[slot].values())
            to_final.append(completed - time_ms)
            block_ready = ready.get((slot, leader, block_ids[slot]))
            if block_ready is not None:
                after_ready.append(completed - block_ready)
        return dict(shared_finalizations=shared, matching_bank_hashes=shared,
                    leader_commitments=shared,
                    peer_verifications=(len(PORTS) - 1) * shared, slot_start_spacing=stats(gaps),
                    within_window_spacing=stats(within), between_window_spacing=stats(window),
                    start_to_all_finalized=stats(to_final), leader_block_to_all_finalized=stats(after_ready))

    overall = summarize(1, slots * epochs)
    check(overall["shared_finalizations"] and overall["slot_start_spacing"]["samples"],
          "Missing timing events in validator logs")
    return {"overall": overall,
            "per_epoch": [summarize(max(1, e * slots), (e + 1) * slots) for e in range(epochs)]}

def verify_results(directory):
    """Recheck the disk evidence even when the validators have stopped."""
    config = json.loads((directory / "config.json").read_text())
    slots, epochs = config["slots_per_epoch"], config["epochs"]
    result = json.loads((directory / "rpc.json").read_text())
    check(len(result["checkpoints"]) == epochs, "Missing RPC checkpoint")
    expected = {(vote, epoch) for vote in config["votes"].values() for epoch in range(epochs + 1)}
    check(expected == {(r["vote"], r["epoch"]) for r in result["registrations"]},
          "Missing root registration")
    configure_ports(len(config["votes"]), config.get("base_port", 47899))
    if (directory / "a/ledger/ax-pages").is_dir():
        from pages import verify_pages
        result["pages"] = verify_pages(directory, config, result["registrations"])
    else:
        verify_cached_tables(directory, result["registrations"], slots)
    result["timing"] = timing_report(directory, slots, epochs, result["checkpoints"])
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result["timing"]["overall"], indent=2))
    print(f"Validated {epochs} epochs. Evidence saved in {directory}/result.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Recheck a completed Quantumglow run offline.")
    parser.add_argument("directory", type=Path)
    verify_results(parser.parse_args().directory.resolve())
