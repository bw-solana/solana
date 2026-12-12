"""Independently reconstruct and check authenticated Ax pages after a run."""

from collections import Counter, defaultdict
import hashlib
from pathlib import Path
import re
import struct

from monitor import base58, check


PAGE_SLOTS = 16
LOOKAHEAD = 1_000
PAGE_LOG = re.compile(
    r"Ax page authenticated vote=(\w+) epoch=(\d+) root=(\w+) address=(\w+) "
    r"at_slot=(\d+) page=(\d+) first=(\d+) last=(\d+)"
)


def _sha(data):
    return hashlib.sha256(data).digest()


def _parents(nodes, domain):
    return [_sha(domain + left + right) for left, right in zip(nodes[::2], nodes[1::2])]


def _slot_row(slot_keys):
    """Keep Notar, Finalize and NotarApproval in that order, then commit to the rest."""
    keys = [slot_keys[i:i + 24] for i in range(0, 312, 24)]
    happy = (0, 9, 4)
    nodes = [_sha(b"AGAVE_AX_OTS_LEAF_V1" + key)
             for i, key in enumerate(keys) if i not in happy]
    nodes.extend([_sha(b"AGAVE_AX_EMPTY_KEY_V1")] * 6)
    while len(nodes) > 1:
        nodes = _parents(nodes, b"AGAVE_AX_SLOT_NODE_V1")
    return b"".join(keys[i] for i in happy) + nodes[0]


def _expected_pages(public, epoch, slots):
    """Rebuild the root and every page from the owner's 13 public keys per slot."""
    check(len(public) == 64 + 312 * slots, f"Incorrect local Ax table length in epoch {epoch}")
    seed, rotation = public[:32], public[-32:]
    rows = [_slot_row(public[i:i + 312]) for i in range(32, len(public) - 32, 312)]
    nodes = [_sha(b"AGAVE_AX_COMPACT_SLOT_V1" + row) for row in rows]
    width = 1 << (slots - 1).bit_length()
    nodes.extend([_sha(b"AGAVE_AX_EMPTY_SLOT_V1")] * (width - slots))

    # A page's siblings start at the 16-slot subtree level. A short final
    # page is padded in this tree only, never in the serialized rows.
    levels = []
    while len(nodes) > 1:
        if width // len(nodes) >= PAGE_SLOTS:
            levels.append(nodes)
        nodes = _parents(nodes, b"AGAVE_AX_EPOCH_NODE_V1")
    schedule = struct.pack("<QI", epoch * slots, slots)
    table_root = _sha(b"AGAVE_AX_EPOCH_ROOT_V1" + seed + schedule + nodes[0])
    root = base58(_sha(b"AGAVE_AX_EPOCH_ROOT_V2" + table_root + rotation))
    pages = []
    for index, start in enumerate(range(0, slots, PAGE_SLOTS)):
        proof = b"".join(level[(index >> i) ^ 1] for i, level in enumerate(levels))
        pages.append(seed + rotation + b"".join(rows[start:start + PAGE_SLOTS]) + proof)
    return root, pages


def _arrivals(log, records, slots, epochs):
    """Check every reported interval and record the earliest authentication per page."""
    times = defaultdict(dict)
    with log.open(errors="replace") as lines:
        for line in lines:
            if "Ax page authenticated" not in line:
                continue
            match = PAGE_LOG.search(line)
            check(match, f"Malformed page record in {log}: {line.strip()}")
            vote, epoch, root, address, at, page, first, last = match.groups()
            epoch, at, page, first, last = map(int, (epoch, at, page, first, last))
            start = epoch * slots + page * PAGE_SLOTS
            end = min(start + PAGE_SLOTS, (epoch + 1) * slots) - 1
            where = f"{log.parent.name} {vote} epoch {epoch} page {page}"
            check(max(start, at + 1) == first <= last == end and end - at <= LOOKAHEAD,
                  f"Invalid Ax page window on {where}: slots {first}..{last} at {at}")
            if epoch > epochs:
                continue  # A short smoke run can register another epoch during shutdown.
            record = records.get((vote, epoch))
            check(record and record["root"] == root and record.get("address", address) == address,
                  f"Page disagrees with registered root or address on {where}")
            pages = times[vote, epoch]
            pages[page] = min(at, pages.get(page, at))
    return times


def verify_pages(directory: Path, config: dict, registrations: list) -> dict:
    """Verify each archived copy, including the partial successor epoch at shutdown.

    Count encoded page bytes once per copy, including header and epoch proof.
    Peer totals exclude the signer's own copy and all retransmissions.
    Lookahead is relative to the local root logged at authentication.
    """
    slots, epochs = config["slots_per_epoch"], config["epochs"]
    owners = {vote: node for node, vote in config["votes"].items()}
    records = {(r["vote"], r["epoch"]): r for r in registrations}
    expected = {(vote, epoch) for vote in owners for epoch in range(epochs + 1)}
    check(records.keys() == expected and len(records) == len(registrations),
          "Missing, extra or repeated Ax root registration")
    times = {node: _arrivals(directory / node / "validator.log", records, slots, epochs)
             for node in config["votes"]}
    counts = {node: Counter() for node in times}
    leads, peer_leads = [], []
    max_lookahead = max_peer_lookahead = 0
    for (vote, epoch), record in records.items():
        owner = owners[vote]
        public = directory / owner / "ax" / f"{vote}.{epoch}.ax-public"
        root, pages = _expected_pages(public.read_bytes(), epoch, slots)
        check(root == record["root"], f"Local Ax table disagrees with registry for {vote} E{epoch}")
        # All measured epochs must be complete. In the successor epoch each
        # validator can have reached a different page when the run stopped.
        required = set(range(len(pages))) if epoch < epochs else {0}
        for node, stats in counts.items():
            archive = directory / node / "ledger" / "ax-pages" / root
            arrivals = times[node][vote, epoch]
            check(required <= arrivals.keys(), f"Missing Ax page records in {archive}")
            check({file.name for file in archive.glob("*.ax-page")} ==
                  {f"{i}.ax-page" for i in arrivals}, f"Archive and logs disagree in {archive}")
            for i, at in arrivals.items():
                path = archive / f"{i}.ax-page"
                check(path.read_bytes() == pages[i], f"Incorrect page or Merkle proof in {path}")
                start = epoch * slots + i * PAGE_SLOTS
                end = min(start + PAGE_SLOTS, (epoch + 1) * slots) - 1
                max_lookahead = max(max_lookahead, end - at)
                if at == 0:
                    stats["bootstrap_pages"] += 1
                else:
                    check(at < start, f"Late page in {path}: first slot {start}, received at {at}")
                    leads.append(start - at)
                stats["pages"] += 1
                stats["page_bytes"] += len(pages[i])
                stats["measured_pages" if epoch < epochs else "successor_pages"] += 1
                if node != owner:
                    max_peer_lookahead = max(max_peer_lookahead, end - at)
                    if at:
                        peer_leads.append(start - at)
                    stats["peer_pages"] += 1
                    stats["peer_page_bytes"] += len(pages[i])

    totals = sum(counts.values(), Counter())
    return dict(totals, roots=len(records), per_node=counts,
                min_first_lead_slots=min(leads, default=None),
                max_first_lead_slots=max(leads, default=None),
                max_lookahead_slots=max_lookahead,
                min_peer_first_lead_slots=min(peer_leads, default=None),
                max_peer_first_lead_slots=max(peer_leads, default=None),
                max_peer_lookahead_slots=max_peer_lookahead)
