#!/usr/bin/env python3
"""Run equal-stake Quantumglow validators on localhost through five epochs."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

from monitor import PORTS, configure_ports, monitor, verify_results


RUST_LOG = (
    "warn,solana_gossip::cluster_info=debug,solana_core::validator=info,solana_core::block_creation_loop=info,"
    "solana_runtime::bank=info,agave_votor::event_handler=info,agave_votor::root_utils=info,"
    "solana_ledger::blockstore::ax=info,solana_core::ax_service=info,agave_votor::ax_votor=info"
)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def prepare(directory, binaries, genesis, slots, extra_accounts=None):
    keygen = binaries / "solana-keygen"
    signer = binaries / "agave-typed-signer"

    def provision(node):
        cwd = directory / node
        cwd.mkdir()
        with (cwd / "prepare.log").open("x") as log:
            for role in ("identity", "vote", "stake"):
                subprocess.run(
                    [keygen, "new", "--no-bip39-passphrase", "--silent", "--outfile", f"{role}.json"],
                    cwd=cwd, stdout=log, stderr=subprocess.STDOUT, check=True,
                )
            subprocess.run(
                [signer, "quantumglow-genesis", "vote.json", "ax", "accounts.yaml",
                 "--first-slot", "0", "--slots", str(slots)],
                env={**os.environ, "RAYON_NUM_THREADS": "12"},
                cwd=cwd, stdout=log, stderr=subprocess.STDOUT, check=True,
            )
        return {
            "vote": subprocess.check_output([keygen, "pubkey", cwd / "vote.json"], text=True).strip(),
            "bls": subprocess.check_output([keygen, "bls-pubkey", cwd / "vote.json"], text=True).strip(),
        }

    with ThreadPoolExecutor(max_workers=3) as pool:
        accounts = dict(zip(PORTS, pool.map(provision, PORTS)))
    subprocess.run(
        [keygen, "new", "--no-bip39-passphrase", "--silent", "--outfile", "faucet.json"],
        cwd=directory, check=True,
    )
    # The genesis CLI parses --target-tick-duration in microseconds. Use a
    # fixed epoch schedule from slot zero and the same stake for all nodes.
    args = [
        genesis, "--ledger", "genesis", "--cluster-type", "development",
        "--hashes-per-tick", "sleep", "--ticks-per-slot", "64",
        "--target-tick-duration", "3125", "--slots-per-epoch", str(slots),
        "--bootstrap-validator-stake-lamports", "500000000",
        "--faucet-pubkey", "faucet.json", "--faucet-lamports", "500000000000000000",
    ]
    for node in PORTS:
        args.extend(["--bootstrap-validator", f"{node}/identity.json", f"{node}/vote.json",
                     f"{node}/stake.json"])
    for node, account in accounts.items():
        args.extend(["--bootstrap-validator-bls-pubkey", account["bls"],
                     "--primordial-accounts-file", f"{node}/accounts.yaml"])
    if extra_accounts is not None:
        args.extend(["--primordial-accounts-file", str(extra_accounts)])
    with (directory / "genesis.log").open("x") as log:
        subprocess.run(args, cwd=directory, stdout=log, stderr=subprocess.STDOUT, check=True)

    for node in PORTS:
        # Only the genesis archive is shared. Peer Ax tables must arrive over gossip.
        ledger = directory / node / "ledger"
        ledger.mkdir()
        shutil.copyfile(directory / "genesis/genesis.tar.bz2", ledger / "genesis.tar.bz2")
        subprocess.run(["tar", "-xjf", "genesis.tar.bz2"], cwd=ledger, check=True)
    return {node: account["vote"] for node, account in accounts.items()}


def launch(directory, validator, index, node):
    directory = directory / node
    gossip = PORTS[node] + 201
    command = [
        validator, "--ledger", "ledger", "--identity", "identity.json",
        "--authorized-voter", "vote.json", "--vote-account", "vote.json",
        "--ax-key-directory", "ax", "--rpc-port", str(PORTS[node]),
        "--rpc-bind-address", "127.0.0.1", "--private-rpc", "--bind-address", "127.0.0.1",
        "--allow-private-addr", "--no-port-check", "--gossip-port", str(gossip),
        "--dynamic-port-range", f"{gossip + 1}-{gossip + 101}",
        "--full-rpc-api", "--enable-rpc-transaction-history", "--no-snapshots",
        "--no-genesis-fetch", "--no-snapshot-fetch", "--do-not-require-vote-history",
        "--no-xdp", "--log", "validator.log",
    ]
    if index:
        command.extend(["--entrypoint", f"127.0.0.1:{PORTS['a'] + 201}"])
    cpus = sorted(os.sched_getaffinity(0))
    count = min(16, len(cpus) // len(PORTS))
    if count >= 8 and shutil.which("taskset"):
        group = cpus[index * count:(index + 1) * count]
        command = ["taskset", "-c", ",".join(map(str, group)), *command]
    with (directory / "launch.log").open("x") as log:
        process = subprocess.Popen(
            command, cwd=directory, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            env={**os.environ, "RUST_LOG": RUST_LOG, "SOLANA_METRICS_CONFIG": ""},
            start_new_session=True,
        )
    (directory / "pid").write_text(f"{process.pid}\n")
    print(f"{node}  pid={process.pid}  rpc=http://127.0.0.1:{PORTS[node]}", flush=True)
    return process


def stop(processes):
    for process in processes.values():
        process.send_signal(signal.SIGINT)
    deadline = time.monotonic() + 20
    for process in processes.values():
        try:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="New directory for keys, logs, ledgers and reports")
    parser.add_argument("--bin-dir", type=Path, default=Path(__file__).resolve().parents[2] / "target/release")
    parser.add_argument("--genesis", type=Path, help="Defaults to solana-genesis in --bin-dir")
    parser.add_argument("--smoke", action="store_true", help="Use two 128-slot epochs")
    parser.add_argument("--validators", type=int, choices=(3, 5), default=3)
    parser.add_argument("--base-port", type=int, default=47899,
                        help="First RPC port, remaining nodes use increments of 1,000")
    args = parser.parse_args()
    configure_ports(args.validators, args.base_port)
    binaries = args.bin_dir.resolve()
    validator = binaries / "agave-validator"
    genesis = (args.genesis or binaries / "solana-genesis").resolve()
    slots, epochs = (128, 2) if args.smoke else (10_000, 5)
    directory = args.directory.resolve()
    os.umask(0o077)
    directory.mkdir(parents=True, exist_ok=False)
    print(f"Preparing {epochs} epochs × {slots} slots in {directory}", flush=True)
    votes = prepare(directory, binaries, genesis, slots)
    config = {
        "slots_per_epoch": slots, "epochs": epochs, "target_slot_ms": 200, "votes": votes,
        "base_port": args.base_port,
        "sha256": {str(file): sha256(file) for file in (
            validator, binaries / "agave-typed-signer", genesis, directory / "genesis/genesis.bin"
        )},
    }
    (directory / "config.json").write_text(json.dumps(config, indent=2) + "\n")

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    processes = {}
    try:
        for i, node in enumerate(PORTS):
            processes[node] = launch(directory, validator, i, node)
        monitor(directory, processes, votes, slots, epochs)
    finally:
        stop(processes)

    verify_results(directory)


if __name__ == "__main__":
    main()
