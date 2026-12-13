# Quantumglow on localhost

This opt-in Agave prototype uses the scheduled leader's **Ax notarization vote as the block commitment**. Every data and coding shred retains the classic Ed25519 signature over its erasure batch's Merkle root. User transactions can still use Ed25519, ML-DSA or SLH-DSA. The consensus design follows [Quantumglow §§5.2–5.4, especially Definition 53](https://drive.google.com/file/d/1RPJ9OyohFMuFfLmTB5ydPYlrKTIlUxq9/view).

Use fresh genesis, ledger and key directories. The `quantumglow-v3` slot commitment, gossip and vote formats require all validators to upgrade together. Earlier full-table and SLH-DSA trailer ledgers use incompatible formats. Validators on a cluster without the opt-in registry continue to use standard Agave consensus.

## Build

Run from the patched Agave root on Linux with `io_uring` available.

```bash
cargo build --release --locked --config 'profile.release.lto=false' \
  -p agave-validator -p solana-keygen -p solana-genesis \
  --bin agave-validator --bin agave-typed-signer --bin solana-keygen --bin solana-genesis
```

## Measure two-validator transfer throughput

The [two-validator saturation results](scripts/quantumglow-epochs/TPS-RESULTS.md) compare ML-DSA-44 and SLH-DSA-SHA2-128s on separate fresh clusters. After the build above, run these commands from the repository root.

```bash
cargo build --release --locked --config 'profile.release.lto=false' -p agave-validator --example pq-tps
cargo build --release --locked --config 'profile.release.lto=false' -p solana-streamer --example pq-send
python3 -B scripts/quantumglow-epochs/tps.py ml /tmp/quantumglow-tps-ml
python3 -B scripts/quantumglow-epochs/tps.py slh /tmp/quantumglow-tps-slh
```

Run the tests sequentially. Each command requires a new directory and creates disposable private keys, pre-signed v2 transfers, two local ledgers and a `result.json` report. The script signs the entire batch before starting either validator so that signing speed stays out of the validator measurement. SLH-DSA signing can take several minutes. Follow progress in `sign.log` in the run directory.

The harness uses staked QUIC connections on loopback with the test identities, waits for the recent blockhash to expire on both finalized chains, checks the results over RPC and stops both processes. To regenerate a report from a completed run, replace `ml` or `slh` with `report` and keep the same directory.

## Reproduce the five-validator comparison

The [measured results](scripts/quantumglow-epochs/WINDOW-RESULTS.md) cover key material, gossip bursts, rotation, fallback proofs and offline replay.

Use Python 3 and a fresh output directory for each cluster. A full run takes about three hours on localhost. It creates five equal stakes, 10,000 slots per epoch without warmup and a 200 ms target from genesis (64 ticks of 3,125 microseconds). Each validator gets its own Ax directory and shares only the genesis archive. The harness sends root registrations and no application traffic. It shuts down its own processes after all RPCs have finalized at least slot 50,000.

Run the rolling implementation from the patched checkout after the build above.

```bash
python3 -B scripts/quantumglow-epochs/run.py /tmp/ax-rolling --validators 5 --base-port 37899
```

To compare with the full-table implementation, build the baseline with the same counters in a separate worktree. Use the new harness for both runs. The two port ranges are disjoint so the clusters can run concurrently.

```bash
git worktree add --detach /tmp/agave-ax-baseline 1a907714d6
cargo build --manifest-path /tmp/agave-ax-baseline/Cargo.toml \
  --target-dir /tmp/agave-ax-baseline/target --release --locked --config 'profile.release.lto=false' \
  -p agave-validator -p solana-keygen -p solana-genesis \
  --bin agave-validator --bin agave-typed-signer --bin solana-keygen --bin solana-genesis
python3 -B scripts/quantumglow-epochs/run.py /tmp/ax-baseline --validators 5 \
  --bin-dir /tmp/agave-ax-baseline/target/release
```

After both runs finish, compare the measured peaks and totals.

```bash
python3 -B scripts/quantumglow-epochs/compare.py /tmp/ax-baseline /tmp/ax-rolling
```

The cache counter measures public key values, fallback roots and headers held by the verifier, including its own validator's rows. It excludes disk archives, temporary issuer key generation, transport buffers, allocator overhead and signatures. Gossip counters include signed requests, response framing, page proofs and retries at the outgoing batch builder. They exclude UDP/IP headers and other gossip. The busiest second is a sliding one-second interval across all nodes. Fallback proof bytes are counted separately per Votor broadcast before fanout.

For a quick rotation check, run `python3 -B scripts/quantumglow-epochs/run.py /tmp/ax-smoke --validators 5 --smoke` for two 128-slot epochs. Omitting `--validators` keeps the original three-validator setup. RPC starts at port 47899 by default and increments by 1,000. The gossip port is 201 above each RPC port, followed by a range of 101 dynamic ports.

```bash
tail -f /tmp/ax-rolling/rpc.jsonl
```

Each run's `result.json` records active stakes, finalized slot counts, checkpoint blockhashes, root account addresses, registration transactions, first authentication slots and timing distributions. The monitor independently reconstructs every compact page and Merkle path from the owner's public table and checks archived copies against the finalized on-chain roots. It checks bank hashes and leader signatures against peer verifications for every finalized block, excluding genesis. Slot spacing measures consecutive leader starts. Finalization latency ends at the last validator's first finalization event for the block. Agave applies a 50 ms production buffer per four-slot window, so mean slot spacing on localhost can be shorter than 200 ms.

Recheck the saved RPC records against the public key archives and logs after shutdown with the following command.

```bash
python3 -B scripts/quantumglow-epochs/monitor.py /tmp/ax-rolling
```

The output directories contain private keys. Share only the reports `config.json`, `result.json` and the comparison output. The [earlier three-validator results](scripts/quantumglow-epochs/RESULTS.md) describe the full-table implementation.

## What happens in each epoch

1. Each voter generates a fresh 32-byte private seed for the following epoch. Its local public table contains a 32-byte public seed, 13 ordered 24-byte values per slot and one 32-byte rotation key. The 3,120,064-byte table for a 10,000-slot epoch stays on the signing validator. It prepares a compact version on disk for distribution.
2. The validator signs a transaction to publish its next root to the native registry `GP6WT43mjqV4SaEeFQPJpwziEoAw93ZhuR9YAmrdP5hc`. The PDA seeds are `ax-epoch`, the vote account and the target epoch encoded as a little-endian u64. The identity pays fees and rent. The program checks the vote account identity and a dedicated 848-byte WOTS-TS authorization committed by the current epoch root. It accepts only the immediate successor and creates a write-once account. The transaction goes to local banking and the TPU forwarding stage for upcoming leaders. Retries reuse the same Ax authorization until the account is rooted.
3. Peers request only complete pages ending at most 1,000 slots ahead of their local root. A page covers 16 aligned slots. At every advance, the verifier drops expired rows and extends the far end when the next page fits. The target spans 985–1,000 future slots, including across epoch boundaries. The first page of epoch 1 becomes eligible at slot 9,015. Gossip keeps one extra previous page of signed responses for lagging peers.
4. Each 104-byte row contains the 24-byte Notar, Finalize and NotarApproval keys followed by a 32-byte Merkle root of the other ten keys. At 10,000 slots, each page adds a 64-byte public seed and rotation key header and a 320-byte epoch proof. The two signed gossip chunks each carry 1,024 payload bytes outside the CRDS value set. The verifier authenticates each page against its on-chain epoch root and drops the proof from memory.
5. Votor resolves the vote account from the epoch stake rank and selects the one-time key by slot, message and ordinal. Notar, Finalize and NotarApproval use the cached row directly. Other messages carry four sibling hashes (128 bytes) proving that the key recovered from the signature belongs at its assigned position under the fallback root. A missing page, invalid proof or mismatched root prevents the vote from being counted.
6. After the final shred batch, the leader signs the Alpenglow double-Merkle block ID with the slot's ordinary Ax Notar key. The vote travels separately over Votor QUIC and peers relay the signed message once. Replay waits for the matching leader commitment before completing the block. It verifies the signature against the locally reconstructed block ID and the scheduled leader's registered key. Detached signatures live in the ledger's `ax_commitment` column and authenticated pages with their proofs in `ledger/ax-pages` for offline replay.
7. If the shreds arrive without a leader vote, replay waits 100 ms before requesting the missing vote over Votor QUIC. It retries with another peer every 500 ms and authenticates the original signed response. Two different authenticated commitments from the scheduled leader trigger a skip attempt for the remaining unvoted slots in its window.

This local design retains Agave's shred transport. It uses Votor relay and deduplication for the leader vote, without implementing Rotor's relay-count threshold. The dedicated successor authorization and gossip framing are prototype choices. The validator set must be bootstrapped at genesis. There is no late enrollment, recovery from a missed registration, full historical sync for a fresh node, or exportable finalization proof.

**Keep each voter's seed and journal together on a single signer.** Never restore an old journal or copy it to a second active machine. The journal records each key assignment before a signature leaves the process. Losing the journal means losing safe signing access to the corresponding epoch. Retain the ledger and authenticated table archive for replay.

## Provision a single long-running validator

The following recipe uses `curl` and `jq`, a fresh directory at `/tmp/agave-quantumglow-local` and ports 57899 and 58100–58201.

```bash
mkdir -m 700 /tmp/agave-quantumglow-local
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/identity.json
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/vote.json
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/stake.json
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/faucet.json
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/receiver.json

target/release/agave-typed-signer quantumglow-genesis \
  /tmp/agave-quantumglow-local/vote.json \
  /tmp/agave-quantumglow-local/ax \
  /tmp/agave-quantumglow-local/quantumglow.yaml --first-slot 0 --slots 10000

target/release/solana-genesis --ledger /tmp/agave-quantumglow-local/ledger \
  --cluster-type development --hashes-per-tick sleep --ticks-per-slot 64 --target-tick-duration 3125 --slots-per-epoch 10000 \
  --bootstrap-validator \
  "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/identity.json)" \
  "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/vote.json)" \
  "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/stake.json)" \
  --bootstrap-validator-bls-pubkey "$(target/release/solana-keygen bls-pubkey /tmp/agave-quantumglow-local/vote.json)" \
  --faucet-pubkey "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/faucet.json)" \
  --faucet-lamports 500000000000000000 \
  --primordial-accounts-file /tmp/agave-quantumglow-local/quantumglow.yaml
```

The bootstrap BLS public key supplies the metadata used for stake ranking. The validator handles registration and gossip for later epochs automatically.

## Start the validator

The validator runs in the background and writes to `/tmp/agave-quantumglow-local/validator.log`. Keep the same ledger and Ax key directory if you restart it so the same one-time keys remain journaled.

```bash
nohup target/release/agave-validator \
  --ledger /tmp/agave-quantumglow-local/ledger \
  --identity /tmp/agave-quantumglow-local/identity.json \
  --authorized-voter /tmp/agave-quantumglow-local/vote.json \
  --vote-account /tmp/agave-quantumglow-local/vote.json \
  --ax-key-directory /tmp/agave-quantumglow-local/ax \
  --rpc-port 57899 --rpc-bind-address 127.0.0.1 --private-rpc \
  --bind-address 127.0.0.1 --allow-private-addr --no-port-check \
  --gossip-port 58100 --dynamic-port-range 58101-58201 \
  --full-rpc-api --enable-rpc-transaction-history --no-snapshots --no-genesis-fetch \
  --no-snapshot-fetch --do-not-require-vote-history --no-xdp \
  --log /tmp/agave-quantumglow-local/validator.log \
  </dev/null >/tmp/agave-quantumglow-local/launch.log 2>&1 &

until curl -fsS http://127.0.0.1:57899 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{"commitment":"confirmed"}]}' \
  | jq -e '.result > 0' >/dev/null; do sleep 1; done
```

## Submit a transfer

The sender is the address derived from `payer.slh`. The recipient is the public key in `receiver.json`. The faucet funds the sender before it submits a 1,000,000-lamport SLH-DSA-signed transaction. Copy the transaction ID printed immediately after `submitted` on the final line.

```bash
target/release/agave-typed-signer keygen /tmp/agave-quantumglow-local/payer.slh --scheme slh-dsa
target/release/agave-typed-signer address /tmp/agave-quantumglow-local/payer.slh --scheme slh-dsa
target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/receiver.json

target/release/agave-typed-signer transfer /tmp/agave-quantumglow-local/faucet.json \
  "$(target/release/agave-typed-signer address /tmp/agave-quantumglow-local/payer.slh --scheme slh-dsa | cut -d ' ' -f 1)" \
  100000000 --scheme legacy --url http://127.0.0.1:57899

target/release/agave-typed-signer transfer /tmp/agave-quantumglow-local/payer.slh \
  "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/receiver.json)" \
  1000000 --scheme slh-dsa --url http://127.0.0.1:57899 --submit-only
```

## Poll for completion

Replace `TX_ID` with the submitted ID. The command prints the first finalized or failed status. A successful status has `confirmationStatus` set to `finalized` and `err` set to `null`.

```bash
until curl -fsS http://127.0.0.1:57899 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getSignatureStatuses","params":[["TX_ID"],{"searchTransactionHistory":true}]}' \
  | jq -e '.result.value[0] | select(. != null and (.confirmationStatus == "finalized" or .err != null))'; do sleep 1; done
```
