# Quantumglow on localhost

This opt-in Agave prototype uses the scheduled leader's **Ax notarization vote as the block commitment**. Every data and coding shred retains the classic Ed25519 signature over its erasure batch's Merkle root. User transactions can still use Ed25519, ML-DSA or SLH-DSA. The consensus design follows [Quantumglow §§5.2–5.4, especially Definition 53](https://drive.google.com/file/d/1RPJ9OyohFMuFfLmTB5ydPYlrKTIlUxq9/view).

Use fresh genesis, ledger and key directories. The `quantumglow-v2` registry and key format are incompatible with the earlier SLH-DSA block trailer demo. Validators on a cluster without the opt-in registry continue to use standard Agave consensus.

## Build

Run from the patched Agave root on Linux with `io_uring` available.

```bash
cargo build --release --locked --config 'profile.release.lto=false' \
  -p agave-validator -p solana-keygen -p solana-genesis \
  --bin agave-validator --bin agave-typed-signer --bin solana-keygen --bin solana-genesis
```

## Reproduce the three-validator run

The [five-epoch results](scripts/quantumglow-epochs/RESULTS.md) include the registration slots, timing distributions and offline ledger replay instructions.

The harness uses Python 3 and the binaries above. It creates three equal stakes, bootstraps only the epoch 0 roots and shares only the genesis archive. Each validator starts with its own Ax directory. The script runs until all three RPCs report a finalized slot of at least 50,000, then shuts down its own processes. Allow about three hours and use a fresh output directory with space for three ledgers. The harness sends root registrations only. It does not add a user transaction workload.

```bash
python3 -B scripts/quantumglow-epochs/run.py /tmp/quantumglow-full
```

For a short check of rotation across two 128-slot epochs, run `python3 -B scripts/quantumglow-epochs/run.py /tmp/quantumglow-smoke --smoke`.

The full configuration uses 10,000 slots per epoch without warmup. The genesis setting of 64 ticks at 3,125 microseconds each sets a 200 ms slot target starting at slot zero. The three localhost RPC ports are 47899, 48899 and 49899. Gossip uses 48100, 49100 and 50100, each followed by a range of 101 dynamic ports.

```bash
tail -f /tmp/quantumglow-full/rpc.jsonl
```

After the run, `result.json` contains the stake, matching finalized slots and checkpoint blockhashes, root account addresses, registration transactions, table arrival slots and timing distributions. The monitor checks all three copies of each public table, recomputes its root independently and compares it to finalized RPC account data. It checks frozen bank hashes, logged leader signatures and peer verification for each finalized block ID. The measurements exclude the genesis block. Slot spacing measures consecutive leader starts. Finalization latency ends at the last validator's first finalization event for the block. Alpenglow applies a 50 ms production buffer once per four-slot leader window, so the mean slot spacing on localhost can be shorter than the configured 200 ms.

Recheck the saved RPC records against the public tables and logs after shutdown with the following command.

```bash
python3 -B scripts/quantumglow-epochs/monitor.py /tmp/quantumglow-full
```

The output directory contains private keys. Share only the reports `config.json` and `result.json`.

## What happens in each epoch

1. Each voter generates a fresh 32-byte private seed for the following epoch. Its public table contains a 32-byte public seed, 13 ordered 24-byte values per slot and one 32-byte rotation key. At 10,000 slots that totals 3,120,064 bytes per voter.
2. The validator signs a transaction to publish its next root to the native registry `GP6WT43mjqV4SaEeFQPJpwziEoAw93ZhuR9YAmrdP5hc`. The PDA seeds are `ax-epoch`, the vote account and the target epoch encoded as a little-endian u64. The identity pays fees and rent. The program checks the vote account identity and a dedicated 848-byte WOTS-TS authorization committed by the current epoch root. It accepts only the immediate successor and creates a write-once account. The transaction goes to local banking and the TPU forwarding stage for upcoming leaders. Retries reuse the same Ax authorization until the account is rooted.
3. Peers request missing 1,024-byte chunks over the existing gossip sockets. Signed gossip frames carry the public keys outside the CRDS value set. The receiver checks the exact length, slot range, Merkle tree and rotation key against the root in its rooted bank. Epoch zero gets a startup discovery period because it has no preceding epoch.
4. The rank in a vote or approval identifies the vote account through the epoch stake map. The slot, message kind and ordinal select a one-time key in the authenticated table. Block-bearing messages use 952-byte WOTS-TS signatures. Slot-only messages use 24-byte reveals. A missing table or mismatched root prevents the vote from being counted.
5. After the final shred batch, the leader signs the Alpenglow double-Merkle block ID with the slot's ordinary Ax Notar key. The vote travels separately over Votor QUIC and peers relay the signed message once. Replay waits for the matching leader commitment before completing the block. It verifies the signature against the locally reconstructed block ID and the scheduled leader's registered key. Detached signatures live in the ledger's `ax_commitment` column and authenticated public tables in `ledger/ax-tables` for offline replay.
6. If the shreds arrive without a leader vote, replay waits 100 ms before requesting the missing vote over Votor QUIC. It retries with another peer every 500 ms and authenticates the original signed response. Two different authenticated commitments from the scheduled leader trigger a skip attempt for the remaining unvoted slots in its window.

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
