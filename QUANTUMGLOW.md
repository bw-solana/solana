# Quantumglow on localhost

This Agave prototype implements the Ax voting and approval path from §5 of the Quantumglow paper. Each data and coding shred still carries the leader’s Ed25519 signature on its erasure batch Merkle root. The leader appends an SLH-DSA-SHA2-128s commitment immediately after the final tick in the same erasure batch. Replay verifies the commitment against the genesis-registered leader key and a SHA-384 digest of the ordered block body before making the block available for voting. Ax notarization and skip approvals promote weak certificates to strong certificates, which determine when a parent is ready. [Quantumglow paper](https://drive.google.com/file/d/1RPJ9OyohFMuFfLmTB5ydPYlrKTIlUxq9/view)

The one-validator demo provisions epoch 0, covering slots 0 through 4095. Voting can continue past that range only with future epoch roots included in genesis. The prototype uses Agave’s existing shred transport and block IDs. The independent block-body commitment carries its own signature and has no voting weight. On-chain key rollout, external finalization proofs, and Ax reward certificates are outside the scope of the demo.

## Build and provision the validator

Run these commands from the root of the patched Agave checkout on Linux with `io_uring`, `curl`, and `jq` available. Use a fresh machine-local directory at `/tmp/agave-quantumglow-local` and free ports 57899 and 58100–58201.

```bash
cargo build --release --locked --config 'profile.release.lto=false' \
  -p agave-validator -p solana-keygen -p solana-genesis \
  --bin agave-validator --bin agave-typed-signer --bin solana-keygen --bin solana-genesis

mkdir -m 700 /tmp/agave-quantumglow-local
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/identity.json
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/vote.json
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/stake.json
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/faucet.json
target/release/solana-keygen new --no-bip39-passphrase --silent --outfile /tmp/agave-quantumglow-local/receiver.json
target/release/agave-typed-signer keygen /tmp/agave-quantumglow-local/block.slh --scheme slh-dsa

target/release/agave-typed-signer quantumglow-genesis \
  /tmp/agave-quantumglow-local/identity.json /tmp/agave-quantumglow-local/vote.json \
  /tmp/agave-quantumglow-local/block.slh /tmp/agave-quantumglow-local/ax \
  /tmp/agave-quantumglow-local/quantumglow.yaml --first-slot 0 --slots 4096

target/release/solana-genesis --ledger /tmp/agave-quantumglow-local/ledger \
  --cluster-type development --hashes-per-tick sleep --slots-per-epoch 4096 \
  --bootstrap-validator \
  "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/identity.json)" \
  "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/vote.json)" \
  "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/stake.json)" \
  --bootstrap-validator-bls-pubkey "$(target/release/solana-keygen bls-pubkey /tmp/agave-quantumglow-local/vote.json)" \
  --faucet-pubkey "$(target/release/solana-keygen pubkey /tmp/agave-quantumglow-local/faucet.json)" \
  --faucet-lamports 500000000000000000 \
  --primordial-accounts-file /tmp/agave-quantumglow-local/quantumglow.yaml
```

`quantumglow-genesis` generates the local epoch seed and the public Ax key table. The YAML registers the table’s Merkle root and the leader’s SLH-DSA public key in genesis. The bootstrap BLS public key supplies the vote account metadata used for stake ranking. For a private multi-validator cluster, distribute each voter’s `*.ax-public` files before the epoch starts. Each voter keeps its seed and journal on its own machine.

## Start the validator

The validator runs in the background and writes to `/tmp/agave-quantumglow-local/validator.log`. Keep the same ledger and Ax key directory if you restart it so the same one-time keys remain journaled.

```bash
nohup target/release/agave-validator \
  --ledger /tmp/agave-quantumglow-local/ledger \
  --identity /tmp/agave-quantumglow-local/identity.json \
  --authorized-voter /tmp/agave-quantumglow-local/vote.json \
  --vote-account /tmp/agave-quantumglow-local/vote.json \
  --block-commitment-keypair /tmp/agave-quantumglow-local/block.slh \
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
