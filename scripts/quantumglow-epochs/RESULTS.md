# Five-epoch Quantumglow run

On 2026-12-12, three localhost validators running the consensus changes in `1fe3b31b1f` completed epochs 0–4. All three RPCs reported finalized slot 50,010 at shutdown. All 49,999 non-genesis slots in the measured range finalized with identical bank hashes on all three validators. There were zero skipped slots.

The [run instructions](../../QUANTUMGLOW.md#reproduce-the-three-validator-run) use 64 ticks of 3.125 ms from genesis, 10,000 slots per epoch, no warmup and 497,717,120 active lamports per validator. The measured run lasted 2 h 36 min 15 s, including startup. The only transaction workload was the Ax root registrations.

## Key rotation and timing

Three distinct roots were installed at genesis. Each row covers the next three root registrations, one for each validator in A, B, C order. The readiness slot is the latest rooted slot at which any validator first authenticated one of the three tables. All 15 successor roots were registered on chain and distributed in the preceding epoch, including the epoch 5 keys.

| Running epoch | Target epoch | Registration slots | All tables ready by | Finalized blocks | Median spacing (ms) | Median finalization (ms) | P95 finalization (ms) |
|---|---|---|---|---:|---:|---:|---:|
| 0 | 1 | 2, 14, 14 | 18 | 9,999 | 199.997 | 206.889 | 213.864 |
| 1 | 2 | 10015, 10015, 10015 | 10019 | 10,000 | 199.998 | 206.812 | 213.597 |
| 2 | 3 | 20017, 20017, 20017 | 20020 | 10,000 | 199.997 | 206.851 | 213.657 |
| 3 | 4 | 30016, 30016, 30017 | 30020 | 10,000 | 199.997 | 206.849 | 213.552 |
| 4 | 5 | 40015, 40015, 40016 | 40020 | 10,000 | 199.998 | 206.882 | 213.787 |

The monitor independently recomputed all 18 Merkle commitments from the saved tables and compared the three copies of every table with the finalized registry accounts. The validators shared only a genesis archive at startup.

| Measurement (ms) | Median | P95 | P99 | Maximum |
|---|---:|---:|---:|---:|
| Time between consecutive leader starts | 199.997 | 207.386 | 211.547 | 668.875 |
| Leader start to finalization on all three nodes | 206.859 | 213.694 | 219.427 | 713.302 |
| Leader block event to finalization on all three nodes | 7.818 | 14.000 | 19.918 | 513.109 |

Finalization uses each node's first Votor finalization event for the same block ID, taking the latest of the three timestamps. The RPC polling interval does not enter the timing measurements. The slot spacing at the five epoch transitions ranged from 201.447 to 214.345 ms. The longest gap was between slots 4,471 and 4,472.

Mean slot spacing was 187.294 ms. Agave's [block production timer](../../core/src/block_creation_loop.rs#L468) budgets 50 ms for transmission and 6 ms for completing broadcast per four-slot window. On localhost, the median spacing from the first to the second leader start in a window was 144.160 ms. The other two within-window intervals had medians of 200.002 and 199.994 ms. The median gap between windows was 203.263 ms.

## Replay

The logs showed one signed leader Notar and two peer verifications for each block ID, totaling 49,999 signed commitments and 99,998 peer verifications. After shutdown, offline replay of validator A's ledger reverified the 49,999 detached commitments. Every replayed block ID and frozen bank hash matched the logs from A, B and C. The bank hash at slot 49,999 was `512z1FiYDQeCnuJn5EriVCPH6w6LNEN1yfZ3o9t5ggNv`. A fresh run generates different keys and hashes.

To replay after the full harness exits, run these commands from the Agave root. Keep the validator's `ledger/ax-tables` archive with the ledger.

```bash
cargo build --release --locked --config 'profile.release.lto=false' \
  --manifest-path dev-bins/Cargo.toml --target-dir dev-bins/target -p agave-ledger-tool

RUST_LOG=warn,solana_ledger::blockstore::ax=info,solana_runtime::bank=info \
  dev-bins/target/release/agave-ledger-tool --ledger /tmp/quantumglow-full/a/ledger \
  verify --halt-at-slot 49999 > /tmp/quantumglow-full/replay.log 2>&1
grep -c 'Verified Ax leader commitment' /tmp/quantumglow-full/replay.log
grep -h 'bank frozen: 49999 ' /tmp/quantumglow-full/a/validator.log /tmp/quantumglow-full/replay.log
```
