# Five-validator Ax window comparison

On December 12–13, 2026 UTC, two five-validator clusters ran concurrently on one Linux host, on separate localhost ports with independent genesis archives. Each had 497,717,120 active lamports per validator, a 200 ms slot target from genesis, 10,000 slots per epoch without warmup and five measured epochs. Traffic consisted of the validators' own registrations. Each run lasted about 2 h 36 min 42 s including startup.

The [reproduction instructions](../../QUANTUMGLOW.md#reproduce-the-five-validator-comparison) compare the original full-table implementation with measurement counters (`1a907714d6`) and the rolling implementation (`32d107b2ec`). The [machine-readable comparison](window-comparison.json) includes each validator's cache peaks and the timing distributions.

## Public keys and gossip

| Measured quantity | Full tables | Rolling pages | Reduction |
|---|---:|---:|---:|
| Peak authenticated key material per validator | 46,800,960 B | 540,160 B | 98.85% |
| Peak slot rows per validator across five voters | 150,000 | 5,000 | 96.67% |
| Cluster Ax gossip in the busiest sliding second | 60,439,116 B | 1,037,116 B | 98.28% |
| Busiest sliding second after the first minute | 60,439,116 B | 52,750 B | 99.91% |
| Total cluster Ax gossip | 443,271,072 B | 162,560,860 B | 63.33% |

Every validator saw the same peak cache size in its cluster. The baseline retained the previous, current and next epoch after the first rollover. Its peak was 15 tables of 3,120,064 bytes each. The rolling verifier held at most 1,000 rows per voter. Its peak consisted of 5,000 rows of 104 bytes and 315 page headers of 64 bytes. The count excludes temporary generation of a voter's own keys, disk archives, transport buffers, signatures and allocator overhead.

The busiest rolling second occurred during bootstrap. The gossip counters measure signed frames built for transmission, including pulls, authentication paths and retries. They exclude IP and UDP headers. At the end, the baseline had distributed the entire following epoch. The rolling cluster had distributed only the first 992 slots of that epoch. Comparing a **single complete epoch** per voter before transport framing and retries gives 3,120,064 bytes versus 625 pages of 2,048 bytes, a 58.98% reduction.

An independent checker reconstructed 79,675 archived pages across the five validators, including the partial successor epoch. Every page matched its registered root. After bootstrap, peer pages arrived 980–985 slots before their first slot. No authenticated page extended beyond 1,000 slots ahead of the receiving validator's root.

| Target epoch | Last of five root registrations | First page authenticated across five nodes |
|---|---:|---:|
| 1 | 17 | 9,015–9,016 |
| 2 | 10,017 | 19,015–19,016 |
| 3 | 20,018 | 29,015–29,018 |
| 4 | 30,016 | 39,015–39,016 |
| 5 | 40,016 | 49,015–49,018 |

## Consensus and replay

| Measurement | Full tables | Rolling pages |
|---|---:|---:|
| Finalized blocks excluding genesis | 49,981 | 49,981 |
| Skipped slots | 18 | 18 |
| Median slot spacing | 199.992 ms | 199.992 ms |
| P95 slot spacing | 208.896 ms | 209.015 ms |
| Median start to all validators finalized | 209.180 ms | 209.168 ms |
| P95 start to all validators finalized | 217.552 ms | 217.442 ms |
| Maximum start to all validators finalized | 1,326.847 ms | 1,882.203 ms |

Each run covered slots 1–49,999. The harness stopped once all nodes reached a finalized root of at least 50,000. Slot spacing uses consecutive leader starts. Finalization time runs from leader start until the last of the five validators logged its first finalization event for that block.

The rolling cluster emitted 180 exceptional vote or approval broadcasts with 128-byte proofs, totaling 23,040 extra Votor bytes before peer fanout. Those bytes are separate from gossip. Both clusters skipped 18 slots, at different slot numbers. A single pair of concurrent localhost runs cannot isolate the cause of the timing outliers.

After shutdown, the corresponding ledger tool replayed validator A's ledger in each cluster through slot 49,999. For all 49,981 finalized blocks in each run the replayed commitment IDs and frozen bank hashes matched all five live validator logs. Each cluster verified 199,924 peer commitments.
