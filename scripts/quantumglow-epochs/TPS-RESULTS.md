# Two-validator Quantumglow transfer throughput

On December 13, 2026 UTC, the two validators finalized **21,124 ML-DSA-44 transfers/s** and **10,936 SLH-DSA-SHA2-128s transfers/s** during separate 12-second saturation windows. ML-DSA achieved 1.93× the transfer rate. Each scheme ran once under this load. Longer tests would be needed to establish a sustained rate with no loss.

| Measurement | ML-DSA-44 | SLH-DSA-SHA2-128s |
|---|---:|---:|
| Wire bytes per v2 transfer | 3,898 | 8,054 |
| Offered TPS for first 3 s | 7,000 | 3,500 |
| Offered TPS for next 8 s | 30,000 | 15,000 |
| Offered TPS for last 4 s | 40,000 | 20,000 |
| Successful finalizations in last 12 s | 253,492 | 131,228 |
| **Finalized TPS in last 12 s** | **21,124** | **10,936** |
| Best 5 consecutive seconds, TPS | 23,915 | 12,408 |
| Blocks finalized in last 12 s | 52 | 52 |
| Full blocks in last 12 s | 15 | 50 |
| Skipped slots between those blocks | 3 | 0 |
| Total submitted | 421,000 | 210,500 |
| Finalized after sending stopped | 142,315 | 68,860 |
| Total successful | 415,757 (98.75%) | 210,500 (100%) |
| Execution errors | 0 | 0 |
| Never landed | 5,243 | 0 |
| Time to last successful finalization | 26.647 s | 20.622 s |
| **TPS including warm-up and backlog** | **15,603** | **10,208** |

## Where capacity ran out

Both schemes hit the [20 MiB entry budget](../../runtime/src/slot_params.rs). With the [default scheduler](../../core/src/banking_stage/transaction_scheduler/greedy_scheduler.rs), each transfer occupied its own batch, adding [56 bytes](../../core/src/banking_stage/consumer.rs) to the wire size. That permits 5,303 ML-DSA or 2,585 SLH-DSA transfers per block, matching the observed maxima. The blocks in the two saturation windows averaged 91.93% and 97.63% of those limits, respectively. The validators finalized similar amounts of transfer data, 82.3 MB/s and 88.1 MB/s.

In the ML-DSA run the cluster skipped slots 69–71. One validator reported 99,242 packets discarded below its priority floor. The other reported zero. Packet drops on one peer do not map directly to missing transactions because both peers received each transfer. The SLH-DSA run showed no priority-floor drops. Both runs logged the PoH recorder blocking on a full output channel. These observations show pressure at several stages and do not isolate the CPU cost of signature verification.

## What the numbers measure

Each test started two fresh Quantumglow validators on one AMD EPYC 9275F host with 24 physical cores and 48 hardware threads. Each validator had affinity to 16 logical CPUs and 497,717,120 lamports of active stake. Both clusters used the rolling 1,000-slot Ax key window, 200 ms target slots from genesis and 10,000-slot epochs. These short runs stayed in epoch zero.

The sender rotated through 512 independently funded payer and recipient pairs. It varied the amount to make each v2 transfer unique and pre-signed the entire batch with the genesis blockhash. It sent every transaction once to **each** validator over local TPU QUIC using the other disposable validator's staked identity. This measures validator throughput with normal signature checks. It excludes client signing time, RPC submission overhead and WAN latency.

The first three seconds warmed up the cluster. The next eight seconds and final four seconds both offered more wire data than the entry budget at five blocks per second. The reported 12-second rate counts successful transfers by the later of the two validators' first finalization timestamps for each block. It includes skipped slots and any transfers still pending from warm-up. The five-second peak uses consecutive one-second bins aligned to sender startup. The overall rate divides the successful count by elapsed time from sender startup through the last successful finalization, including warm-up and backlog.

Both validators acknowledged every input over QUIC. The blockhash was still valid at the end of each load. After it expired on both finalized chains, the harness compared their rooted slot lists, block hashes, ordered transaction IDs, Ax block IDs and frozen bank hashes. It counted each submitted ID once, checked execution status and reconciled all 512 recipient balances on both validators. Background registrations were excluded.

See the [per-second measurements](tps-results.json) and [commands to reproduce both runs](../../QUANTUMGLOW.md#measure-two-validator-transfer-throughput).
