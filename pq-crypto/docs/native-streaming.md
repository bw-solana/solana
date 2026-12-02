# Native PQ production pipeline

The experimental Agave validator executes transactions in its native Bank/SVM and AccountsDB. Quantumglow and the durable Ax signer remain on one coordinator. Bounded workers perform production, received-candidate reconstruction/execution, ordered body persistence, witness publication and ordered native promotion/archive.

## Incremental entry mode

`entry_streaming=true` enables version-two entry production. The local
`entry_block_time_ms` budget defaults to 200 ms and
`entry_batch_coalesce_ms` defaults to 50 ms. These production-policy knobs do
not rewrite the immutable Quantumglow epoch's `block_time_ms` or its recovery
binding. There is no additional post-block pacing interval in this mode.

A bounded feed supplies immutable transaction entries to one native Bank. Its
existing native executor schedules independent transactions in parallel. A
separate bounded codec worker prepares erasure/Merkle batches, signs and sends
them while later entries execute. The codec owns the pending buffer and
flushes whole entries at 128 KiB or 50 ms after its oldest completed native
chunk. Its timer runs independently while a subsequent native chunk executes.
A newly completed chunk receives bounded batch credit before the codec seals
an older size-triggered batch, so later native execution can overlap that
batch's erasure coding, signing and output queue wait. Credit accounting includes
both held batches. The codec holds at most two 128 KiB payload chunks, in
addition to the existing bounded channels and the canonical complete payload.
The deadline does not preempt an unfinished native execution chunk; codec
CPU scheduling, signing and bounded transport backpressure can delay delivery.
`pq_stream_batch.completed_to_codec_start_us` records the actual wait from
the oldest completed native chunk until codec work begins, including any
coalescing and codec backpressure. Receivers authenticate contiguous batches and
execute them incrementally into one private Bank. The full authenticated
terminal binds every batch and the complete payload before freeze and consensus
validation. Certification promotes that same frozen Bank without another SVM
pass or a full account copy. Abandoned speculative work can be retried under
fork or capacity pressure.

The candidate ID now binds chain, epoch, slot and parent independently of the
still-growing payload. A synced begin record burns that local signing slot
before any DATA can escape. A crash with only a begin record never authorizes
re-signing a replacement stream. Before sending a terminal, one synced write
stores the exact completed witness, including batch boundaries and randomized
signatures. Recovery retransmits those exact bytes and still performs ordinary
authenticated native replay. Version-one history remains readable. Deploy this
wire change to every experimental validator together; an old binary cannot
replay new version-two payloads.

### S3 catch-up controls

The S3 candidate adds an optional local `production_start_gate_path`. While its
marker is absent, the node continues authenticated receive, native validation,
repair, consensus, archival and exact completed-witness retransmission, but
does not feed or start a local producer or claim a new stream. The gate polls
at most once per 300 ms while closed and latches open for that process after
reading the exact private marker. It performs no filesystem checks after
opening. It does not pause the consensus clock or extend the finite Ax epoch.
A partial local stream remains burned; opening the gate cannot authorize
replacement bytes for its slot.

A fully authenticated received terminal held by incremental execution now
contributes its exact missing parent to repair planning. Prefix data alone
does not request that parent. The held child is not fetched again while its
authenticated terminal is already owned locally. Repair still supplies the
ordinary native parent capability; it does not authorize a different parent,
skip authentication, or promote a speculative Bank. Idle streams made obsolete
by certified ancestry are retired; an active worker keeps ownership until its
result is consumed and checked.

Before a new local Ax release, the coordinator reserves at least the maximum
4,096-byte evidence wire against the consensus evidence cap.
An already retained exact message or a pruned input needs no additional pool
space. Otherwise insufficient space defers the exact durable Broadcast intent
without reconciling or burning its Ax role. Broadcasts keep FIFO order while a
bounded pass over the original pending remainder can still service causal
repair, parent readiness and finalization. Root compaction can then free pool
space for a later retry. A capacity-refused peer input leaves no new slot or
journal record. This is backpressure, not a general future-evidence eviction
policy or a guarantee that every hostile backlog can make progress. These S3
receiver, startup-gate, repair-ordering and capacity regressions have passed
locally. Cluster acceptance is pending. The separate outbound retained-wire
budget remains bounded and is not covered by this pool reservation.

The S5 candidate raises the retained consensus evidence cap from 64 MiB to
1 GiB, retaining the same authentication, first-vote, equivocation, local
reservation and peer-refusal rules. No evidence is evicted to make room. With
the current 65,536-slot Ax profile and full 20-node inclusion proofs, pool
accounting is 2,037 bytes for a block-bearing WOTS vote or approval and 1,061
bytes for a zero-message role. Across eight members and 3,328 retained slots,
the ordinary notar-vote, notar-approval and final-vote combination accounts for
about 130.4 MiB. Even the conservative sum of all 13 role ordinals, ignoring
their mutual exclusions, accounts for about 573.2 MiB for that finite backlog.
These are evidence accounting estimates, not total process memory bounds or
an observed pool census. The larger fixed cap does not guarantee arbitrary
epoch or hostile-history catch-up: if causally needed evidence cannot fit,
progress can still depend on an already retained certificate and exact body
repair advancing the finalized anchor. The independent outbound retained-wire
budget remains 64 MiB, with 512 repair-evidence IDs per peer. The S5 retained-state
run did not converge before its controlled stop; no pilot or main traffic was
admitted. S6 admitted no benchmark traffic either: retained-state recovery
was stopped by a controller process-match error when a read-only repair
helper used the validator's config and ledger paths. That failure is not a
performance result.

The S6 candidate separates the 32 retained full repair bodies from up to 4,096
authenticated discarded-body descriptors. A descriptor retains only its exact
block hash, candidate, parent, slot and service tier; it is neither a native
Bank nor permission to execute. Inline descriptor keys and values occupy less
than 1 MiB at the limit, with map allocation overhead additional. The existing
certificate-tier then oldest-slot retention policy also bounds this metadata.

While a descriptor's exact native parent is unavailable, every repair-planning
source and direct request admission suppresses that already-known descendant
body and removes its stale queued request. One pass over the descriptor links
requests their missing parents instead. Once the parent Bank or exact private
native capability is installed, the body becomes eligible for ordinary fetch
and full authentication again. This avoids repeatedly reconstructing a body
only to discard it before its parent can execute. Descriptor compaction shares
ancestry suffix results with the same authenticated slot/parent predicate,
rather than walking the full chain separately from every retained link.

Status `repair.frontier` reports the full hash and priority slot/tier of the
oldest request by service priority, plus the oldest waiting and discarded-body
hash/parent/actual-slot links. Priority slots are scheduling hints, not proof of
a block's actual slot. These diagnostics scan only the bounded repair maps,
not the consensus pool. Authentication, exact parent/state checks, consensus
finality and signer durability are unchanged. The independent 128-request,
body-byte and transport queues still bound service; this change does not
guarantee arbitrary hostile-history catch-up or establish cluster performance.

The `replay-slot-stats`, `shred_insert_is_full` and
`event_handler_slot_tracking` measurements have PQ-native emitters tagged
`pipeline=pq`. Their scope tags distinguish native candidate execution,
authenticated witness completion and consensus observations. Missing stock
PoH/fetch stages and unobserved lifecycle offsets are omitted. Additional
`pq_slot_lifecycle` and `pq_stream_batch` measurements retain full commitment
identities as fields and actual event/phase timings. Local publication denotes
coordinator publication, not acknowledgement from every peer; `root_published`
follows archive completion and is distinct from protocol finality.

This remains the experimental Quantumglow/PQ transport path using native
Agave Bank/SVM execution, rather than the stock PoH/TVU/Turbine pipeline. The historical
version-one pipeline and benchmark descriptions below apply when incremental
entry mode is disabled.

Main30 retains the private frozen-parent and same-leader computation overlap introduced through Main24, and additionally removes redundant input/wire copies, offloads one exact journal append behind an ACK barrier, indexes finalized membership, avoids unused prepared-candidate snapshots, and moves bounded incoming shred/evidence authentication to the existing workers. One thread-local public-signature canonical parser entry avoids exact repeated parse work. Consensus/admission/action effects remain ordered; these changes introduce neither another SVM loop nor a full account-state copy. The [implementation and remaining limits](native-overlap-main24-to30.md) distinguish each release and its durability gates. The [R30 matched, pressure and sustained points](../results/optimized-native-agave/profiling/pilot-r-main30-accepted-hour/README.md) and the [same-Main30 ordinary reference](../results/optimized-native-agave/profiling/ordinary-main30-vs-pq-r30/README.md) passed their complete acceptance workflows; their configured targets, durations and evidence scopes differ.

```mermaid
flowchart LR
  A[Native execute and close payload N] --> F[Freeze Bank and prepare RS/Merkle concurrently]
  F --> B[Privately execute and prepare unsigned N+1]
  F --> J[Exact parent authorization and state guards]
  U[ParentReady for leader window] --> J
  J --> I[Sync exact payload intent]
  I --> S[Seal and stream signed batches]
  S --> R[Queue terminal after DATA]
  R --> P[Ordered full witness WAL publisher]
  P --> Q[Coordinator observes N and serves consensus]
  Q --> C[PQ certificate for N]
  C --> G[Promote same frozen Bank]
  G --> W[Sync cached native receipts]
  W --> V[Publish RPC confirmation and allow compaction]
```

N+1 can start before N's complete witness publication, network delivery, certificate and archive finish. The run loop dispatches that ready child immediately after polling worker results, before processing the collected receive batch. Already reconstructed children waiting for a parent are dispatched on result turns as soon as that parent is installed; the 300-ms timer now paces network repair and retransmission. It needs the exact frozen parent identity and state. Certification adopts the executed Bank; it does not run the transactions again. Independent RS/Merkle preparation overlaps native freeze. Immutable ingress entries share transaction data; child account views share the parent's snapshot and retain writes as deltas.

Release19 also prepares one full candidate for the next leader window before `ParentReady`, once that window's predicted parent has been natively validated and frozen. The preparation worker has no signer, Blockstore, consensus machine or stream sender. It executes, closes the payload, freezes the isolated Bank, prepares RS/Merkle batches and binds its native execution capability. Signing starts only after exact parent authorization, current certified ancestry and immutable used-slot/recovery guards pass. Sealing rechecks the parent Arc, leader/slot/profile, payload and complete parent/child state before writing the synced intent. A different authorized parent discards the prediction without pruning admitted identities or burning signing state; a recovered fixed payload takes precedence. Busy and held unsigned results each participate in the shared native Bank capacity bound.

Release19's predictor examined the window immediately following the certified frontier. The current predictor also considers exact private window-tail parents. It still requires matching state, ancestry and capacity; prediction does not authorize signing. Sparse work continues to coalesce. `preparation_us` and `sealing_us` measure separate active worker intervals; `prepared_wait_us` includes authorization and dispatch delay. Their sum is not a continuous interval after authorization. Release19 has 78 native Core cases plus the actual existing rich-K genesis case passing, strict lint/formatting and an optimized build. The fresh-L matched short trial passes at 12,622.94 TPS (1,573,967 successful transactions, zero errors/pending and complete native/custody/fee/background/resource gates), 69.25% above the matched release17 trial. The 3,660-second traffic interval subsequently completed at 9,730.84 TPS with 35,666,259 successes, zero errors/pending and full native/protected-account/fee/background checks. Its final operational workflow is rejected because a log-permission harness bug prevented the final ledger/profile/epoch captures before cleanup. The original rejection remains preserved. Independent qualified source/state verification and complete stopped-log timing/resource analysis now pass; the [ordinary-path comparison](../results/optimized-native-agave/profiling/ordinary-main19-cli7-vs-pq-l19-qualified/README.md) now passes at 15,992.94 TPS over 600 seconds with all 9.6 million source signatures checked on all eight replicas. During near-full same-leader production, 99.86% of eligible children start before prior publication and the median ready-to-next-start gap is 24.61 ms. Near-full leader boundaries still have a 1.373-second median ready spacing. See the [qualified hour report](../results/optimized-native-agave/profiling/hour-l-main19-qualified/README.md).

Version-one candidate identity commits the complete transaction payload. Selection and native execution therefore finish before the first signed batch escapes. A synced immutable payload intent precedes streaming; recovery resumes those exact bytes and their parent. A protocol that streams transactions before selection closes would require a separately specified candidate-identity and recovery format.

Release21 guards wire size before exact-wire deduplication and buffers durable Ax authority encoding in 64 KiB writes, preserving the explicit flush, file sync, rename and directory sync. Its 79 native Core and 15 Ax cases pass. The fresh-M 607-transaction migration/recovery prelude and both fully audited short trials pass, with exact final custody, fees, background state and cleanup. The matched trial measures 10,899.75 TPS and the larger-queue pressure trial 10,745.73 TPS, respectively 13.65% and 4.59% below the corresponding release19 trials. These changes do not establish a throughput gain or isolate either change causally. The closed-payload wire format, coordinator work and leader handoffs remain costs. Latest matched producer work averages 279.94 ms, the median same-leader next-start gap is 21.23 ms and the median near-full boundary ready spacing is 1,079.37 ms. Thirteen nonempty proposals containing 97,075 transaction instances never become finalized slots in the complete stopped logs; all source transactions nevertheless finalize. The log stages do not prove why those proposals were unused. See the [actual short-run resources and timings](../results/optimized-native-agave/profiling/pilot-m-main21-vs-l-main19/README.md) and [release21 validation](../results/optimized-native-agave/validation-release21/early-dedup-and-buffered-signer-store/README.md).

`ParentReady` has no added 500-ms production delay. Sparse or empty work can coalesce for the configured idle interval to preserve a finite Ax allocation. Full ready work bypasses coalescing. At leader boundaries, consensus authorization and availability of the exact native parent remain causal requirements. Repeated parent authorization must preserve an active producer reservation and the durable used-slot fence; the release10 retest exposed a race in that guard, recorded in the [rejected trial](../results/optimized-native-agave/profiling/pilot-f-retuned-rejected/README.md).

Main26 and later submit that append to one bounded journal worker. The caller still waits for the exact durable ACK before releasing the pending transition. During that wait, only previously authorized producer/publication streams are serviced and existing worker jobs may finish; no new receive/admission, QG action, signing authorization, native dispatch or promotion is released from the pending transition. Core encoding and authoritative order remain serial. Main28 separates the journal namespace lock from independent body/intent insertion and preserves synced roots/checksums. See [the exact journal contract](native-journal.md#journal-ack-overlap-in-main26-and-later).

Consecutive received consensus messages can share one synced journal append. Their IDs and actions remain private until that append succeeds, including every finalized reference. A change to another frame class flushes the group before that frame is applied. Standalone evidence remains immediately durable; a typed internal or storage failure stops the batch before completion or signing. This grouping preserves the journal wire and arrival order.

Control and bulk use independent authenticated PQ QUIC connections with ordered streams. Both share bounded per-peer byte/record reservations. A terminal marker is enqueued after its bulk cursor completes; control traffic can pass earlier bulk at the transport. The receiver still requires full authenticated reconstruction and native execution before a candidate can certify. Queue admission is never a certificate.

Release17 gives a ready terminal marker priority over missing-parent requests and routine evidence, and missing-parent requests priority over routine evidence. A full control queue no longer prevents independently budgeted bulk repair. The receiver takes ready bulk after at most eight consecutive control frames, preserving FIFO within each class and the existing exact queue reservations. Regression tests reproduce the former starvation and exercise the new bound over real Falcon/ML-KEM QUIC. These changes improve scheduling; they do not change authenticated bytes, authorize an unavailable parent, or change consensus durability.

Release19 authenticates bounded transaction-gossip batches in the existing worker pool against an exact immutable native root. Workers decode and verify Falcon/AUTH without mutating admission or consensus. The coordinator applies results in original frame order, after the required evidence WAL boundary; a root change reruns both positive and negative authorization through the ordinary ingress path. Exact-wire mempool duplicates retain the cheap dedup path. The 256-frame and 16-KiB transaction limits bound prepared input to 4 MiB.

Unknown recent blockhashes retain their exact acknowledged wires. A bounded, proposal-local parent hash memo filters them before the selection window and full-ready calculation, so they cannot occupy the window ahead of executable traffic. Native durable-nonce first-instruction layouts continue to reach native lifetime/AUTH checks; this does not add post-cutoff AUTH/AdvanceNonce compatibility. Native execution remains authoritative, and `BlockhashNotFound` cannot retire a pending identity. An obsolete producer result cannot prune its rejected IDs. Expiration and durable acknowledgement still require a separate client contract.

The producer stream channel holds one bounded maximum proposal: 64 batch events
and one terminal event, with at most 4,097 frames. Four live candidate streams
and publications, plus the existing native Bank, mempool, repair and peer
transport limits, bound downstream work. Stream ownership follows the existing
producer reservation or exact pending publication; delayed messages from a
retired producer cannot recreate its stream. Capacity waits preserve partial
send cursors and signing state. This fixes the stream-limit failure in the
[rejected release22 sustained attempt](../results/optimized-native-agave/profiling/hour-n-main22-rejected/README.md).
Compaction waits for ordered archive completion, including the interval after
native promotion but before receipt WAL completion.

Release14 preserves local RPC work when the native mempool reaches its count or byte limit. The coordinator holds the exact dequeued transaction and retries it before taking another channel item, while continuing consensus and archive service. The 4,096-item RPC channel supplies backpressure upstream. Stable admission sequences and reverse indexes remove committed aliases and rejected wires from FIFO/gossip indexes without scanning the whole pending set. Queue depth, held-front and capacity/retry counters are exposed separately from mempool depth; an empty mempool alone does not establish drained admission. [Local admission validation](../results/optimized-native-agave/validation-release14/native-admission/README.md) passes; the new saturation and continuous cluster runs require independent acceptance.

Release15 directs canonical root flush, clean, shrink, startup and native dropped-bank maintenance to the original persistent AccountsDB. Certified deltas were already stored there; maintaining the private overlay allowed those original cached roots to accumulate. Private candidate scans and drop callbacks still use their own databases. Native maintenance intervals and the snapshot clean barrier are preserved. A real native regression compares complete state, assets and replay visibility while retaining an executed descendant and a same-slot sibling. With forced maintenance after each of 16 promoted roots, original cached payloads fall from 3,474,576 bytes to 217,161 bytes. This is a local reproduction, not an attribution of all cluster RSS. Status now exposes independently sampled `persisted_accounts_cache` slot, unflushed-root and payload-byte counters; actual maintenance uses the normal 60-second clean interval.

Generator6 shares a 131,072-identity bound between source admission and status routing. Its `soak-validate` command checks actual request budgets, unused outputs, native genesis, active payer policies, credential/address/nonce bindings and SBF/SPL fixtures offline before deployment. Loading credentials uses the existing internal consistency challenge; preflight constructs no transaction and makes no network call or state change. The original transaction retry deadline and exact signed-request handling remain unchanged. Cluster saturation and continuous acceptance must still be established separately from these local checks.

Generator7 selects finalized blockhashes across all configured RPCs using a bounded pool of at most eight workers and a shared two-second deadline. It ranks last-valid block height before context slot, retains the newest selected result, and stops new signing after five seconds without a matching or newer usable refresh. Lower-height replies cannot renew that deadline. Already acknowledged identities remain pending until their exact native receipts arrive or finite drain fails; a null status or advertised expiry height does not permit replacement. The rejected release16 hour exposed the danger of selecting a hash from a lagging node while its acknowledged transactions remained unresolved. Release17's cluster retest must independently establish continuous traffic and complete drain.

Release16 memoizes exact signer-to-policy PDA derivations within each native execution, with at most 4,096 entries. Every signer still contributes its policy account to dependency discovery, including a declared policy write; authorization continues to read the current Bank. The memo contains addresses only and is discarded between executions. It avoids repeated curve-address derivation without caching policy contents or signature acceptance. Migration's final full-custody audits also use a dedicated pool of at most eight readonly workers, preserving manifest order, every-node failures and cross-node equality. [Native validation](../results/optimized-native-agave/validation-release16/native-policy-address-and-migration-audit/README.md) includes 62 Core tests, the actual fresh J genesis, 31 tool tests, strict lint and the optimized build. These checks precede the new cluster performance experiment.

[Accepted release13 short-pilot comparison](../results/optimized-native-agave/profiling/g-short-pilot-comparison.md) shows 94/98 same-leader pairs starting the next producer before prior publication, with a 23.65-ms median ready-to-start gap at 32,768 pending/source. At a handoff, consensus authorization can arrive before native reconstruction; dispatch waits for the maximum of the two readiness times. The measured producer dispatch averages about 21 ms after both prerequisites, while body delivery and native parent availability account for most of the remaining boundary delay. The larger pending window increases observed latency and resource use without raising accepted TPS. [Release12 timings](../results/optimized-native-agave/profiling/pilot-f-fixed/README.md) remain historical evidence. [Phase definitions](native-profiling.md) explain nested timers; [validation](../results/optimized-native-agave/validation-release12/native-pipeline/README.md) distinguishes local tests from cluster acceptance. Finite-epoch rollover, old-intent reclamation and comprehensive hostile candidate-pressure liveness remain design work.
