//! One native Bank, bounded entry feed, and ordered incremental erasure output.
//!
//! A durable begin burns the slot before DATA authentication. Only an exact,
//! durable completed witness authorizes a terminal. No worker owns QG or Ax.
use {
    super::*,
    crate::experimental_pq_metrics::{
        self as metrics, BatchStats, Context as MetricContext, LifecycleOffsets, NativeStats,
    },
};

pub(in crate::experimental_pq) const BATCH_BYTES: usize = 128 * 1024;
const MAX_BATCHES: usize = MAX_STREAM_EVENTS - 1;
pub(in crate::experimental_pq) type Entries = Vec<(Commitment, Arc<MempoolEntry>)>;

pub(in crate::experimental_pq) struct EntryFeed {
    pub production: Production,
    pub parent: Arc<Bank>,
    pub sender: Sender<Entries>,
    pub ids: BTreeSet<Commitment>,
    pub bytes: usize,
}
impl EntryFeed {
    pub fn new(production: Production, parent: Arc<Bank>, sender: Sender<Entries>) -> Self {
        Self {
            production,
            parent,
            sender,
            ids: BTreeSet::new(),
            bytes: 8,
        }
    }
}

struct BatchWork {
    bytes: Vec<u8>,
    transactions: u64,
    completed_at: Instant,
}

enum CodecWork {
    Entries(BatchWork),
    Finish,
}

#[derive(Debug)]
struct CodecDisconnected;
impl std::fmt::Display for CodecDisconnected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PQ entry codec disconnected")
    }
}
impl std::error::Error for CodecDisconnected {}

fn context(job: &ProducerJob, candidate: Commitment, block: Option<Commitment>) -> MetricContext {
    MetricContext {
        slot: job.production.next,
        block,
        candidate: Some(candidate),
        parent: Some(job.production.parent),
        role: "producer",
    }
}

fn seal_batch(
    job: &ProducerJob,
    candidate: Commitment,
    work: BatchWork,
    batches: &mut Vec<agave_pq_crypto::network::LocalSignedBatch>,
    previous: &mut Commitment,
) -> Result<()> {
    ensure!(batches.len() < MAX_BATCHES, "PQ entry erasure batch bound");
    ensure!(!job.stop.load(Ordering::Acquire), "PQ entry codec stopped");
    #[cfg(test)]
    if batches.is_empty()
        && let Some(gate) = &job.entry_first_seal_gate
    {
        gate.entered.send(())?;
        gate.release
            .recv_timeout(Duration::from_secs(10))
            .context("test entry first codec seal barrier")?;
        ensure!(!gate.fail, "injected entry first codec seal failure");
    }
    let batch_at = Instant::now();
    let completed_to_codec_start_us = elapsed_us(work.completed_at);
    let shards = work.bytes.len().div_ceil(2048).max(1) as u16;
    let prepared = job
        .authentication_pool
        .install(|| PreparedBatch::prepare(&work.bytes, shards, shards))?;
    let seal_at = Instant::now();
    ensure!(
        !job.stop.load(Ordering::Acquire),
        "PQ entry codec stopped before signing"
    );
    let batch = prepared.seal_local(
        &job.chain,
        &job.leader,
        BatchContext {
            leader_epoch: job.public.epoch,
            slot: job.production.next,
            candidate,
            parent: job.production.parent,
            batch_index: batches.len() as u32,
            previous: *previous,
        },
    )?;
    let seal_us = elapsed_us(seal_at);
    *previous = batch.commitment();
    let encode_at = Instant::now();
    let frames = batch
        .data_shreds()
        .iter()
        .map(|shred| {
            let mut frame = vec![1];
            frame.extend(shred.encode()?);
            Ok(Arc::new(frame))
        })
        .collect::<Result<Vec<_>>>()?;
    let frame_encode_us = elapsed_us(encode_at);
    let queue_us = send_stream_batch(
        &job.stream_sender,
        &job.stop,
        StreamBatch {
            slot: job.production.next,
            candidate,
            frames,
        },
    )?;
    metrics::stream_batch(
        context(job, candidate, None),
        BatchStats {
            index: batches.len() as u64,
            transactions: work.transactions,
            payload_bytes: work.bytes.len() as u64,
            total_us: Some(elapsed_us(batch_at)),
            completed_to_codec_start_us: Some(completed_to_codec_start_us),
            // A native chunk can merge with other chunks. Its actual whole-candidate
            // timers remain below; these batches make no isolated native CPU claim.
            native_execute_us: None,
            bridge_us: None,
            seal_us: Some(seal_us),
            frame_encode_us: Some(frame_encode_us),
            stream_queue_wait_us: Some(queue_us),
        },
    );
    batches.push(batch);
    Ok(())
}

/// Entries are offered at most once to this bounded job. Rejected/deferred
/// entries consume feed credits conservatively, and are never removed here.
pub(in crate::experimental_pq) fn execute(mut job: ProducerJob) -> Result<ProducerOutput> {
    let started = Instant::now();
    let production = job.production;
    let receiver = job
        .entry_receiver
        .take()
        .context("PQ entry stream feed absent")?;
    ensure!(
        job.entries.is_empty() && job.prepared.is_none() && job.fixed_payload.is_none(),
        "PQ entry stream cannot reuse a whole prepared/fixed proposal"
    );
    let candidate = hash_commitment(
        b"agave-pq-entry-stream-v2",
        &[
            &job.chain,
            &job.public.epoch.to_le_bytes(),
            &production.next.to_le_bytes(),
            &production.parent,
        ],
    );
    ensure!(
        !job.stop.load(Ordering::Acquire),
        "PQ entry stream stopped before claim"
    );
    #[cfg(test)]
    if let Some(gate) = &job.intent_gate {
        gate.entered.send(())?;
        gate.release
            .recv_timeout(Duration::from_secs(10))
            .context("test entry begin barrier")?;
        ensure!(!gate.fail, "injected entry begin failure");
    }
    let begin_at = Instant::now();
    job.blockstore.begin_experimental_pq_entry_stream(
        &solana_ledger::blockstore::ExperimentalPqEntryStreamBegin {
            chain: job.chain,
            epoch: job.public.epoch,
            slot: production.next,
            parent: production.parent,
            candidate,
        },
    )?;
    let begin_us = elapsed_us(begin_at);
    metrics::lifecycle(
        context(&job, candidate, None),
        "producer_started",
        LifecycleOffsets::default(),
    );
    let private_at = Instant::now();
    let bank = Arc::new(Bank::new_isolated_pq_child(
        job.parent.clone(),
        job.slot_leader,
        production.next,
    )?);
    let private_child_us = elapsed_us(private_at);
    let (batch_sender, batch_receiver) = bounded::<CodecWork>(2);
    let (credit_sender, credit_receiver) = bounded::<bool>(1);
    // The codec owns the coalescing buffer and its timer independently of native
    // execution. A credit ACK reserves room for the next entire completed chunk;
    // it is sent before sealing so the same Bank can execute concurrently.
    thread::scope(|scope| -> Result<ProducerOutput> {
        let codec_job = &job;
        let codec = scope.spawn(move || -> Result<_> {
            let job = codec_job;
            let mut batches = Vec::new();
            let mut previous = [0; 48];
            let mut pending: Option<BatchWork> = None;
            let coalesce = Duration::from_millis(job.public.entry_batch_coalesce_ms);
            loop {
                ensure!(!job.stop.load(Ordering::Acquire), "PQ entry codec stopped");
                if pending
                    .as_ref()
                    .is_some_and(|work| work.completed_at.elapsed() >= coalesce)
                {
                    seal_batch(
                        job,
                        candidate,
                        pending.take().unwrap(),
                        &mut batches,
                        &mut previous,
                    )?;
                    continue;
                }
                let wait = pending.as_ref().map_or(Duration::from_millis(10), |work| {
                    coalesce
                        .saturating_sub(work.completed_at.elapsed())
                        .min(Duration::from_millis(10))
                });
                match batch_receiver.recv_timeout(wait) {
                    Ok(CodecWork::Entries(work)) => {
                        ensure!(
                            !work.bytes.is_empty() && work.bytes.len() <= BATCH_BYTES,
                            "PQ completed entry chunk bound"
                        );
                        // Deadline takes precedence over a busy input channel. Do
                        // not keep extending an old pending prefix with new work.
                        let flush_before = if pending.as_ref().is_some_and(|held| {
                            held.completed_at.elapsed() >= coalesce
                                || held
                                    .bytes
                                    .len()
                                    .checked_add(work.bytes.len())
                                    .is_none_or(|size| size > BATCH_BYTES)
                        }) {
                            pending.take()
                        } else {
                            None
                        };
                        if let Some(held) = &mut pending {
                            held.bytes.extend_from_slice(&work.bytes);
                            held.transactions = held
                                .transactions
                                .checked_add(work.transactions)
                                .context("PQ batch transaction count overflow")?;
                        } else {
                            ensure!(
                                batches.len() < MAX_BATCHES,
                                "PQ completed chunk lacks reserved batch credit"
                            );
                            pending = Some(work);
                        }
                        // Both detached old work and the accepted pending chunk
                        // own a credit before ACK. Reserve a worst-case separate
                        // batch for the next chunk without waiting for old sealing.
                        let reserved = batches
                            .len()
                            .checked_add(usize::from(flush_before.is_some()))
                            .context("PQ codec detached credit overflow")?
                            .checked_add(1)
                            .context("PQ codec credit overflow")?;
                        ensure!(reserved <= MAX_BATCHES, "PQ codec reserved batch bound");
                        let more = reserved < MAX_BATCHES;
                        loop {
                            ensure!(
                                !job.stop.load(Ordering::Acquire),
                                "PQ entry codec stopped while acknowledging"
                            );
                            match credit_sender.send_timeout(more, Duration::from_millis(10)) {
                                Ok(()) => break,
                                Err(SendTimeoutError::Timeout(_)) => (),
                                Err(SendTimeoutError::Disconnected(_)) => {
                                    bail!("PQ native entry acknowledgement receiver stopped")
                                }
                            }
                        }
                        if let Some(work) = flush_before {
                            seal_batch(job, candidate, work, &mut batches, &mut previous)?;
                        }
                        if pending.as_ref().is_some_and(|held| {
                            held.bytes.len() >= BATCH_BYTES
                                || held.completed_at.elapsed() >= coalesce
                        }) {
                            seal_batch(
                                job,
                                candidate,
                                pending.take().unwrap(),
                                &mut batches,
                                &mut previous,
                            )?;
                        }
                    }
                    Ok(CodecWork::Finish) => {
                        if let Some(work) = pending.take() {
                            seal_batch(job, candidate, work, &mut batches, &mut previous)?;
                        }
                        return Ok(batches);
                    }
                    Err(RecvTimeoutError::Timeout) => (),
                    Err(RecvTimeoutError::Disconnected) => {
                        bail!("PQ native entry stream disconnected before completion")
                    }
                }
            }
        });
        let native = (|| -> Result<_> {
            let deadline = started + Duration::from_millis(job.public.entry_block_time_ms);
            let maximum = job
                .public
                .proposal_max_transactions
                .unwrap_or(job.public.max_transactions);
            let target = job
                .public
                .proposal_target_block_bytes
                .unwrap_or(job.public.target_block_bytes);
            let mut payload = b"AGVPQTX2".to_vec();
            let mut total_native = 0u64;
            let mut total_bridge = 0u64;
            let mut selected_ids = BTreeSet::new();
            let mut rejected = Vec::new();
            let mut archive = Vec::new();
            let send = |mut work| -> Result<()> {
                loop {
                    ensure!(
                        !job.stop.load(Ordering::Acquire),
                        "PQ entry stream stopped while queueing"
                    );
                    match batch_sender.send_timeout(work, Duration::from_millis(10)) {
                        Ok(()) => return Ok(()),
                        Err(SendTimeoutError::Timeout(returned)) => work = returned,
                        Err(SendTimeoutError::Disconnected(_)) => {
                            return Err(CodecDisconnected.into());
                        }
                    }
                }
            };
            let accept_chunk = |work| -> Result<bool> {
                send(CodecWork::Entries(work))?;
                loop {
                    ensure!(
                        !job.stop.load(Ordering::Acquire),
                        "PQ entry stream stopped while waiting for codec credit"
                    );
                    match credit_receiver.recv_timeout(Duration::from_millis(10)) {
                        Ok(more) => return Ok(more),
                        Err(RecvTimeoutError::Timeout) => (),
                        Err(RecvTimeoutError::Disconnected) => return Err(CodecDisconnected.into()),
                    }
                }
            };
            'block: loop {
                ensure!(
                    !job.stop.load(Ordering::Acquire),
                    "PQ entry execution stopped"
                );
                if Instant::now() >= deadline || archive.len() >= maximum || payload.len() >= target
                {
                    break;
                }
                let entries = match receiver.recv_timeout(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10)),
                ) {
                    Ok(entries) => entries,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
                };
                let mut entries = entries.into_iter().peekable();
                while entries.peek().is_some() {
                    // The first complete chunk carries the one stream header;
                    // its eight bytes are inside this same 128KiB bound.
                    let header_bytes = if archive.is_empty() { 8 } else { 0 };
                    let mut chunk = if archive.is_empty() {
                        b"AGVPQTX2".to_vec()
                    } else {
                        Vec::new()
                    };
                    let mut candidates = Vec::new();
                    let mut reserved = header_bytes;
                    while let Some((_, entry)) = entries.peek() {
                        let size = 4 + entry.len();
                        if candidates.len() + archive.len() >= maximum
                            || payload.len() + reserved - header_bytes + size > target
                            || reserved + size > BATCH_BYTES
                        {
                            break;
                        }
                        let (id, entry) = entries.next().unwrap();
                        let rooted = entry.processed(&job.rooted)?;
                        if entry.processed(&bank)? {
                            if rooted {
                                rejected.push(id);
                            }
                            continue;
                        }
                        reserved += size;
                        candidates.push((id, entry, rooted));
                    }
                    if candidates.is_empty() {
                        if entries.peek().is_none() {
                            break;
                        }
                        break 'block;
                    }
                    let transactions = candidates
                        .iter()
                        .map(|(_, entry, _)| entry.transaction.clone())
                        .collect::<Vec<_>>();
                    #[cfg(test)]
                    if let Some(gate) = &job.entry_chunk_gate {
                        gate.entered.send(())?;
                        gate.release
                            .recv_timeout(Duration::from_secs(10))
                            .context("test entry native chunk barrier")?;
                        ensure!(!gate.fail, "injected entry native chunk failure");
                    }
                    let executed = job
                        .executor
                        .execute(&bank, &transactions)
                        .context("abort entire PQ entry stream after native execution failure")?;
                    let completed_at = Instant::now();
                    let bank_full = executed.stopped_at.is_some();
                    total_native = total_native.saturating_add(executed.timings.native_us);
                    total_bridge = total_bridge.saturating_add(executed.timings.bridge_us);
                    let mut count = 0u64;
                    for ((id, entry, rooted), record) in
                        candidates.into_iter().zip(executed.records)
                    {
                        match record {
                            Ok(record) => {
                                put_bytes(&mut chunk, &entry.raw)?;
                                put_bytes(&mut payload, &entry.raw)?;
                                count += 1;
                                selected_ids.insert(id);
                                archive.push(record);
                            }
                            Err(TransactionError::AlreadyProcessed) if !rooted => (),
                            Err(TransactionError::BlockhashNotFound) => (),
                            Err(_) => rejected.push(id),
                        }
                    }
                    if count > 0
                        && !accept_chunk(BatchWork {
                            bytes: chunk,
                            transactions: count,
                            completed_at,
                        })?
                    {
                        break 'block;
                    }
                    if bank_full || Instant::now() >= deadline {
                        break 'block;
                    }
                }
            }
            ensure!(
                !job.stop.load(Ordering::Acquire),
                "PQ entry stream stopped before close"
            );
            if archive.is_empty() {
                // An empty candidate still has one exact framed payload. Header
                // alone is never an early timer-triggered DATA batch.
                accept_chunk(BatchWork {
                    bytes: payload.clone(),
                    transactions: 0,
                    completed_at: Instant::now(),
                })?;
            }
            let freeze_at = Instant::now();
            complete_bank(&bank, &job.chain, &production.parent, &payload);
            let freeze_us = elapsed_us(freeze_at);
            let executed =
                ExecutedCandidate::new(job.chain, production.parent, &job.parent, &bank, &payload)?;
            bank.detach_isolated_pq_parent()?;
            send(CodecWork::Finish)?;
            Ok((
                payload,
                archive,
                selected_ids,
                rejected,
                executed,
                freeze_us,
                total_native,
                total_bridge,
            ))
        })();
        drop(batch_sender);
        // The native failure remains primary if a disconnected codec reports a
        // secondary shutdown error. Successful native work still requires codec.
        let batches = codec.join().map_err(|_| anyhow!("PQ entry codec panicked"));
        let (native, batches) = match (native, batches) {
            (Err(native), Ok(Err(codec)))
                if native.downcast_ref::<CodecDisconnected>().is_some() =>
            {
                return Err(codec.context(format!("PQ native stream also stopped: {native:#}")));
            }
            (Err(native), Ok(Err(codec))) => {
                warn!("PQ entry codec secondary failure after native error: {codec:#}");
                return Err(native);
            }
            (Err(native), _) => return Err(native),
            (Ok(native), batches) => (native, batches??),
        };
        let (payload, archive, selected_ids, rejected, executed, freeze_us, native_us, bridge_us) =
            native;
        ensure!(
            !job.stop.load(Ordering::Acquire),
            "PQ entry stream stopped before terminal signing"
        );
        let verified =
            FinalMarker::build_local_verified(&job.chain, &job.leader, batches, payload)?;
        let marker = verified.marker().clone();
        let witness = BlockWitness {
            marker: marker.clone(),
            shreds: verified.shreds().to_vec(),
        };
        let complete_at = Instant::now();
        ensure!(
            !job.stop.load(Ordering::Acquire),
            "PQ entry stream stopped before completion sync"
        );
        job.blockstore.complete_experimental_pq_entry_stream(
            production.next,
            candidate,
            marker.block_commitment,
            &witness.encode()?,
        )?;
        let complete_us = elapsed_us(complete_at);
        // The exact batch boundaries and randomized signatures are now durable.
        // Recovery can retransmit them verbatim, never sign a replacement prefix.
        let mut terminal = vec![2];
        terminal.extend(marker.encode());
        send_stream_batch(
            &job.stream_sender,
            &job.stop,
            StreamBatch {
                slot: production.next,
                candidate,
                frames: vec![Arc::new(terminal)],
            },
        )?;
        info!(
            "PQ pipeline stage=terminal_stream_enqueued slot={} payload_candidate={} \
             block_commitment={}",
            production.next,
            encode_hex(&candidate),
            encode_hex(&marker.block_commitment)
        );
        info!(
            "PQ pipeline stage=entry_producer_ready slot={} transactions={} bytes={} batches={} \
             begin_wal_us={} complete_wal_us={} total_us={}",
            production.next,
            archive.len(),
            verified.payload().len(),
            marker.terminal_batch + 1,
            begin_us,
            complete_us,
            elapsed_us(started)
        );
        metrics::native_complete(
            context(&job, candidate, Some(marker.block_commitment)),
            NativeStats {
                transactions: archive.len() as u64,
                payload_bytes: verified.payload().len() as u64,
                total_us: elapsed_us(started),
                private_child_us,
                native_execute_us: native_us,
                bridge_us,
                freeze_us,
            },
        );
        Ok(ProducerOutput {
            production,
            bank,
            executed,
            archive: Arc::new(archive),
            verified,
            witness,
            rejected,
            selected_ids,
            body_already_durable: true,
        })
    })
}
