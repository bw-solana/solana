//! Incremental native execution of authenticated PQ entry batches.
//!
//! Each open stream owns one private Bank. Only contiguous RS/Falcon-verified
//! prefixes enter it. A terminal capability must bind every executed byte
//! before freeze, observation, voting or promotion can use that Bank.
use {
    super::*,
    crate::experimental_pq_metrics as telemetry,
    agave_pq_crypto::network::{BatchContext, VerifiedBatchPrefix},
    pipeline::PrivateNativeParent,
};

type Index = (u64, Commitment);
const MAX_OPEN: usize = pipeline::MAX_PENDING_NATIVE_CANDIDATES;

struct JobContext {
    chain: [u8; 32],
    epoch: u64,
    parent: Arc<Bank>,
    leader: FalconPublicKey,
    slot_leader: SlotLeader,
    executor: Arc<PqExecutor>,
    stop: Arc<AtomicBool>,
    max_bytes: usize,
    max_transactions: usize,
}

struct OpenNative {
    context: BatchContext,
    binding: JobContext,
    bank: Arc<Bank>,
    payload: Vec<u8>,
    records: Vec<ExperimentalPqTransaction>,
    next_batch: u32,
    previous: Commitment,
    started: Instant,
    private_child_us: u64,
    native_us: u64,
    bridge_us: u64,
}

#[derive(Debug)]
struct InvalidPrefix(&'static str);
impl std::fmt::Display for InvalidPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for InvalidPrefix {}

impl OpenNative {
    fn new(context: BatchContext, binding: JobContext) -> Result<Self> {
        if context.leader_epoch != binding.epoch
            || context.batch_index != 0
            || context.previous != [0; 48]
            || binding.parent.slot() >= context.slot
        {
            return Err(InvalidPrefix("PQ initial native prefix context differs").into());
        }
        ensure!(
            binding.parent.is_frozen(),
            "PQ prefix parent must be frozen"
        );
        let started = Instant::now();
        let bank = Arc::new(Bank::new_isolated_pq_child(
            binding.parent.clone(),
            binding.slot_leader,
            context.slot,
        )?);
        let private_child_us = elapsed_us(started);
        Ok(Self {
            context,
            binding,
            bank,
            payload: Vec::new(),
            records: Vec::new(),
            next_batch: 0,
            previous: [0; 48],
            started,
            private_child_us,
            native_us: 0,
            bridge_us: 0,
        })
    }

    fn apply(&mut self, prefixes: Vec<VerifiedBatchPrefix>) -> Result<()> {
        for prefix in prefixes {
            ensure!(
                !self.binding.stop.load(Ordering::Acquire),
                "PQ prefix replay stopped"
            );
            let (metadata, bytes, offset) =
                prefix.into_parts(&self.binding.chain, &self.binding.leader)?;
            let c = &metadata.context;
            if c.leader_epoch != self.binding.epoch
                || c.slot != self.context.slot
                || c.candidate != self.context.candidate
                || c.parent != self.context.parent
                || c.batch_index != self.next_batch
                || c.previous != self.previous
                || offset != self.payload.len() as u64
                || self.payload.len().saturating_add(bytes.len()) > self.binding.max_bytes
            {
                return Err(InvalidPrefix("PQ native prefix context/extent differs").into());
            }
            let transactions =
                decode_entry_batch(&bytes, self.next_batch == 0, self.binding.max_transactions)
                    .map_err(|_| InvalidPrefix("PQ malformed entry batch"))?;
            if self.records.len().saturating_add(transactions.len()) > self.binding.max_transactions
            {
                return Err(InvalidPrefix("PQ entry stream transaction bound").into());
            }
            let started = Instant::now();
            let execution = self.binding.executor.execute(&self.bank, &transactions)?;
            if execution.stopped_at.is_some() || execution.records.len() != transactions.len() {
                return Err(InvalidPrefix("PQ incremental native cost budget exceeded").into());
            }
            let records = execution
                .records
                .into_iter()
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| InvalidPrefix("PQ incremental noncommitted transaction"))?;
            self.native_us = self.native_us.saturating_add(execution.timings.native_us);
            self.bridge_us = self.bridge_us.saturating_add(execution.timings.bridge_us);
            self.records.extend(records);
            self.payload.extend_from_slice(&bytes);
            self.previous = metadata.commitment();
            self.next_batch += 1;
            info!(
                "PQ pipeline stage=entry_prefix_executed slot={} payload_candidate={} \
                 batch_index={} transactions={} native_execute_us={} bridge_us={} total_us={} \
                 before_terminal=true",
                c.slot,
                encode_hex(&c.candidate),
                c.batch_index,
                transactions.len(),
                execution.timings.native_us,
                execution.timings.bridge_us,
                elapsed_us(started)
            );
            telemetry::stream_batch(
                metric_context(c, None),
                telemetry::BatchStats {
                    index: u64::from(c.batch_index),
                    transactions: transactions.len() as u64,
                    payload_bytes: bytes.len() as u64,
                    total_us: Some(elapsed_us(started)),
                    native_execute_us: Some(execution.timings.native_us),
                    bridge_us: Some(execution.timings.bridge_us),
                    ..telemetry::BatchStats::default()
                },
            );
        }
        Ok(())
    }

    fn finish(
        self,
        witness: BlockWitness,
        candidate: VerifiedCandidate,
    ) -> Result<pipeline::CandidateOutput> {
        let marker = candidate.marker();
        if !candidate.is_bound_to(&self.binding.chain, &self.binding.leader)
            || marker.leader_epoch != self.binding.epoch
            || marker.slot != self.context.slot
            || marker.parent != self.context.parent
            || marker.candidate != self.context.candidate
            || marker.terminal_batch.checked_add(1) != Some(self.next_batch)
            || marker.terminal_commitment != self.previous
            || candidate.payload() != self.payload
            || witness.marker.encode() != marker.encode()
            || witness.shreds.len() != candidate.shreds().len()
            || !witness
                .shreds
                .iter()
                .zip(candidate.shreds())
                .all(|(raw, verified)| {
                    raw.metadata == verified.metadata
                        && raw.signature == verified.signature
                        && raw.index == verified.index
                        && raw.is_parity == verified.is_parity
                        && raw.payload == verified.payload
                        && raw.proof == verified.proof
                })
        {
            return Err(InvalidPrefix("PQ terminal differs from executed entry prefixes").into());
        }
        ensure!(
            !self.binding.stop.load(Ordering::Acquire),
            "PQ prefix replay stopped"
        );
        let freeze_started = Instant::now();
        complete_bank(
            &self.bank,
            &self.binding.chain,
            &self.context.parent,
            &self.payload,
        );
        let freeze_us = elapsed_us(freeze_started);
        let executed = ExecutedCandidate::new(
            self.binding.chain,
            self.context.parent,
            &self.binding.parent,
            &self.bank,
            &self.payload,
        )?;
        let state = bank_state(&self.bank);
        self.bank.detach_isolated_pq_parent()?;
        let bytes = witness.encode()?;
        let context = metric_context(&self.context, Some(marker.block_commitment));
        telemetry::native_complete(
            context,
            telemetry::NativeStats {
                transactions: self.records.len() as u64,
                payload_bytes: self.payload.len() as u64,
                total_us: elapsed_us(self.started),
                private_child_us: self.private_child_us,
                native_execute_us: self.native_us,
                bridge_us: self.bridge_us,
                freeze_us,
            },
        );
        telemetry::lifecycle(
            context,
            "native_candidate_complete",
            telemetry::LifecycleOffsets::default(),
        );
        info!(
            "PQ pipeline stage=entry_candidate_complete slot={} block_commitment={} \
             payload_candidate={} transactions={} batches={} native_execute_us={} bridge_us={} \
             freeze_us={} total_us={} duplicate_execution_count=0",
            self.context.slot,
            encode_hex(&marker.block_commitment),
            encode_hex(&self.context.candidate),
            self.records.len(),
            self.next_batch,
            self.native_us,
            self.bridge_us,
            freeze_us,
            elapsed_us(self.started)
        );
        Ok(pipeline::CandidateOutput {
            witness,
            candidate,
            bank: self.bank,
            parent: self.binding.parent,
            state,
            executed,
            archive: Arc::new(self.records),
            started: self.started,
            block_wal_us: 0,
            encoded_witness: Some(bytes),
            body_durable: false,
        })
    }
}

fn metric_context(c: &BatchContext, block: Option<Commitment>) -> telemetry::Context {
    telemetry::Context {
        slot: c.slot,
        block,
        candidate: Some(c.candidate),
        parent: Some(c.parent),
        role: "receiver",
    }
}

struct PrefixJob {
    index: Index,
    context: BatchContext,
    binding: Option<JobContext>,
    state: Option<OpenNative>,
    prefixes: Vec<VerifiedBatchPrefix>,
    terminal: Option<(BlockWitness, VerifiedCandidate)>,
}
enum PrefixOutput {
    Progress(Index, Box<OpenNative>),
    Complete(Index, Box<pipeline::CandidateOutput>),
    Rejected {
        index: Index,
        terminal_hash: Option<Commitment>,
        reason: String,
    },
}
impl PrefixJob {
    fn execute(self) -> Result<PrefixOutput> {
        let index = self.index;
        // terminal is moved into the worker below, so PendingStream cannot be
        // consulted later to release the matching execution reservation.
        let terminal_hash = self
            .terminal
            .as_ref()
            .map(|(w, _)| w.marker.block_commitment);
        let result = (|| {
            let mut state = match self.state {
                Some(s) => s,
                None => OpenNative::new(
                    self.context,
                    self.binding.context("PQ missing prefix context")?,
                )?,
            };
            state.apply(self.prefixes)?;
            match self.terminal {
                Some((w, c)) => state
                    .finish(w, c)
                    .map(|o| PrefixOutput::Complete(index, Box::new(o))),
                None => Ok(PrefixOutput::Progress(index, Box::new(state))),
            }
        })();
        match result {
            Err(e)
                if e.downcast_ref::<InvalidPrefix>().is_some()
                    || e.downcast_ref::<NetworkError>().is_some() =>
            {
                Ok(PrefixOutput::Rejected {
                    index,
                    terminal_hash,
                    reason: e.to_string(),
                })
            }
            other => other,
        }
    }
}

struct PendingStream {
    context: BatchContext,
    prefixes: VecDeque<VerifiedBatchPrefix>,
    state: Option<OpenNative>,
    terminal: Option<(BlockWitness, VerifiedCandidate)>,
    // Retained while the terminal capability is owned by the worker.
    terminal_hash: Option<Commitment>,
    allocated: bool,
    bytes: usize,
}
pub(super) struct EntryReceiver {
    worker: pipeline::Worker<PrefixJob, PrefixOutput>,
    streams: BTreeMap<Index, PendingStream>,
    busy: Option<Index>,
    completed: Option<(Index, pipeline::CandidateOutput)>,
    pub evictions: u64,
    retired_stale: u64,
}
impl EntryReceiver {
    fn new() -> Result<Self> {
        Ok(Self {
            worker: pipeline::Worker::new("agavePqPrefix", PrefixJob::execute)?,
            streams: BTreeMap::new(),
            busy: None,
            completed: None,
            evictions: 0,
            retired_stale: 0,
        })
    }
    pub fn contains(&self, index: Index) -> bool {
        self.streams.contains_key(&index)
    }
    pub(super) fn pending_terminal_markers(&self) -> impl Iterator<Item = &FinalMarker> {
        self.streams
            .values()
            .filter_map(|stream| stream.terminal.as_ref().map(|(witness, _)| &witness.marker))
    }

    pub(super) fn holds_authenticated_terminal(&self, hash: Commitment) -> bool {
        self.streams
            .values()
            .any(|stream| stream.terminal_hash == Some(hash))
    }

    pub(super) fn diagnostics(&self) -> serde_json::Value {
        json!({
            "open_streams": self.streams.len(),
            "reserved_banks": self.reserved_banks(),
            "worker_busy": self.worker.busy,
            "held_completed_banks": usize::from(self.completed.is_some()),
            "evictions": self.evictions,
            "retired_stale": self.retired_stale,
            "authenticated_terminals": self.streams.iter().filter_map(|(index, stream)| {
                stream.terminal_hash.map(|hash| json!({
                    "slot": index.0,
                    "payload_candidate": encode_hex(&index.1),
                    "parent_commitment": encode_hex(&stream.context.parent),
                    "block_commitment": encode_hex(&hash),
                    "allocated": stream.allocated,
                    "busy": self.busy == Some(*index),
                    "queued_prefixes": stream.prefixes.len(),
                    "pending_terminal": stream.terminal.is_some(),
                }))
            }).collect::<Vec<_>>()
        })
    }
    // Once a closing terminal moves into the busy worker, its Bank can also
    // be counted by pipeline.executing. That temporary double reservation is
    // conservative and ends when the bounded worker result is consumed.
    pub fn reserved_banks(&self) -> usize {
        self.streams
            .values()
            .filter(|s| s.allocated && s.terminal.is_none())
            .count()
    }

    fn queue(&mut self, prefix: VerifiedBatchPrefix) -> Result<()> {
        let c = prefix.context().clone();
        let index = (c.slot, c.candidate);
        if !self.streams.contains_key(&index) {
            if c.batch_index != 0 {
                return Ok(());
            }
            if self.streams.len() >= MAX_OPEN {
                let old = self.streams.iter().find_map(|(i, s)| {
                    (Some(*i) != self.busy
                        && Some(*i) != self.completed.as_ref().map(|(i, _)| *i)
                        && s.terminal.is_none())
                    .then_some(*i)
                });
                if let Some(old) = old {
                    self.streams.remove(&old);
                    self.evictions += 1;
                } else {
                    return Ok(());
                }
            }
            self.streams.insert(
                index,
                PendingStream {
                    context: c,
                    prefixes: VecDeque::new(),
                    state: None,
                    terminal: None,
                    terminal_hash: None,
                    allocated: false,
                    bytes: 0,
                },
            );
        }
        let stream = self.streams.get_mut(&index).unwrap();
        let next = stream
            .bytes
            .checked_add(prefix.payload().len())
            .context("PQ prefix byte overflow")?;
        if next > MAX_BLOCK_BYTES {
            return Err(InvalidPrefix("PQ pending entry prefix bound").into());
        }
        stream.bytes = next;
        stream.prefixes.push_back(prefix);
        Ok(())
    }
}

impl PqNode {
    pub(super) fn entry_receiver_reserved(&self) -> usize {
        self.entry_receiver
            .as_ref()
            .map_or(0, EntryReceiver::reserved_banks)
    }

    pub(super) fn record_first_entry_shred(&mut self, index: Index, parent: Commitment) {
        if self.candidate_timings.contains_key(&index)
            || self.candidate_timings.len() < MAX_BUFFERED_CANDIDATES
        {
            let first = &mut self.candidate_timings.entry(index).or_default().first_shred;
            if first.is_none() {
                *first = Some(Instant::now());
                self.record_slot_lifecycle(
                    telemetry::Context {
                        slot: index.0,
                        block: None,
                        candidate: Some(index.1),
                        parent: Some(parent),
                        role: "receiver",
                    },
                    "first_shred",
                );
            }
        }
    }

    pub(super) fn receive_entry_prefixes(&mut self, index: Index) -> Result<()> {
        if !self.public.entry_streaming || self.pipeline.is_none() {
            return Ok(());
        }
        if self.entry_receiver.is_none() {
            self.entry_receiver = Some(EntryReceiver::new()?);
        }
        loop {
            let started = Instant::now();
            let prefixes = match self.assemblers.get_mut(&index) {
                Some(a) => self
                    .authentication_pool
                    .install(|| a.take_verified_prefix()),
                None => break,
            };
            self.record_crypto_timing(index, 0, elapsed_us(started));
            let prefixes = prefixes?;
            if prefixes.is_empty() {
                break;
            }
            for prefix in prefixes {
                let c = prefix.context();
                let expected = hash_commitment(
                    b"agave-pq-entry-stream-v2",
                    &[
                        &self.chain,
                        &self.public.epoch.to_le_bytes(),
                        &c.slot.to_le_bytes(),
                        &c.parent,
                    ],
                );
                if c.candidate == expected {
                    self.entry_receiver.as_mut().unwrap().queue(prefix)?;
                }
            }
        }
        self.poll_entry_receiver()
    }

    pub(super) fn finish_entry_candidate(
        &mut self,
        witness: BlockWitness,
        candidate: VerifiedCandidate,
    ) -> Result<()> {
        let index = (witness.marker.slot, witness.marker.candidate);
        let hash = witness.marker.block_commitment;
        let stream = self
            .entry_receiver
            .as_mut()
            .unwrap()
            .streams
            .get_mut(&index)
            .context("PQ missing open prefix stream")?;
        if stream.bytes != candidate.payload().len() {
            return Err(InvalidPrefix("PQ incomplete prefix extent at terminal").into());
        }
        let marker = candidate.marker();
        if stream.context.leader_epoch != marker.leader_epoch
            || stream.context.slot != marker.slot
            || stream.context.candidate != marker.candidate
            || stream.context.parent != marker.parent
            || witness.marker.encode() != marker.encode()
        {
            return Err(InvalidPrefix("PQ entry terminal context differs").into());
        }
        ensure!(
            stream.terminal_hash.is_none(),
            "PQ duplicate pending entry terminal"
        );
        stream.terminal_hash = Some(hash);
        stream.terminal = Some((witness, candidate));
        self.pipeline
            .as_mut()
            .unwrap()
            .executing
            .insert(hash, index);
        self.completed_candidates.insert(index);
        self.poll_entry_receiver()
    }

    pub(super) fn poll_entry_receiver(&mut self) -> Result<()> {
        let Some(mut receiver) = self.entry_receiver.take() else {
            return Ok(());
        };
        // Always restore owned state, including on a fatal worker failure.
        let result = (|| -> Result<()> {
            if let Some(output) = receiver.worker.poll()? {
                receiver.busy = None;
                match output {
                    PrefixOutput::Progress(index, state) => {
                        if let Some(stream) = receiver.streams.get_mut(&index) {
                            stream.state = Some(*state);
                        }
                    }
                    PrefixOutput::Complete(index, output) => {
                        ensure!(
                            receiver.completed.is_none(),
                            "PQ prefix completed output already held"
                        );
                        receiver.completed = Some((index, *output));
                    }
                    PrefixOutput::Rejected {
                        index,
                        terminal_hash,
                        reason,
                    } => {
                        let queued_hash = receiver
                            .streams
                            .remove(&index)
                            .and_then(|s| s.terminal.map(|(w, _)| w.marker.block_commitment));
                        for hash in terminal_hash.into_iter().chain(queued_hash) {
                            let executing = &mut self.pipeline.as_mut().unwrap().executing;
                            if executing.get(&hash) == Some(&index) {
                                executing.remove(&hash);
                            }
                        }
                        self.completed_candidates.remove(&index);
                        self.reject_packet("entry_prefix", &anyhow!(reason.clone()));
                        warn!(
                            "PQ rejected incremental entry stream slot={} reason={}",
                            index.0, reason
                        );
                    }
                }
            }
            // A busy worker owns its Bank/capability until its result is
            // consumed. Idle stale streams can be retired immediately; keeping
            // their terminal forever would retain reservations whose parent
            // was legitimately removed by root compaction.
            let certified = *self.machine.finalized_chain().last().unwrap();
            let stale = receiver
                .streams
                .iter()
                .filter_map(|(index, stream)| {
                    (receiver.busy != Some(*index)
                        && receiver.completed.as_ref().map(|(index, _)| *index) != Some(*index)
                        && self.obsolete_local_ancestry(index.0, stream.context.parent, certified))
                    .then_some(*index)
                })
                .collect::<Vec<_>>();
            for index in stale {
                let stream = receiver.streams.remove(&index).unwrap();
                if let Some(hash) = stream.terminal_hash {
                    let executing = &mut self.pipeline.as_mut().unwrap().executing;
                    if executing.get(&hash) == Some(&index) {
                        executing.remove(&hash);
                    }
                }
                self.completed_candidates.remove(&index);
                self.candidate_timings.remove(&index);
                self.assemblers.remove(&index);
                self.markers.remove(&index);
                receiver.retired_stale += 1;
            }
            // One result slot is retained while body/publication queues are
            // full. Its stream remains allocated and non-evictable, so the
            // frozen Bank stays within the shared reservation bound.
            if let Some((index, output)) = receiver.completed.take() {
                if let Some(output) = self.accept_entry_output(output)? {
                    receiver.completed = Some((index, output));
                    return Ok(());
                }
                receiver.streams.remove(&index);
            }
            if receiver.worker.busy {
                return Ok(());
            }
            let keys = receiver
                .streams
                .iter()
                .filter_map(|(i, s)| (!s.prefixes.is_empty() || s.terminal.is_some()).then_some(*i))
                .collect::<Vec<_>>();
            for index in keys {
                let stream = &receiver.streams[&index];
                let parent_hash = stream.context.parent;
                let runtime = self.runtime.lock().unwrap();
                let parent = runtime
                    .banks
                    .get(&parent_hash)
                    .cloned()
                    .or_else(|| {
                        self.pipeline
                            .as_ref()
                            .unwrap()
                            .private_parents
                            .get(&parent_hash)
                            .map(|p| p.bank.clone())
                    })
                    .or_else(|| {
                        self.pipeline
                            .as_ref()
                            .unwrap()
                            .private_producer_parent
                            .as_ref()
                            .filter(|p| p.block.hash == parent_hash)
                            .map(|p| p.bank.clone())
                    });
                let Some(parent) = parent else {
                    continue;
                };
                if !stream.allocated {
                    let pipeline = self.pipeline.as_ref().unwrap();
                    if runtime.banks.len()
                        + pipeline.candidate_bank_reservations(&runtime.banks)
                        + pipeline.unsigned_bank_reservation()
                        + usize::from(pipeline.producer.busy)
                        + receiver.reserved_banks()
                        >= self.native_bank_capacity()
                    {
                        continue;
                    }
                }
                let leader_id =
                    self.machine.config().leaders[(index.0 - self.public.first_slot) as usize];
                let binding = (!stream.allocated).then(|| JobContext {
                    chain: self.chain,
                    epoch: self.public.epoch,
                    parent,
                    leader: self.machine.config().leader_keys[&leader_id].clone(),
                    slot_leader: runtime.leaders[(index.0 - self.public.first_slot) as usize],
                    executor: runtime.executor.clone(),
                    stop: self.pipeline.as_ref().unwrap().stop.clone(),
                    max_bytes: self.public.target_block_bytes,
                    max_transactions: self.public.max_transactions,
                });
                drop(runtime);
                let stream = receiver.streams.get_mut(&index).unwrap();
                let n = stream.prefixes.len().min(8);
                let prefixes = stream.prefixes.drain(..n).collect();
                let terminal = if stream.prefixes.is_empty() {
                    stream.terminal.take()
                } else {
                    None
                };
                let job = PrefixJob {
                    index,
                    context: stream.context.clone(),
                    binding,
                    state: stream.state.take(),
                    prefixes,
                    terminal,
                };
                stream.allocated = true;
                receiver.worker.submit(job)?;
                receiver.busy = Some(index);
                break;
            }
            Ok(())
        })();
        self.entry_receiver = Some(receiver);
        result
    }

    fn accept_entry_output(
        &mut self,
        output: pipeline::CandidateOutput,
    ) -> Result<Option<pipeline::CandidateOutput>> {
        let marker = &output.witness.marker;
        let hash = marker.block_commitment;
        let anchor = *self.machine.finalized_chain().last().unwrap();
        if self.obsolete_local_ancestry(marker.slot, marker.parent, anchor) {
            self.pipeline.as_mut().unwrap().executing.remove(&hash);
            return Ok(None);
        }
        let expected = self
            .runtime
            .lock()
            .unwrap()
            .states
            .get(&marker.parent)
            .copied()
            .or_else(|| {
                self.pipeline
                    .as_ref()
                    .unwrap()
                    .private_parents
                    .get(&marker.parent)
                    .map(|p| p.state)
            })
            .or_else(|| {
                self.pipeline
                    .as_ref()
                    .unwrap()
                    .private_producer_parent
                    .as_ref()
                    .filter(|p| p.block.hash == marker.parent)
                    .map(|p| p.executed.state)
            });
        ensure!(
            expected == Some(output.executed.parent_state)
                && output.executed.chain == self.chain
                && output.executed.slot == marker.slot
                && output.executed.parent == marker.parent
                && output.executed.state == output.state
                && bank_state(&output.bank) == output.state
                && output.bank.is_frozen(),
            "PQ incremental private capability context differs"
        );
        let pipeline = self.pipeline.as_mut().unwrap();
        if pipeline.private_parents.len() >= MAX_OPEN
            || pipeline.pending_candidates.len() >= MAX_OPEN
        {
            return Ok(Some(output));
        }
        let parent = PrivateNativeParent {
            block: BlockRef {
                slot: marker.slot,
                hash,
            },
            payload_candidate: marker.candidate,
            parent: marker.parent,
            bank: output.bank.clone(),
            state: output.state,
            executed: output.executed.clone(),
        };
        info!(
            "PQ pipeline stage=native_parent_ready slot={} block_commitment={} \
             payload_candidate={} parent={} durable=0 incremental=true",
            marker.slot,
            encode_hex(&hash),
            encode_hex(&marker.candidate),
            encode_hex(&marker.parent)
        );
        pipeline.private_parents.insert(hash, parent);
        pipeline.executing.remove(&hash);
        pipeline.pending_candidates.push_back(output);
        Ok(None)
    }

    pub(super) fn report_entry_receive_complete(&mut self, candidate: &VerifiedCandidate) {
        let m = candidate.marker();
        let index = (m.slot, m.candidate);
        let t = self.candidate_timings.get(&index);
        let first_frame_to_complete_us = t.and_then(|t| t.first_shred).map(elapsed_us);
        let authentication_us = t.map(|t| t.authentication_us);
        let reconstruction_us = t.map(|t| t.reconstruction_us);
        self.record_slot_lifecycle(
            telemetry::Context {
                slot: m.slot,
                block: Some(m.block_commitment),
                candidate: Some(m.candidate),
                parent: Some(m.parent),
                role: "receiver",
            },
            "terminal_received",
        );
        telemetry::receive_complete(
            telemetry::Context {
                slot: m.slot,
                block: Some(m.block_commitment),
                candidate: Some(m.candidate),
                parent: Some(m.parent),
                role: "receiver",
            },
            telemetry::ReceiveStats {
                shreds: candidate.shreds().len() as u64,
                payload_bytes: candidate.payload().len() as u64,
                first_frame_to_complete_us,
                authentication_us,
                reconstruction_us,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_pq_crypto::network::SignedBatch,
        solana_message::{Message, VersionedMessage},
        solana_runtime::pq::{authenticate_instruction, sign_transaction},
        solana_system_interface::instruction as system_instruction,
    };

    fn transfer(node: &PqNode, parent: &Bank, amount: u64) -> VersionedTransaction {
        sign_transaction(
            VersionedMessage::Legacy(Message::new_with_blockhash(
                &[
                    authenticate_instruction(&[node.local]),
                    system_instruction::transfer(
                        &node.local,
                        &Pubkey::new_from_array([0xa8; 32]),
                        amount,
                    ),
                ],
                Some(&node.local),
                &parent.last_blockhash(),
            )),
            &parent.pq_config().unwrap().unwrap(),
            &[&node.leader],
        )
        .unwrap()
    }

    fn binding(node: &PqNode) -> JobContext {
        let runtime = node.runtime.lock().unwrap();
        JobContext {
            chain: node.chain,
            epoch: node.public.epoch,
            parent: node.bank_forks.read().unwrap().root_bank(),
            leader: node.leader.public_key(),
            slot_leader: runtime.leaders[0],
            executor: runtime.executor.clone(),
            stop: Arc::new(AtomicBool::new(false)),
            max_bytes: node.public.target_block_bytes,
            max_transactions: node.public.max_transactions,
        }
    }

    fn encoded_chunks(node: &PqNode, amounts: &[u64]) -> Vec<Vec<u8>> {
        let parent = node.bank_forks.read().unwrap().root_bank();
        amounts
            .iter()
            .enumerate()
            .map(|(i, amount)| {
                let mut bytes = if i == 0 {
                    b"AGVPQTX2".to_vec()
                } else {
                    Vec::new()
                };
                put_bytes(
                    &mut bytes,
                    &bincode::serialize(&transfer(node, &parent, *amount)).unwrap(),
                )
                .unwrap();
                bytes
            })
            .collect()
    }

    // These are genuine Falcon/RS/Merkle capabilities from the public receiver
    // API, not forged test constructors or pre-executed native Bank results.
    fn stream(
        node: &PqNode,
        network_chain: [u8; 32],
        chunks: &[Vec<u8>],
    ) -> (
        Vec<Vec<VerifiedBatchPrefix>>,
        BlockWitness,
        VerifiedCandidate,
    ) {
        let parent = node.machine.finalized_chain().last().unwrap().hash;
        let candidate = hash_commitment(
            b"agave-pq-entry-stream-v2",
            &[
                &node.chain,
                &node.public.epoch.to_le_bytes(),
                &1u64.to_le_bytes(),
                &parent,
            ],
        );
        let mut assembler = CandidateAssembler::new(
            network_chain,
            node.leader.public_key(),
            node.public.epoch,
            1,
            candidate,
            parent,
        );
        let mut batches = Vec::new();
        let mut prefixes = Vec::new();
        let mut previous = [0; 48];
        for (i, bytes) in chunks.iter().enumerate() {
            let data = u16::try_from(bytes.len().div_ceil(2048)).unwrap().max(1);
            let batch = SignedBatch::build(
                &network_chain,
                &node.leader,
                BatchContext {
                    leader_epoch: node.public.epoch,
                    slot: 1,
                    candidate,
                    parent,
                    batch_index: i as u32,
                    previous,
                },
                bytes,
                data,
                data,
            )
            .unwrap();
            for shred in batch.shreds.iter().take(usize::from(data)) {
                assembler.insert(shred.clone()).unwrap();
            }
            let ready = assembler.take_verified_prefix().unwrap();
            assert_eq!(ready.len(), 1);
            prefixes.push(ready);
            previous = batch.commitment();
            batches.push(batch);
        }
        let payload = chunks.concat();
        let marker = FinalMarker::build(&network_chain, &node.leader, &batches, &payload).unwrap();
        let verified = assembler.finish_verified(marker).unwrap();
        let witness = BlockWitness {
            marker: verified.marker().clone(),
            shreds: verified.shreds().to_vec(),
        };
        (prefixes, witness, verified)
    }

    fn missing_parent_stream(
        node: &PqNode,
        parent: Commitment,
    ) -> (Vec<VerifiedBatchPrefix>, BlockWitness, VerifiedCandidate) {
        let payload = encoded_chunks(node, &[7]).concat();
        let candidate = hash_commitment(
            b"agave-pq-entry-stream-v2",
            &[
                &node.chain,
                &node.public.epoch.to_le_bytes(),
                &1u64.to_le_bytes(),
                &parent,
            ],
        );
        let count = u16::try_from(payload.len().div_ceil(2048)).unwrap();
        let batch = SignedBatch::build(
            &node.chain,
            &node.leader,
            BatchContext {
                leader_epoch: node.public.epoch,
                slot: 1,
                candidate,
                parent,
                batch_index: 0,
                previous: [0; 48],
            },
            &payload,
            count,
            count,
        )
        .unwrap();
        let mut assembler = CandidateAssembler::new(
            node.chain,
            node.leader.public_key(),
            node.public.epoch,
            1,
            candidate,
            parent,
        );
        for shred in &batch.shreds {
            assembler.insert(shred.clone()).unwrap();
        }
        let prefixes = assembler.take_verified_prefix().unwrap();
        let marker = FinalMarker::build(&node.chain, &node.leader, &[batch], &payload).unwrap();
        let candidate = assembler.finish_verified(marker).unwrap();
        let witness = BlockWitness {
            marker: candidate.marker().clone(),
            shreds: candidate.shreds().to_vec(),
        };
        (prefixes, witness, candidate)
    }

    #[test]
    fn native_entry_receiver_prefix_and_mismatched_terminal_never_request_parent() {
        let (_directory, mut node, _signers) =
            super::super::tests::repair_fixture_with_signers_and_fee(32, Some(5000));
        node.pipeline = Some(PqPipeline::new().unwrap());
        let (prefixes, mut witness, candidate) = missing_parent_stream(&node, [0xee; 48]);
        let mut receiver = EntryReceiver::new().unwrap();
        for prefix in prefixes {
            receiver.queue(prefix).unwrap();
        }
        node.entry_receiver = Some(receiver);
        let anchor = *node.machine.finalized_chain().last().unwrap();
        assert!(node.needed_parent_repairs(anchor).is_empty());
        witness.marker.parent[0] ^= 1;
        assert!(node.finish_entry_candidate(witness, candidate).is_err());
        assert!(node.needed_parent_repairs(anchor).is_empty());
        assert!(node.pipeline.as_ref().unwrap().executing.is_empty());
        assert_eq!(
            node.entry_receiver.as_ref().unwrap().diagnostics()["authenticated_terminals"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn native_entry_receiver_authenticated_terminal_pressure_is_bounded() {
        let (_directory, mut node, _signers) =
            super::super::tests::repair_fixture_with_signers_and_fee(64, Some(5000));
        node.pipeline = Some(PqPipeline::new().unwrap());
        node.entry_receiver = Some(EntryReceiver::new().unwrap());
        for i in 0..MAX_OPEN {
            let mut parent = [0xee; 48];
            parent[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let (prefixes, witness, candidate) = missing_parent_stream(&node, parent);
            for prefix in prefixes {
                node.entry_receiver.as_mut().unwrap().queue(prefix).unwrap();
            }
            node.complete_candidate(witness, Some(candidate)).unwrap();
        }
        let (prefixes, _, _) = missing_parent_stream(&node, [0xef; 48]);
        for prefix in prefixes {
            node.entry_receiver.as_mut().unwrap().queue(prefix).unwrap();
        }
        let receiver = node.entry_receiver.as_ref().unwrap();
        assert_eq!(receiver.streams.len(), MAX_OPEN);
        assert_eq!(receiver.pending_terminal_markers().count(), MAX_OPEN);
        assert_eq!(
            receiver.diagnostics()["authenticated_terminals"]
                .as_array()
                .unwrap()
                .len(),
            MAX_OPEN
        );
        assert_eq!(node.pipeline.as_ref().unwrap().executing.len(), MAX_OPEN);
        assert!(!receiver.worker.busy);
        assert_eq!(
            receiver.reserved_banks(),
            0,
            "no missing parent Bank was created"
        );
        let anchor = *node.machine.finalized_chain().last().unwrap();
        assert_eq!(node.needed_parent_repairs(anchor).len(), MAX_OPEN);
        assert_eq!(node.runtime.lock().unwrap().banks.len(), 1);
    }

    #[test]
    fn native_entry_receiver_certified_root_retires_stale_held_terminal() {
        let (_directory, mut node, mut signers) =
            super::super::tests::repair_fixture_with_signers_and_fee(32, Some(5000));
        node.pipeline = Some(PqPipeline::new().unwrap());
        let (prefixes, witness, candidate) = missing_parent_stream(&node, [0xee; 48]);
        let stale_hash = witness.marker.block_commitment;
        let stale_index = (1, witness.marker.candidate);
        let mut receiver = EntryReceiver::new().unwrap();
        for prefix in prefixes {
            receiver.queue(prefix).unwrap();
        }
        node.entry_receiver = Some(receiver);
        node.complete_candidate(witness, Some(candidate)).unwrap();
        assert!(
            node.pipeline
                .as_ref()
                .unwrap()
                .executing
                .contains_key(&stale_hash)
        );
        assert!(!node.entry_receiver.as_ref().unwrap().worker.busy);

        // A competing, genuine native candidate is authenticated/executed and
        // then certified by real signers. No test mutation invents a root.
        let (_, witness, candidate) = stream(&node, node.chain, &encoded_chunks(&node, &[11]));
        let good_hash = witness.marker.block_commitment;
        node.complete_candidate(witness, Some(candidate)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !node.blocks.contains_key(&good_hash) {
            node.poll_pipeline().unwrap();
            assert!(
                Instant::now() < deadline,
                "genuine native candidate not observed"
            );
            thread::sleep(Duration::from_millis(1));
        }
        use agave_pq_crypto::consensus::MessageKind;
        let peer = *node.outbound.keys().next().unwrap();
        for kind in [
            MessageKind::NotarVote,
            MessageKind::NotarApproval,
            MessageKind::FinalVote,
        ] {
            for signer in &mut signers {
                let evidence = signer
                    .sign(agave_pq_crypto::consensus::ConsensusMessage {
                        epoch: node.public.epoch,
                        slot: 1,
                        kind,
                        block: (kind != MessageKind::FinalVote).then_some(good_hash),
                    })
                    .unwrap();
                let mut frame = vec![3];
                frame.extend(evidence.encode().unwrap());
                node.receive(peer, &frame).unwrap();
                node.drive().unwrap();
            }
        }
        while node.bank_forks.read().unwrap().root() < 1 {
            node.poll_pipeline().unwrap();
            assert!(
                Instant::now() < deadline,
                "certified native root not archived"
            );
            thread::sleep(Duration::from_millis(1));
        }
        node.poll_entry_receiver().unwrap();
        assert!(!node.entry_receiver.as_ref().unwrap().contains(stale_index));
        assert!(
            !node
                .pipeline
                .as_ref()
                .unwrap()
                .executing
                .contains_key(&stale_hash)
        );
        assert!(!node.completed_candidates.contains(&stale_index));
        assert_eq!(node.entry_receiver.as_ref().unwrap().retired_stale, 1);
        assert!(
            !node
                .entry_receiver
                .as_ref()
                .unwrap()
                .holds_authenticated_terminal(stale_hash)
        );
        assert_eq!(node.bank_forks.read().unwrap().root(), 1);
    }

    #[test]
    fn native_entry_receiver_missing_parent_terminal_repairs_ancestor_then_executes_once() {
        let (_directory, mut node, _signers) =
            super::super::tests::repair_fixture_with_signers_and_fee(32, Some(5000));
        node.pipeline = Some(PqPipeline::new().unwrap());
        let chunks = encoded_chunks(&node, &[7]);
        let (groups, witness, verified) = stream(&node, node.chain, &chunks);
        let mut parent_state =
            OpenNative::new(groups[0][0].context().clone(), binding(&node)).unwrap();
        parent_state
            .apply(groups.into_iter().flatten().collect())
            .unwrap();
        let parent_output = parent_state.finish(witness, verified).unwrap();
        let parent_hash = parent_output.witness.marker.block_commitment;
        // Keep the genuine frozen parent outside runtime: this models a repaired
        // child arriving before its causally required parent's native capability.
        let mut bytes = b"AGVPQTX2".to_vec();
        put_bytes(
            &mut bytes,
            &bincode::serialize(&transfer(&node, &parent_output.bank, 11)).unwrap(),
        )
        .unwrap();
        let candidate = hash_commitment(
            b"agave-pq-entry-stream-v2",
            &[
                &node.chain,
                &node.public.epoch.to_le_bytes(),
                &2u64.to_le_bytes(),
                &parent_hash,
            ],
        );
        let batch = SignedBatch::build(
            &node.chain,
            &node.leader,
            BatchContext {
                leader_epoch: node.public.epoch,
                slot: 2,
                candidate,
                parent: parent_hash,
                batch_index: 0,
                previous: [0; 48],
            },
            &bytes,
            u16::try_from(bytes.len().div_ceil(2048)).unwrap(),
            u16::try_from(bytes.len().div_ceil(2048)).unwrap(),
        )
        .unwrap();
        let mut assembler = CandidateAssembler::new(
            node.chain,
            node.leader.public_key(),
            node.public.epoch,
            2,
            candidate,
            parent_hash,
        );
        for shred in &batch.shreds {
            assembler.insert(shred.clone()).unwrap();
        }
        let prefixes = assembler.take_verified_prefix().unwrap();
        assert_eq!(prefixes.len(), 1);
        let mut receiver = EntryReceiver::new().unwrap();
        for prefix in prefixes {
            receiver.queue(prefix).unwrap();
        }
        node.entry_receiver = Some(receiver);
        let anchor = *node.machine.finalized_chain().last().unwrap();
        assert!(
            node.needed_parent_repairs(anchor).is_empty(),
            "prefix alone is insufficient"
        );
        let marker = FinalMarker::build(&node.chain, &node.leader, &[batch], &bytes).unwrap();
        let verified = assembler.finish_verified(marker).unwrap();
        let child_hash = verified.marker().block_commitment;
        let witness = BlockWitness {
            marker: verified.marker().clone(),
            shreds: verified.shreds().to_vec(),
        };
        node.complete_candidate(witness, Some(verified)).unwrap();
        assert!(
            node.waiting_parents.is_empty(),
            "this takes the V2 early intercept"
        );
        assert!(!node.entry_receiver.as_ref().unwrap().worker.busy);
        let needed = node.needed_parent_repairs(anchor);
        // This is the failing assertion against the unmodified S2 source.
        assert_eq!(
            needed.get(&parent_hash),
            Some(&RepairPriority {
                tier: RepairTier::Signed,
                slot: 1
            })
        );
        assert!(
            !needed.contains_key(&child_hash),
            "repair the missing ancestor, not the held child"
        );
        node.deferred_refetches.insert(
            child_hash,
            DeferredRefetch {
                slot: 2,
                parent: parent_hash,
                candidate,
                tier: RepairTier::Signed,
            },
        );
        node.retry().unwrap();
        assert!(node.parent_repairs.contains_key(&parent_hash));
        assert_eq!(node.runtime.lock().unwrap().banks.len(), 1);
        assert_eq!(node.bank_forks.read().unwrap().root(), 0);
        let initial_parent_transactions = parent_output.bank.transaction_count();
        {
            let mut runtime = node.runtime.lock().unwrap();
            runtime.banks.insert(parent_hash, parent_output.bank);
            runtime.states.insert(parent_hash, parent_output.state);
            runtime
                .executions
                .insert(parent_hash, parent_output.executed);
            runtime.archives.insert(parent_hash, parent_output.archive);
        }
        assert!(
            !node.needed_parent_repairs(anchor).contains_key(&child_hash),
            "held full terminal must not be fetched again after its parent arrives"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            node.poll_entry_receiver().unwrap();
            if !node
                .entry_receiver
                .as_ref()
                .unwrap()
                .contains((2, candidate))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "repaired parent did not release held child"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let pipeline = node.pipeline.as_ref().unwrap();
        assert_eq!(pipeline.pending_candidates.len(), 1);
        let child = &pipeline.pending_candidates[0];
        assert_eq!(child.witness.marker.block_commitment, child_hash);
        assert_eq!(child.archive.len(), 1);
        assert!(child.archive[0].1.status.is_ok());
        assert_eq!(child.archive[0].1.fee, 5000);
        assert_eq!(
            node.bank_forks.read().unwrap().root(),
            0,
            "no consensus/root promotion bypass"
        );
        assert!(!pipeline.executing.contains_key(&child_hash));
        assert_eq!(
            child.bank.transaction_count(),
            initial_parent_transactions + 1
        );
        for _ in 0..3 {
            node.poll_entry_receiver().unwrap();
        }
        assert_eq!(node.pipeline.as_ref().unwrap().pending_candidates.len(), 1);
    }

    #[test]
    fn native_entry_receiver_incremental_bank_matches_whole_execution_fees_status_and_state() {
        let (_directory, node, _signers) =
            super::super::tests::repair_fixture_with_signers_and_fee(32, Some(5000));
        let root = node.bank_forks.read().unwrap().root_bank();
        let recipient = Pubkey::new_from_array([0xa8; 32]);
        let initial_payer = root.get_balance(&node.local);
        let initial_recipient = root.get_balance(&recipient);
        let initial_count = root.transaction_count();
        let chunks = encoded_chunks(&node, &[7, u64::MAX, 11]);
        let (groups, witness, verified) = stream(&node, node.chain, &chunks);
        let mut state = OpenNative::new(groups[0][0].context().clone(), binding(&node)).unwrap();
        let private_bank = state.bank.clone();
        for group in groups {
            state.apply(group).unwrap();
            assert!(
                !private_bank.is_frozen(),
                "terminal is the freeze authority"
            );
            assert_eq!(root.transaction_count(), initial_count);
            assert_eq!(root.get_balance(&node.local), initial_payer);
            assert_eq!(root.get_balance(&recipient), initial_recipient);
            assert_eq!(node.runtime.lock().unwrap().banks.len(), 1);
        }
        assert_eq!(private_bank.transaction_count(), initial_count + 3);
        // This fixture's payer is also the slot leader. Fees are charged
        // immediately, then freeze returns the unburned half to that leader.
        assert_eq!(
            private_bank.get_balance(&node.local),
            initial_payer - 15_000 - 18
        );
        assert_eq!(private_bank.leader().id, node.local);
        let collector_deposit = private_bank
            .calculate_reward_and_burn_fee_details(&private_bank.get_collector_fee_details())
            .get_deposit();
        assert_eq!(collector_deposit, 7_500);
        let hash = verified.marker().block_commitment;
        let parent = verified.marker().parent;
        let output = state.finish(witness, verified).unwrap();
        assert!(output.bank.is_frozen());
        assert_eq!(output.archive.len(), 3);
        assert!(output.archive[0].1.status.is_ok());
        assert!(output.archive[1].1.status.is_err());
        assert!(output.archive[2].1.status.is_ok());
        assert!(output.archive.iter().all(|r| r.1.fee == 5000));
        assert_eq!(
            output.bank.get_balance(&node.local),
            initial_payer - 15_000 - 18 + collector_deposit
        );
        assert_eq!(output.bank.get_balance(&recipient), initial_recipient + 18);
        assert_eq!(node.bank_forks.read().unwrap().root(), 0);
        assert!(node.machine.payload(&hash).is_none());
        let mut runtime = node.runtime.lock().unwrap();
        let result = runtime
            .validate_checked(&ExecutionCandidate {
                reference: BlockRef { slot: 1, hash },
                parent,
                payload: &chunks.concat(),
            })
            .unwrap();
        assert_eq!(result.state_root, output.state);
        assert_eq!(bank_state(&runtime.banks[&hash]), bank_state(&output.bank));
        assert_eq!(runtime.archives[&hash].as_ref(), output.archive.as_ref());
        assert_eq!(
            runtime.banks[&hash].transaction_count(),
            output.bank.transaction_count()
        );
    }

    #[test]
    fn native_entry_receiver_rejects_foreign_terminal_and_mutated_witness_before_freeze() {
        let (_directory, node, _signers) =
            super::super::tests::repair_fixture_with_signers_and_fee(32, Some(5000));
        let chunks = encoded_chunks(&node, &[7]);
        let (groups, _, _) = stream(&node, node.chain, &chunks);
        let mut state = OpenNative::new(groups[0][0].context().clone(), binding(&node)).unwrap();
        state.apply(groups.into_iter().flatten().collect()).unwrap();
        let bank = state.bank.clone();
        let (_, foreign_witness, foreign) = stream(&node, [0xee; 32], &chunks);
        assert!(
            state
                .finish(foreign_witness, foreign)
                .err()
                .unwrap()
                .downcast_ref::<InvalidPrefix>()
                .is_some()
        );
        assert!(!bank.is_frozen());

        let (groups, mut witness, verified) = stream(&node, node.chain, &chunks);
        let mut state = OpenNative::new(groups[0][0].context().clone(), binding(&node)).unwrap();
        state.apply(groups.into_iter().flatten().collect()).unwrap();
        let bank = state.bank.clone();
        witness.shreds[0].payload[0] ^= 1;
        assert!(
            state
                .finish(witness, verified)
                .err()
                .unwrap()
                .downcast_ref::<InvalidPrefix>()
                .is_some()
        );
        assert!(!bank.is_frozen());
        assert_eq!(node.runtime.lock().unwrap().banks.len(), 1);
        assert_eq!(node.bank_forks.read().unwrap().root(), 0);
    }

    #[test]
    fn native_entry_receiver_worker_rejection_releases_moved_terminal_reservation() {
        let (_directory, mut node, _signers) =
            super::super::tests::repair_fixture_with_signers_and_fee(32, Some(5000));
        let mut malformed = b"AGVPQTX2".to_vec();
        malformed.extend_from_slice(&100u32.to_le_bytes());
        malformed.push(1); // authenticated bytes, invalid complete transaction framing
        let (groups, witness, verified) = stream(&node, node.chain, &[malformed]);
        let hash = witness.marker.block_commitment;
        let index = (witness.marker.slot, witness.marker.candidate);
        node.pipeline = Some(PqPipeline::new().unwrap());
        let mut receiver = EntryReceiver::new().unwrap();
        for prefix in groups.into_iter().flatten() {
            receiver.queue(prefix).unwrap();
        }
        node.entry_receiver = Some(receiver);
        let invalid_before = node.invalid_packets;
        node.finish_entry_candidate(witness, verified).unwrap();
        assert!(
            node.pipeline
                .as_ref()
                .unwrap()
                .executing
                .contains_key(&hash)
        );
        assert!(
            node.entry_receiver.as_ref().unwrap().streams[&index]
                .terminal
                .is_none(),
            "terminal moved into actual worker"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while node.entry_receiver.as_ref().unwrap().contains(index) {
            assert!(Instant::now() < deadline, "prefix worker did not return");
            node.poll_entry_receiver().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(node.invalid_packets, invalid_before + 1);
        assert!(
            !node
                .pipeline
                .as_ref()
                .unwrap()
                .executing
                .contains_key(&hash)
        );
        assert!(!node.completed_candidates.contains(&index));
        assert!(node.pipeline.as_ref().unwrap().private_parents.is_empty());
        assert!(
            node.pipeline
                .as_ref()
                .unwrap()
                .pending_candidates
                .is_empty()
        );
        assert_eq!(node.runtime.lock().unwrap().banks.len(), 1);
        assert_eq!(node.bank_forks.read().unwrap().root(), 0);
    }

    #[test]
    fn native_entry_receiver_completed_bank_waits_for_body_queue_credit() {
        let (_directory, mut node, _signers) =
            super::super::tests::repair_fixture_with_signers_and_fee(32, Some(5000));
        node.pipeline = Some(PqPipeline::new().unwrap());
        // Fill the actual bounded body queue with real frozen native outputs.
        for amount in 20..20 + MAX_OPEN as u64 {
            let (groups, witness, verified) =
                stream(&node, node.chain, &encoded_chunks(&node, &[amount]));
            let mut state =
                OpenNative::new(groups[0][0].context().clone(), binding(&node)).unwrap();
            state.apply(groups.into_iter().flatten().collect()).unwrap();
            let output = state.finish(witness, verified).unwrap();
            node.pipeline
                .as_mut()
                .unwrap()
                .pending_candidates
                .push_back(output);
        }
        let (groups, witness, verified) = stream(&node, node.chain, &encoded_chunks(&node, &[9]));
        let index = (witness.marker.slot, witness.marker.candidate);
        let hash = witness.marker.block_commitment;
        let mut receiver = EntryReceiver::new().unwrap();
        for prefix in groups.into_iter().flatten() {
            receiver.queue(prefix).unwrap();
        }
        node.entry_receiver = Some(receiver);
        node.finish_entry_candidate(witness, verified).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while node.entry_receiver.as_ref().unwrap().completed.is_none() {
            assert!(Instant::now() < deadline, "prefix worker did not finish");
            node.poll_entry_receiver().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        for _ in 0..3 {
            node.poll_entry_receiver().unwrap();
        }
        let receiver = node.entry_receiver.as_ref().unwrap();
        assert!(receiver.contains(index));
        assert_eq!(receiver.reserved_banks(), 1);
        assert!(receiver.completed.as_ref().unwrap().1.bank.is_frozen());
        assert_eq!(
            node.pipeline.as_ref().unwrap().pending_candidates.len(),
            MAX_OPEN
        );
        assert!(
            node.pipeline
                .as_ref()
                .unwrap()
                .executing
                .contains_key(&hash)
        );
        assert!(node.pipeline.as_ref().unwrap().private_parents.is_empty());
        assert_eq!(node.bank_forks.read().unwrap().root(), 0);
        node.pipeline
            .as_mut()
            .unwrap()
            .pending_candidates
            .pop_front();
        node.poll_entry_receiver().unwrap();
        assert!(node.entry_receiver.as_ref().unwrap().completed.is_none());
        assert!(!node.entry_receiver.as_ref().unwrap().contains(index));
        assert_eq!(node.entry_receiver_reserved(), 0);
        assert_eq!(
            node.pipeline.as_ref().unwrap().pending_candidates.len(),
            MAX_OPEN
        );
        assert!(
            node.pipeline
                .as_ref()
                .unwrap()
                .private_parents
                .contains_key(&hash)
        );
        assert!(
            !node
                .pipeline
                .as_ref()
                .unwrap()
                .executing
                .contains_key(&hash)
        );
    }
}
