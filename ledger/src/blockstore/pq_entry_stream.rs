//! Crash fences for an incrementally produced PQ entry stream.
//!
//! A slot is claimed once, before any batch is signed. An incomplete claim is
//! burned on restart; it never authorizes reconstruction of a different stream.
//! A complete stream stores its exact signed witness before its terminal marker
//! can leave the process. These records are recovery hints, not authentication.
use {
    super::*,
    agave_pq_crypto::{consensus::MAX_EPOCH_SLOTS, crypto::hash_commitment},
};

const KEY_PREFIX: &[u8; 8] = b"PQESTR02";
const MAX_WITNESS_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExperimentalPqEntryStreamBegin {
    pub chain: [u8; 32],
    pub epoch: u64,
    pub slot: Slot,
    pub parent: [u8; 48],
    pub candidate: [u8; 48],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExperimentalPqEntryStreamComplete {
    pub block_commitment: [u8; 48],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExperimentalPqEntryStreamRecord {
    pub begin: ExperimentalPqEntryStreamBegin,
    pub complete: Option<ExperimentalPqEntryStreamComplete>,
}

fn invalid(message: &str) -> BlockstoreError {
    BlockstoreError::InvalidShredData(message.into())
}

fn key(slot: Slot, kind: u8) -> [u8; 48] {
    let mut key = [0; 48];
    key[..8].copy_from_slice(KEY_PREFIX);
    key[8..16].copy_from_slice(&slot.to_be_bytes());
    key[47] = kind;
    key
}

pub(super) fn begin_key(slot: Slot) -> [u8; 48] {
    key(slot, 1)
}

impl ExperimentalPqEntryStreamBegin {
    fn encode(&self) -> Result<Vec<u8>> {
        let expected = hash_commitment(
            b"agave-pq-entry-stream-v2",
            &[
                &self.chain,
                &self.epoch.to_le_bytes(),
                &self.slot.to_le_bytes(),
                &self.parent,
            ],
        );
        if self.slot == 0 || self.candidate != expected {
            return Err(invalid("PQ entry stream identity"));
        }
        let mut bytes = Vec::with_capacity(200);
        bytes.extend_from_slice(b"PQEBEG02");
        bytes.extend_from_slice(&self.chain);
        bytes.extend_from_slice(&self.epoch.to_le_bytes());
        bytes.extend_from_slice(&self.slot.to_le_bytes());
        bytes.extend_from_slice(&self.parent);
        bytes.extend_from_slice(&self.candidate);
        let checksum = hash_commitment(b"agave-pq-entry-stream-begin-v2", &[&bytes]);
        bytes.extend_from_slice(&checksum);
        Ok(bytes)
    }

    fn decode(slot: Slot, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 200
            || &bytes[..8] != b"PQEBEG02"
            || bytes[152..] != hash_commitment(b"agave-pq-entry-stream-begin-v2", &[&bytes[..152]])
        {
            return Err(invalid("PQ entry stream begin encoding"));
        }
        let begin = Self {
            chain: bytes[8..40].try_into().unwrap(),
            epoch: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
            slot: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
            parent: bytes[56..104].try_into().unwrap(),
            candidate: bytes[104..152].try_into().unwrap(),
        };
        if begin.slot != slot || begin.encode()?.as_slice() != bytes {
            return Err(invalid("PQ entry stream begin context"));
        }
        Ok(begin)
    }
}

fn encode_complete(candidate: &[u8; 48], block: &[u8; 48], witness: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(200);
    bytes.extend_from_slice(b"PQECMP02");
    bytes.extend_from_slice(candidate);
    bytes.extend_from_slice(block);
    bytes.extend_from_slice(&hash_commitment(
        b"agave-pq-entry-stream-witness-v2",
        &[witness],
    ));
    let checksum = hash_commitment(b"agave-pq-entry-stream-complete-v2", &[&bytes]);
    bytes.extend_from_slice(&checksum);
    bytes
}

fn decode_complete(
    begin: &ExperimentalPqEntryStreamBegin,
    bytes: &[u8],
) -> Result<ExperimentalPqEntryStreamComplete> {
    if bytes.len() != 200
        || &bytes[..8] != b"PQECMP02"
        || bytes[8..56] != begin.candidate
        || bytes[152..] != hash_commitment(b"agave-pq-entry-stream-complete-v2", &[&bytes[..152]])
    {
        return Err(invalid("PQ entry stream complete encoding"));
    }
    let block_commitment = bytes[56..104].try_into().unwrap();
    if block_commitment == [0; 48] {
        return Err(invalid("PQ entry stream complete commitment"));
    }
    Ok(ExperimentalPqEntryStreamComplete { block_commitment })
}

impl Blockstore {
    /// Claim a slot exactly once. Even an identical second claim is rejected:
    /// after a crash, an unclosed stream is burned, never signed again.
    pub fn begin_experimental_pq_entry_stream(
        &self,
        begin: &ExperimentalPqEntryStreamBegin,
    ) -> Result<()> {
        let started = Instant::now();
        let bytes = begin.encode()?;
        let guard = self.insert_shreds_lock.lock().unwrap();
        if self
            .experimental_pq_cf
            .get_bytes((0, begin_key(begin.slot)))?
            .is_some()
            || self
                .experimental_pq_cf
                .get_bytes((0, key(begin.slot, 2)))?
                .is_some()
            || self
                .experimental_pq_cf
                .get_bytes((0, ExperimentalPqProposalIntent::key(begin.slot)))?
                .is_some()
            || self
                .experimental_pq_cf
                .get_bytes((begin.slot, [0; 48]))?
                .is_some()
        {
            return Err(invalid("PQ proposal slot already claimed"));
        }
        let mut batch = self.db.batch();
        self.experimental_pq_cf
            .put_bytes_in_batch(&mut batch, (0, begin_key(begin.slot)), &bytes);
        self.db.write_sync(batch)?;
        drop(guard);
        info!(
            "PQ ledger stage=write class=entry_stream_begin slot={} total_us={}",
            begin.slot,
            started.elapsed().as_micros()
        );
        Ok(())
    }

    /// Store the exact complete witness and both legacy lookup keys in one
    /// synced write, before sending its terminal marker. Identical completion
    /// is idempotent; changing any batch boundary, signature or byte is refused.
    pub fn complete_experimental_pq_entry_stream(
        &self,
        slot: Slot,
        candidate: [u8; 48],
        block_commitment: [u8; 48],
        witness: &[u8],
    ) -> Result<()> {
        if slot == 0
            || block_commitment == [0; 48]
            || witness.is_empty()
            || witness.len() > MAX_WITNESS_BYTES
        {
            return Err(invalid("PQ entry stream complete bounds"));
        }
        let started = Instant::now();
        let complete = encode_complete(&candidate, &block_commitment, witness);
        let guard = self.insert_shreds_lock.lock().unwrap();
        let begin_bytes = self
            .experimental_pq_cf
            .get_bytes((0, begin_key(slot)))?
            .ok_or_else(|| invalid("PQ entry stream completion without claim"))?;
        let begin = ExperimentalPqEntryStreamBegin::decode(slot, &begin_bytes)?;
        if begin.candidate != candidate {
            return Err(invalid("PQ entry stream complete candidate"));
        }
        let entries = [
            ((0, key(slot, 2)), complete.as_slice()),
            ((slot, [0; 48]), witness),
            ((slot, block_commitment), witness),
        ];
        let mut missing = Vec::with_capacity(3);
        for (key, value) in entries {
            match self.experimental_pq_cf.get_bytes(key)? {
                Some(existing) if existing != value => {
                    return Err(invalid("PQ entry stream completion overwrite"));
                }
                Some(_) => {}
                None => missing.push((key, value)),
            }
        }
        if !missing.is_empty() {
            let mut batch = self.db.batch();
            for (key, value) in missing {
                self.experimental_pq_cf
                    .put_bytes_in_batch(&mut batch, key, value);
            }
            self.db.write_sync(batch)?;
        }
        drop(guard);
        info!(
            "PQ ledger stage=write class=entry_stream_complete slot={} bytes={} total_us={}",
            slot,
            witness.len(),
            started.elapsed().as_micros()
        );
        Ok(())
    }

    /// Read fixed-size claim/closure metadata in one finite epoch. Complete
    /// witnesses are fetched and authenticated individually by recovery, so this
    /// never allocates a historical vector of block bodies.
    pub fn get_experimental_pq_entry_streams(
        &self,
        first_slot: Slot,
        last_slot: Slot,
    ) -> Result<Vec<ExperimentalPqEntryStreamRecord>> {
        if first_slot == 0 || last_slot < first_slot || last_slot - first_slot >= MAX_EPOCH_SLOTS {
            return Err(invalid("PQ entry stream scan bounds"));
        }
        let mut iterator = self.db.raw_iterator_cf(self.experimental_pq_cf.handle())?;
        iterator.seek(cf::ExperimentalPq::key(&(0, begin_key(first_slot))));
        let mut records: Vec<ExperimentalPqEntryStreamRecord> = Vec::new();
        while let Some(raw_key) = iterator.key() {
            if raw_key.len() != 56 {
                return Err(invalid("PQ entry stream index key"));
            }
            let (outer_slot, key) = cf::ExperimentalPq::index(raw_key);
            if outer_slot != 0 || &key[..8] != KEY_PREFIX {
                break;
            }
            let slot = u64::from_be_bytes(key[8..16].try_into().unwrap());
            if slot > last_slot {
                break;
            }
            if slot < first_slot || key[16..47] != [0; 31] {
                return Err(invalid("PQ entry stream index identity"));
            }
            let value = iterator
                .value()
                .ok_or_else(|| invalid("PQ entry stream missing value"))?;
            match key[47] {
                1 => records.push(ExperimentalPqEntryStreamRecord {
                    begin: ExperimentalPqEntryStreamBegin::decode(slot, value)?,
                    complete: None,
                }),
                2 => {
                    let record = records
                        .last_mut()
                        .filter(|r| r.begin.slot == slot && r.complete.is_none())
                        .ok_or_else(|| invalid("PQ orphan entry stream closure"))?;
                    record.complete = Some(decode_complete(&record.begin, value)?);
                }
                _ => return Err(invalid("PQ entry stream index kind")),
            }
            if records.len() > MAX_EPOCH_SLOTS as usize {
                return Err(invalid("PQ entry stream record bound"));
            }
            iterator.next();
        }
        iterator.status()?;
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin(slot: Slot) -> ExperimentalPqEntryStreamBegin {
        let chain = [7; 32];
        let epoch = 3u64;
        let parent = [9; 48];
        ExperimentalPqEntryStreamBegin {
            chain,
            epoch,
            slot,
            parent,
            candidate: hash_commitment(
                b"agave-pq-entry-stream-v2",
                &[&chain, &epoch.to_le_bytes(), &slot.to_le_bytes(), &parent],
            ),
        }
    }

    #[test]
    fn pq_entry_stream_partial_claim_is_burned_across_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let claim = begin(17);
        {
            let store = Blockstore::open(directory.path()).unwrap();
            store.begin_experimental_pq_entry_stream(&claim).unwrap();
            assert!(store.begin_experimental_pq_entry_stream(&claim).is_err());
        }
        let store = Blockstore::open(directory.path()).unwrap();
        assert_eq!(
            store.get_experimental_pq_entry_streams(1, 20).unwrap(),
            vec![ExperimentalPqEntryStreamRecord {
                begin: claim.clone(),
                complete: None
            }]
        );
        assert!(store.begin_experimental_pq_entry_stream(&claim).is_err());
    }

    #[test]
    fn pq_entry_stream_exact_completion_survives_reopen_and_refuses_rewrite() {
        let directory = tempfile::tempdir().unwrap();
        let claim = begin(17);
        let block = [11; 48];
        let witness = b"exact signed batches and terminal";
        {
            let store = Blockstore::open(directory.path()).unwrap();
            assert!(
                store
                    .complete_experimental_pq_entry_stream(17, claim.candidate, block, witness)
                    .is_err()
            );
            store.begin_experimental_pq_entry_stream(&claim).unwrap();
            assert!(
                store
                    .complete_experimental_pq_entry_stream(17, [1; 48], block, witness)
                    .is_err()
            );
            store
                .complete_experimental_pq_entry_stream(17, claim.candidate, block, witness)
                .unwrap();
            store
                .complete_experimental_pq_entry_stream(17, claim.candidate, block, witness)
                .unwrap();
            assert!(
                store
                    .complete_experimental_pq_entry_stream(
                        17,
                        claim.candidate,
                        block,
                        b"changed signature or boundary"
                    )
                    .is_err()
            );
            assert!(
                store
                    .complete_experimental_pq_entry_stream(17, claim.candidate, [12; 48], witness)
                    .is_err()
            );
        }
        let store = Blockstore::open(directory.path()).unwrap();
        let rows = store.get_experimental_pq_entry_streams(17, 17).unwrap();
        assert_eq!(
            rows[0].complete,
            Some(ExperimentalPqEntryStreamComplete {
                block_commitment: block
            })
        );
        assert_eq!(
            store.get_experimental_pq_block(17, block).unwrap().unwrap(),
            witness
        );
        assert_eq!(
            store
                .get_experimental_pq_block(17, [0; 48])
                .unwrap()
                .unwrap(),
            witness
        );
    }

    #[test]
    fn pq_entry_stream_claim_and_legacy_intent_are_mutually_exclusive() {
        let directory = tempfile::tempdir().unwrap();
        let store = Blockstore::open(directory.path()).unwrap();
        let old = |slot| {
            let payload = vec![1, 2, 3];
            ExperimentalPqProposalIntent {
                chain: [7; 32],
                epoch: 3,
                slot,
                parent: [9; 48],
                candidate: hash_commitment(
                    b"agave-pq-candidate-v1",
                    &[&[7; 32], &slot.to_le_bytes(), &[9; 48], &payload],
                ),
                payload,
            }
        };
        store.put_experimental_pq_proposal_intent(&old(17)).unwrap();
        assert!(
            store
                .begin_experimental_pq_entry_stream(&begin(17))
                .is_err()
        );
        store
            .begin_experimental_pq_entry_stream(&begin(18))
            .unwrap();
        assert!(store.put_experimental_pq_proposal_intent(&old(18)).is_err());
    }

    #[test]
    fn pq_entry_stream_only_one_concurrent_claim_can_sign() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(Blockstore::open(directory.path()).unwrap());
        let gate = Arc::new(std::sync::Barrier::new(8));
        let handles = (0..8)
            .map(|_| {
                let store = store.clone();
                let gate = gate.clone();
                std::thread::spawn(move || {
                    gate.wait();
                    store.begin_experimental_pq_entry_stream(&begin(17)).is_ok()
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            handles
                .into_iter()
                .filter_map(|h| h.join().unwrap().then_some(()))
                .count(),
            1
        );
    }

    #[test]
    fn pq_entry_stream_bounds_corruption_and_metadata_only_scan() {
        let directory = tempfile::tempdir().unwrap();
        let store = Blockstore::open(directory.path()).unwrap();
        assert!(store.begin_experimental_pq_entry_stream(&begin(0)).is_err());
        assert!(store.get_experimental_pq_entry_streams(0, 1).is_err());
        assert!(store.get_experimental_pq_entry_streams(2, 1).is_err());
        assert!(
            store
                .get_experimental_pq_entry_streams(1, MAX_EPOCH_SLOTS + 1)
                .is_err()
        );
        for slot in [7, 8, 10] {
            store
                .begin_experimental_pq_entry_stream(&begin(slot))
                .unwrap();
        }
        assert_eq!(
            store
                .get_experimental_pq_entry_streams(8, 9)
                .unwrap()
                .iter()
                .map(|r| r.begin.slot)
                .collect::<Vec<_>>(),
            vec![8]
        );
        let mut bytes = begin(8).encode().unwrap();
        bytes[70] ^= 1;
        store
            .experimental_pq_cf
            .put_bytes((0, begin_key(8)), &bytes)
            .unwrap();
        assert!(store.get_experimental_pq_entry_streams(8, 9).is_err());
    }
}
