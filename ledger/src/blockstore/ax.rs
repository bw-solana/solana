//! The scheduled leader's detached Notar vote authenticates the double Merkle
//! root, including the final FEC batch. Keeping it outside the shreds avoids
//! signing a block ID which depends on the signature itself.
use {
    super::{BlockLocation, Blockstore, BlockstoreError, Result},
    agave_votor_messages::{
        ax::{AxEpoch, AxEpochPublicKeys, AxMessage, AxSignature},
        consensus_message::Block,
    },
    solana_account::ReadableAccount,
    solana_clock::{Epoch, Slot},
    solana_entry::block_commitment::{ax_epoch_key_address, parse_registered_key},
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    std::{
        collections::BTreeMap,
        fs,
        io::{self, Write},
        sync::Arc,
        time::{Duration, Instant},
    },
};

pub fn epoch_range(bank: &Bank, epoch: Epoch) -> io::Result<AxEpoch> {
    let schedule = bank.epoch_schedule();
    let slots = u32::try_from(schedule.get_slots_in_epoch(epoch)).map_err(io::Error::other)?;
    AxEpoch::new(schedule.get_first_slot_in_epoch(epoch), slots).map_err(io::Error::other)
}

pub fn registered_root(bank: &Bank, vote: &Pubkey, epoch: Epoch) -> Option<[u8; 32]> {
    let account = bank.get_account(&ax_epoch_key_address(vote, epoch))?;
    parse_registered_key(account.owner(), account.data())
}

// The terminal shred normally arrives just before the leader's QUIC vote.
// Avoid triggering repairs in the ordinary case. Repeated replay attempts
// must neither postpone the first request nor reset its retry timer.
const GRACE: Duration = Duration::from_millis(100);
const RETRY: Duration = Duration::from_millis(500);
const MAX_PENDING: usize = 128;

#[derive(Default)]
pub(super) struct PendingRepairs(BTreeMap<Block, (Instant, usize)>);

impl PendingRepairs {
    fn enqueue(&mut self, block: Block, now: Instant) {
        self.0.entry(block).or_insert((now + GRACE, 0));
        if self.0.len() > MAX_PENDING {
            self.0.pop_last();
        }
    }

    fn next(&mut self, root: Slot, now: Instant) -> Option<(Block, usize)> {
        self.0.retain(|block, _| block.slot > root);
        let (&block, (due, attempt)) = self
            .0
            .iter_mut()
            .filter(|(_, (due, _))| *due <= now)
            .min_by_key(|(_, (due, _))| *due)?;
        let index = *attempt;
        *attempt = attempt.wrapping_add(1);
        *due = now + RETRY;
        Some((block, index))
    }
}

impl Blockstore {
    /// The cache key includes the root read from the caller's bank. A table
    /// cached for a different fork cannot override a missing or changed root.
    /// Retain the authenticated bytes on disk for offline replay.
    pub fn ax_keys(
        &self,
        bank: &Bank,
        vote: Pubkey,
        epoch: Epoch,
        received: Option<&[u8]>,
    ) -> io::Result<Arc<AxEpochPublicKeys>> {
        let root = registered_root(bank, &vote, epoch)
            .ok_or_else(|| io::Error::other("missing or malformed Ax epoch root"))?;
        let cache_key = (epoch, Hash::new_from_array(root));
        if let Some(table) = self.ax_tables.read().unwrap().get(&cache_key) {
            return Ok(table.clone());
        }
        let dir = self.ledger_path.join("ax-tables");
        let path = dir.join(format!("{}.ax-public", cache_key.1));
        let saved;
        let bytes = if let Some(bytes) = received {
            bytes
        } else {
            saved = fs::read(&path)?;
            &saved
        };
        let keys = Arc::new(
            AxEpochPublicKeys::from_bytes(epoch_range(bank, epoch)?, root, bytes)
                .map_err(io::Error::other)?,
        );
        if received.is_some() {
            fs::create_dir_all(&dir)?;
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            tmp.write_all(bytes)?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path).map_err(io::Error::other)?;
            fs::File::open(&dir)?.sync_all()?;
        }
        let mut cache = self.ax_tables.write().unwrap();
        cache.retain(|(e, _), _| *e >= bank.epoch().saturating_sub(1));
        log::info!(
            "Ax table authenticated vote={vote} epoch={epoch} root={} address={} at_slot={}",
            cache_key.1,
            ax_epoch_key_address(&vote, epoch),
            bank.slot()
        );
        let keys = cache.entry(cache_key).or_insert(keys).clone();
        log::info!(
            "Ax active cache at_slot={} slots={} bytes={}",
            bank.slot(),
            cache.len() * keys.epoch().slots() as usize,
            cache.len() * keys.epoch().public_table_len()
        );
        Ok(keys)
    }

    /// Return at most one overdue commitment, rotating peers on retries.
    pub fn next_ax_repair(&self, root: Slot, now: Instant) -> Option<(Block, usize)> {
        self.ax_repairs.lock().unwrap().next(root, now)
    }

    pub fn requested_ax_repair(&self, block: Block) -> bool {
        self.ax_repairs
            .lock()
            .unwrap()
            .0
            .get(&block)
            .is_some_and(|(_, attempts)| *attempts != 0)
    }

    /// Called only for an authenticated Notar by the scheduled leader. Replay
    /// verifies again using its own fork's registry and local double Merkle root.
    pub fn store_ax_commitment(&self, block: Block, signature: &AxSignature) -> Result<bool> {
        let index = (block.slot, block.block_id.to_hash());
        if self.ax_commitment_cf.get_bytes(index)?.as_deref() != Some(signature.as_bytes()) {
            self.ax_commitment_cf
                .put_bytes(index, signature.as_bytes())?;
            self.ax_repairs.lock().unwrap().0.remove(&block);
            // The vote may arrive after the last shred.
            if let Some(signal) = self.shred_progress_signal.get() {
                let _ = signal.try_send(());
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Read and reverify a persisted leader vote for replay or a repair reply.
    pub fn ax_commitment(
        &self,
        bank: &Bank,
        leader_vote: Pubkey,
        block: Block,
    ) -> Result<Option<AxSignature>> {
        let slot = block.slot;
        let Some(bytes) = self
            .ax_commitment_cf
            .get_bytes((slot, block.block_id.to_hash()))?
        else {
            return Ok(None);
        };
        let keys = self.ax_keys(
            bank,
            leader_vote,
            bank.epoch_schedule().get_epoch(slot),
            None,
        )?;
        let signature = AxSignature::from_bytes(0, &bytes)
            .and_then(|sig| keys.verify(AxMessage::Notar(block), &sig).map(|()| sig))
            .map_err(|_| BlockstoreError::InvalidBlockCommitment(slot, "invalid leader Notar"))?;
        Ok(Some(signature))
    }

    pub fn has_ax_commitment(
        &self,
        bank: &Bank,
        leader_vote: Pubkey,
        block: Block,
    ) -> Result<bool> {
        self.ax_commitment(bank, leader_vote, block)
            .map(|sig| sig.is_some())
    }

    pub(super) fn ax_block_ready(&self, bank: &Bank) -> Result<bool> {
        let slot = bank.slot();
        let block_id = self
            .get_double_merkle_root(slot, BlockLocation::Original)?
            .ok_or(BlockstoreError::InvalidBlockCommitment(
                slot,
                "missing double Merkle root",
            ))?;
        let block = Block {
            slot,
            block_id: block_id.into(),
        };
        let ready = self.has_ax_commitment(bank, bank.leader().vote_address, block)?;
        let mut repairs = self.ax_repairs.lock().unwrap();
        if ready {
            repairs.0.remove(&block);
            log::info!("Verified Ax leader commitment slot={slot} id={block_id}");
        } else {
            repairs.enqueue(block, Instant::now());
        }
        Ok(ready)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ax_repair_coalesces_replay_retries_and_expires_old_slots() {
        let mut pending = PendingRepairs::default();
        let now = Instant::now();
        let block = Block {
            slot: 3,
            ..Block::default()
        };
        pending.enqueue(block, now);
        pending.enqueue(block, now + GRACE / 2);
        assert_eq!(pending.next(0, now), None);
        assert_eq!(pending.next(0, now + GRACE), Some((block, 0)));
        assert_eq!(pending.next(0, now + GRACE), None);
        assert_eq!(pending.next(0, now + GRACE + RETRY), Some((block, 1)));
        for slot in 4..500 {
            pending.enqueue(
                Block {
                    slot,
                    ..Block::default()
                },
                now,
            );
        }
        assert_eq!(pending.0.len(), MAX_PENDING);
        assert!(pending.0.contains_key(&block));
        assert_eq!(pending.next(500, now + Duration::from_secs(10)), None);
        assert!(pending.0.is_empty());
    }
}
