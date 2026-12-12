//! The scheduled leader's detached Notar vote authenticates the double Merkle
//! root, including the final FEC batch. Keeping it outside the shreds avoids
//! signing a block ID which depends on the signature itself.
use {
    super::{BlockLocation, Blockstore, BlockstoreError, Result},
    agave_votor_messages::{
        ax::{AxEpoch, AxMessage, AxPage, AxSignature},
        consensus_message::Block,
    },
    solana_account::ReadableAccount,
    solana_clock::{Epoch, Slot},
    solana_entry::block_commitment::{ax_epoch_key_address, parse_registered_key},
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    std::{
        collections::{BTreeMap, HashMap},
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

/// Only the next 1,000 slots belong in the verifier cache. Older votes and
/// offline replay read and reauthenticate archived pages on demand.
pub const AX_LOOKAHEAD: Slot = 1_000;

#[derive(Default)]
pub(super) struct PageCache {
    pub(super) pages: HashMap<(Epoch, u32, Hash), Arc<AxPage>>,
    first: Slot,
    last: Slot,
}

impl PageCache {
    fn advance(&mut self, root: Slot) {
        let first = root.saturating_add(1);
        let last = root.saturating_add(AX_LOOKAHEAD);
        if (first, last) == (self.first, self.last) {
            return;
        }
        self.first = first;
        self.last = last;
        self.pages.retain(|_, page| {
            let end = page
                .first_slot()
                .saturating_add(page.slot_count() as u64 - 1);
            if end < first || end > last {
                return false;
            }
            if page.first_slot() < first {
                Arc::make_mut(page).retain_from(first);
            }
            true
        });
    }
}

impl Blockstore {
    pub fn advance_ax_window(&self, root: Slot) {
        self.ax_pages.write().unwrap().advance(root);
    }

    /// Pin the requested page to the root in this bank, even on a cache hit.
    /// Disk pages include the authentication path. In memory keep only the
    /// active rows and the page header after validating that path.
    pub fn ax_page(
        &self,
        bank: &Bank,
        vote: Pubkey,
        slot: Slot,
        received: Option<&[u8]>,
    ) -> io::Result<Arc<AxPage>> {
        let epoch = bank.epoch_schedule().get_epoch(slot);
        let root = registered_root(bank, &vote, epoch)
            .ok_or_else(|| io::Error::other("missing or malformed Ax epoch root"))?;
        let range = epoch_range(bank, epoch)?;
        let page_index = range.page_index(slot).map_err(io::Error::other)?;
        let cache_key = (epoch, page_index, Hash::new_from_array(root));
        if received.is_none()
            && let Some(page) = self.ax_pages.read().unwrap().pages.get(&cache_key)
            && page.first_slot() <= slot
        {
            return Ok(page.clone());
        }
        let dir = self
            .ledger_path
            .join("ax-pages")
            .join(cache_key.2.to_string());
        let path = dir.join(format!("{page_index}.ax-page"));
        let saved;
        let bytes = if let Some(bytes) = received {
            bytes
        } else {
            saved = fs::read(&path)?;
            &saved
        };
        let mut page =
            AxPage::from_bytes(range, root, page_index, bytes).map_err(io::Error::other)?;
        if received.is_some() {
            fs::create_dir_all(&dir)?;
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            tmp.write_all(bytes)?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path).map_err(io::Error::other)?;
            fs::File::open(&dir)?.sync_all()?;
        }
        let mut cache = self.ax_pages.write().unwrap();
        let last = page
            .first_slot()
            .saturating_add(page.slot_count() as u64 - 1);
        if slot < cache.first || last > cache.last {
            return Ok(Arc::new(page));
        }
        if page.first_slot() < cache.first {
            page.retain_from(cache.first);
        }
        let page = Arc::new(page);
        if cache.pages.insert(cache_key, page.clone()).is_none() {
            log::info!(
                "Ax page authenticated vote={vote} epoch={epoch} root={} address={} at_slot={} page={page_index} first={} last={last}",
                cache_key.2,
                ax_epoch_key_address(&vote, epoch),
                bank.slot(),
                page.first_slot(),
            );
            if log::log_enabled!(log::Level::Info) {
                let slots = cache.pages.values().map(|p| p.slot_count()).sum::<usize>();
                let bytes = cache
                    .pages
                    .values()
                    .map(|p| p.public_bytes())
                    .sum::<usize>();
                log::info!(
                    "Ax active cache at_slot={} slots={slots} bytes={bytes}",
                    bank.slot()
                );
            }
        }
        Ok(page)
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
        let keys = self.ax_page(bank, leader_vote, slot, None)?;
        let signature = AxSignature::from_bytes(0, &bytes)
            .and_then(|sig| {
                keys.verify(AxMessage::Notar(block), &sig, &[])
                    .map(|()| sig)
            })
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
