//! Register each successor root one epoch ahead and stream a bounded window of Ax pages.
//! Only the genesis epoch needs a local bootstrap root.
use {
    crate::banking_channels::AxTransactionSender,
    agave_votor::ax_votor::AxVotor,
    agave_votor_messages::ax::{AX_PAGE_SLOTS, AxEpoch, AxEpochPublicKeys, AxSigner},
    rand::{TryRngCore, rngs::OsRng},
    solana_clock::{Epoch, Slot},
    solana_gossip::cluster_info::ClusterInfo,
    solana_ledger::blockstore::{
        Blockstore,
        ax::{AX_LOOKAHEAD, epoch_range, registered_root},
    },
    solana_perf::packet::{BytesPacket, Meta, PACKET_DATA_SIZE, PacketBatch},
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::{Bank, ax_registry::rotation_transaction},
        bank_forks::SharableBanks,
    },
    std::{
        collections::HashSet,
        fs::{self, File},
        io::{self, Read, Seek, SeekFrom, Write},
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    },
};

pub(crate) struct AxService {
    pub directory: PathBuf,
    pub voter: Option<Pubkey>,
    pub ax: Arc<AxVotor>,
    pub blockstore: Arc<Blockstore>,
    pub banks: SharableBanks,
    pub cluster: Arc<ClusterInfo>,
    pub transactions: AxTransactionSender,
    pub exit: Arc<AtomicBool>,
}

fn create_once(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(io::Error::other)?;
    File::open(path.parent().unwrap())?.sync_all()
}

/// Reconstruct a missing public table before the votor locks the current
/// journal. Only the on-chain root can authorize the reconstructed bytes.
pub(crate) fn restore_local_public(bank: &Bank, directory: &Path, vote: Pubkey) -> io::Result<()> {
    let epoch = bank.epoch();
    if directory
        .join(format!("{vote}.{epoch}.ax-public"))
        .try_exists()?
    {
        return Ok(());
    }
    let root = registered_root(bank, &vote, epoch)
        .ok_or_else(|| io::Error::other("missing Ax root for current epoch"))?;
    local_table(
        directory,
        vote,
        epoch,
        epoch_range(bank, epoch)?,
        Some(root),
    )?;
    Ok(())
}

/// A seed and journal are a unit. Only initialize a journal with a fresh
/// seed. Never recreate a missing journal for an existing one-time key.
fn local_table(
    directory: &Path,
    vote: Pubkey,
    epoch: Epoch,
    range: AxEpoch,
    registered: Option<[u8; 32]>,
) -> io::Result<AxEpochPublicKeys> {
    let path = |kind: &str| directory.join(format!("{vote}.{epoch}.ax-{kind}"));
    let seed_path = path("seed");
    let journal = path("journal");
    let public = path("public");
    let signer = if seed_path.try_exists()? {
        let seed = fs::read(&seed_path)?
            .try_into()
            .map_err(|_| io::Error::other("bad Ax seed"))?;
        AxSigner::open(range, seed, &journal).map_err(io::Error::other)?
    } else {
        if registered.is_some() || journal.try_exists()? || public.try_exists()? {
            return Err(io::Error::other("missing Ax seed for existing epoch"));
        }
        let mut seed = [0; 32];
        OsRng.try_fill_bytes(&mut seed).map_err(io::Error::other)?;
        create_once(&seed_path, &seed)?;
        AxSigner::initialize(range, seed, &journal).map_err(io::Error::other)?
    };
    if let Some(root) = registered
        && public.try_exists()?
    {
        let keys = AxEpochPublicKeys::from_bytes(range, root, &fs::read(&public)?)
            .map_err(io::Error::other)?;
        if !signer.matches_public_seed(&keys) {
            return Err(io::Error::other("Ax rotation seed mismatch"));
        }
        return Ok(keys);
    }
    let keys = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .map_err(io::Error::other)?
        .install(|| signer.public_keys());
    if registered.is_some_and(|root| root != keys.root()) {
        return Err(io::Error::other(
            "reconstructed Ax table does not match registered root",
        ));
    }
    if public.try_exists()? {
        AxEpochPublicKeys::from_bytes(range, keys.root(), &fs::read(&public)?)
            .map_err(io::Error::other)?;
    } else {
        create_once(&public, &keys.to_bytes())?;
    }
    Ok(keys)
}

/// A voter's complete table stays local. Precompute the compact proofs once
/// when generating the epoch. Read only pages in the rolling window into RAM.
fn save_pages(
    directory: &Path,
    vote: Pubkey,
    epoch: Epoch,
    keys: &AxEpochPublicKeys,
) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    for page in 0..keys.epoch().page_count() {
        file.write_all(&keys.page_bytes(page).map_err(io::Error::other)?)?;
    }
    file.as_file().sync_all()?;
    file.persist(directory.join(format!("{vote}.{epoch}.ax-pages")))
        .map_err(io::Error::other)?;
    File::open(directory)?.sync_all()
}

fn read_page(
    directory: &Path,
    vote: Pubkey,
    epoch: Epoch,
    range: AxEpoch,
    page: u32,
) -> io::Result<Vec<u8>> {
    let mut file = File::open(directory.join(format!("{vote}.{epoch}.ax-pages")))?;
    let stride = range.page_len(0).map_err(io::Error::other)?;
    file.seek(SeekFrom::Start(
        u64::from(page).saturating_mul(stride as u64),
    ))?;
    let mut bytes = vec![0; range.page_len(page).map_err(io::Error::other)?];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

type PageId = (Epoch, u32);

fn page_at(bank: &Bank, slot: Slot) -> PageId {
    let (epoch, index) = bank.get_epoch_and_slot_index(slot);
    (epoch, (index / u64::from(AX_PAGE_SLOTS)) as u32)
}

/// The right edge rounds down to a complete authenticated page. Even at an
/// epoch boundary a peer cannot be asked for rows beyond root + AX_LOOKAHEAD.
fn window_end(bank: &Bank, root: Slot) -> Slot {
    let schedule = bank.epoch_schedule();
    let next = schedule.get_epoch(root).saturating_add(1);
    let limit = root
        .saturating_add(AX_LOOKAHEAD)
        .min(schedule.get_last_slot_in_epoch(next));
    let (epoch, offset) = schedule.get_epoch_and_slot_index(limit);
    if limit == schedule.get_last_slot_in_epoch(epoch) {
        limit
    } else {
        limit.saturating_sub(offset.saturating_add(1) % u64::from(AX_PAGE_SLOTS))
    }
}

#[derive(Default)]
struct Window {
    ready: HashSet<(PageId, Pubkey)>,
    complete: Option<(PageId, PageId)>,
}

impl AxService {
    pub fn start(self) -> io::Result<JoinHandle<()>> {
        let bank = self.banks.root();
        let epoch = bank.epoch();
        if let Some(vote) = self.voter {
            let root = registered_root(&bank, &vote, epoch)
                .ok_or_else(|| io::Error::other("missing current Ax root"))?;
            let keys = AxEpochPublicKeys::from_bytes(
                epoch_range(&bank, epoch)?,
                root,
                &fs::read(self.directory.join(format!("{vote}.{epoch}.ax-public")))?,
            )
            .map_err(io::Error::other)?;
            save_pages(&self.directory, vote, epoch, &keys)?;
        }
        let mut window = Window::default();
        // Genesis has no previous epoch. Bootstrap the current pages before
        // voting, without making an offline peer a permanent barrier.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.exit.load(Ordering::Relaxed) && !self.sync(&bank, &mut window)? {
            if Instant::now() >= deadline {
                warn!("Waiting for remaining Ax peers in background for epoch {epoch}");
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        drop(bank);
        thread::Builder::new()
            .name("solAxEpoch".into())
            .spawn(move || {
                // Independent of key generation and registration retries.
                thread::scope(|scope| {
                    scope.spawn(|| self.sync_window(window));
                    while !self.exit.load(Ordering::Relaxed) {
                        if let Err(err) = self.run_epoch() {
                            error!("Ax epoch preparation failed: {err}");
                            thread::sleep(Duration::from_secs(1));
                        }
                    }
                });
            })
    }

    fn sync_window(&self, mut window: Window) {
        let mut previous = None;
        while !self.exit.load(Ordering::Relaxed) {
            let bank = self.banks.root();
            if previous != Some(bank.slot()) || window.complete.is_none() {
                if let Err(err) = self.sync(&bank, &mut window) {
                    warn!("Ax window sync failed: {err}");
                }
                previous = Some(bank.slot());
            }
            drop(bank);
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Returns whether the current epoch portion is ready. A short epoch can
    /// enter the window before the successor registration has been rooted.
    fn sync(&self, bank: &Bank, window: &mut Window) -> io::Result<bool> {
        let first_slot = bank.slot().saturating_add(1);
        let last_slot = window_end(bank, bank.slot());
        let first = page_at(bank, first_slot);
        let last = page_at(bank, last_slot);
        self.blockstore.advance_ax_window(bank.slot());
        if window.complete == Some((first, last)) {
            return Ok(true);
        }
        window.complete = None;
        window
            .ready
            .retain(|(page, _)| (first..=last).contains(page));
        // Keep one previous page of signed responses for slightly lagging peers.
        let trailing = page_at(bank, first_slot.saturating_sub(u64::from(AX_PAGE_SLOTS)));
        self.cluster.prune_ax_pages(trailing, last);
        let mut current_ready = true;
        let mut all_ready = true;
        for epoch in first.0..=last.0 {
            let range = epoch_range(bank, epoch)?;
            let low = if epoch == first.0 { first.1 } else { 0 };
            let high = if epoch == last.0 {
                last.1
            } else {
                range.page_count() - 1
            };
            let Some(stakes) = bank.get_rank_map(range.first_slot()) else {
                all_ready = false;
                current_ready &= epoch != bank.epoch();
                continue;
            };
            for (_, voter) in stakes.iter() {
                let vote = voter.vote_account_pubkey;
                if registered_root(bank, &vote, epoch).is_none() {
                    all_ready = false;
                    current_ready &= epoch != bank.epoch();
                    continue;
                }
                for page in low..=high {
                    let id = ((epoch, page), vote);
                    if window.ready.contains(&id) {
                        continue;
                    }
                    let page_slot = range
                        .first_slot()
                        .saturating_add(u64::from(page) * u64::from(AX_PAGE_SLOTS));
                    let slot = first_slot.max(page_slot);
                    let result = if Some(vote) == self.voter {
                        read_page(&self.directory, vote, epoch, range, page).and_then(|bytes| {
                            self.blockstore.ax_page(bank, vote, slot, Some(&bytes))?;
                            self.cluster.publish_ax_page(vote, epoch, page, bytes);
                            Ok(true)
                        })
                    } else if self.blockstore.ax_page(bank, vote, slot, None).is_ok() {
                        Ok(true)
                    } else if let Some(bytes) = self.cluster.pull_ax_page(
                        voter.node_pubkey,
                        vote,
                        epoch,
                        page,
                        range.page_len(page).map_err(io::Error::other)?,
                    ) {
                        self.blockstore
                            .ax_page(bank, vote, slot, Some(&bytes))
                            .map(|_| true)
                    } else {
                        Ok(false)
                    };
                    if matches!(result, Ok(true)) {
                        window.ready.insert(id);
                    } else {
                        if let Err(err) = result {
                            warn!("Rejected Ax page for {vote} epoch={epoch} page={page}: {err}");
                        }
                        all_ready = false;
                        current_ready &= epoch != bank.epoch();
                    }
                }
            }
        }
        if all_ready {
            window.complete = Some((first, last));
            info!(
                "Ax window ready at_slot={} through={last_slot}",
                bank.slot()
            );
        }
        Ok(current_ready)
    }

    fn prepare_next(&self, bank: &Bank, vote: Pubkey, epoch: Epoch) -> io::Result<[u8; 32]> {
        let keys = local_table(
            &self.directory,
            vote,
            epoch,
            epoch_range(bank, epoch)?,
            registered_root(bank, &vote, epoch),
        )?;
        save_pages(&self.directory, vote, epoch, &keys)?;
        info!("Prepared local Ax pages vote={vote} epoch={epoch}");
        Ok(keys.root())
    }

    fn run_epoch(&self) -> io::Result<()> {
        let bank = self.banks.root();
        let epoch = bank.epoch();
        let next = epoch
            .checked_add(1)
            .ok_or_else(|| io::Error::other("epoch overflow"))?;
        let mut rotation = None;
        if let Some(vote) = self.voter {
            let root = self.prepare_next(&bank, vote, next)?;
            if registered_root(&bank, &vote, next).is_none() {
                rotation = Some((vote, root, self.ax.sign_rotation(&bank, root)?));
            }
        }
        drop(bank);
        let mut submitted = None;
        while !self.exit.load(Ordering::Relaxed) {
            let bank = self.banks.root();
            if bank.epoch() != epoch {
                break;
            }
            if let Some((vote, root, proof)) = &rotation {
                if let Some(actual) = registered_root(&bank, vote, next) {
                    if actual != *root {
                        return Err(io::Error::other("on-chain Ax root changed"));
                    }
                    rotation = None;
                } else if submitted.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(2)) {
                    let tx = rotation_transaction(
                        &self.cluster.keypair(),
                        vote,
                        epoch,
                        *root,
                        proof,
                        bank.last_blockhash(),
                    );
                    // This local channel feeds the scheduler after TPU sigverify.
                    tx.verify().map_err(io::Error::other)?;
                    let bytes = wincode::serialize(&tx).map_err(io::Error::other)?;
                    if bytes.len() > PACKET_DATA_SIZE {
                        return Err(io::Error::other(
                            "Ax registration exceeds legacy packet size",
                        ));
                    }
                    let mut meta = Meta::default();
                    meta.size = bytes.len();
                    if bank
                        .get_rank_map(bank.slot())
                        .is_some_and(|map| map.get_rank_for_vote_pubkey(vote).is_some())
                    {
                        meta.flags
                            .insert(solana_perf::packet::PacketFlags::FROM_STAKED_NODE);
                    }
                    let batch = PacketBatch::Single(BytesPacket::new(bytes.into(), meta));
                    self.transactions
                        .send(Arc::new(batch))
                        .map_err(io::Error::other)?;
                    info!(
                        "Ax root submitted vote={vote} epoch={next} tx={} at_slot={}",
                        tx.signatures[0],
                        bank.slot()
                    );
                    submitted = Some(Instant::now());
                }
            }
            drop(bank);
            thread::sleep(Duration::from_millis(500));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_votor_messages::ax::AxMessage,
        solana_account::Account,
        solana_entry::block_commitment::{COMMITMENT_REGISTRY_OWNER, ax_epoch_key_address},
        solana_epoch_schedule::EpochSchedule,
        solana_runtime::genesis_utils::create_genesis_config,
    };

    #[test]
    fn ax_window_never_requests_beyond_the_horizon() {
        let mut config = create_genesis_config(10_000_000).genesis_config;
        config.epoch_schedule = EpochSchedule::custom(10_000, 10_000, false);
        let bank = Bank::new_for_tests(&config);
        for root in 0..20_000 {
            let end = window_end(&bank, root);
            assert!((985..=1_000).contains(&(end - root)));
            assert_ne!(page_at(&bank, end), page_at(&bank, end + 1));
        }
        assert_eq!(window_end(&bank, 0), 991);
        assert_eq!(window_end(&bank, 9_014), 9_999);
        assert_eq!(window_end(&bank, 9_015), 10_015);
        assert_eq!(window_end(&bank, 9_999), 10_991);
    }

    #[test]
    fn ax_local_pages_include_short_final_page() {
        let dir = tempfile::tempdir().unwrap();
        let vote = Pubkey::new_unique();
        let range = AxEpoch::new(100, 50).unwrap();
        let keys = local_table(dir.path(), vote, 2, range, None).unwrap();
        save_pages(dir.path(), vote, 2, &keys).unwrap();
        for page in 0..range.page_count() {
            assert_eq!(
                read_page(dir.path(), vote, 2, range, page).unwrap(),
                keys.page_bytes(page).unwrap()
            );
        }
        assert!(read_page(dir.path(), vote, 2, range, range.page_count()).is_err());
    }

    #[test]
    fn restore_checks_registered_root_and_preserves_used_keys() {
        let dir = tempfile::tempdir().unwrap();
        let vote = Pubkey::new_unique();
        let range = AxEpoch::new(0, 32).unwrap();
        let keys = local_table(dir.path(), vote, 0, range, None).unwrap();
        let path = |kind: &str| dir.path().join(format!("{vote}.0.ax-{kind}"));
        let seed = fs::read(path("seed")).unwrap().try_into().unwrap();
        let mut signer = AxSigner::open(range, seed, path("journal")).unwrap();
        let signature = signer.sign(AxMessage::Skip(1)).unwrap();
        drop(signer);
        let journal = fs::read(path("journal")).unwrap();
        fs::remove_file(path("public")).unwrap();

        let mut config = create_genesis_config(10_000_000).genesis_config;
        config.epoch_schedule = EpochSchedule::custom(32, 32, false);
        config.accounts.insert(
            ax_epoch_key_address(&vote, 0),
            Account {
                owner: COMMITMENT_REGISTRY_OWNER,
                data: keys.root().to_vec(),
                lamports: 1_000_000,
                ..Account::default()
            },
        );
        let bank = Bank::new_for_tests(&config);
        assert!(local_table(dir.path(), vote, 0, range, Some([0; 32])).is_err());
        assert!(!path("public").exists());
        restore_local_public(&bank, dir.path(), vote).unwrap();
        assert_eq!(fs::read(path("public")).unwrap(), keys.to_bytes());
        let mut reopened = AxSigner::open(range, seed, path("journal")).unwrap();
        assert_eq!(reopened.sign(AxMessage::Skip(1)).unwrap(), signature);
        assert_eq!(fs::read(path("journal")).unwrap(), journal);
    }

    #[test]
    fn retries_reuse_pending_root_and_never_reset_a_missing_journal() {
        let dir = tempfile::tempdir().unwrap();
        let vote = Pubkey::new_unique();
        let range = AxEpoch::new(32, 1).unwrap();
        let prepare = |root| local_table(dir.path(), vote, 1, range, root);
        let root = prepare(None).unwrap().root();
        assert_eq!(prepare(None).unwrap().root(), root);
        assert_eq!(prepare(Some(root)).unwrap().root(), root);
        fs::remove_file(dir.path().join(format!("{vote}.1.ax-public"))).unwrap();
        let journal = dir.path().join(format!("{vote}.1.ax-journal"));
        fs::remove_file(&journal).unwrap();
        assert!(prepare(Some(root)).is_err());
        assert!(prepare(None).is_err());
        assert!(!journal.exists());
    }
}
