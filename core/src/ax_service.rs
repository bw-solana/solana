//! Pre-distribute and register Ax keys during the epoch preceding their use.
//! Only the genesis epoch needs a local bootstrap root.
use {
    crate::banking_channels::AxTransactionSender,
    agave_votor::ax_votor::AxVotor,
    agave_votor_messages::ax::{AxEpoch, AxEpochPublicKeys, AxSigner},
    rand::{TryRngCore, rngs::OsRng},
    solana_clock::Epoch,
    solana_gossip::cluster_info::ClusterInfo,
    solana_ledger::blockstore::{
        Blockstore,
        ax::{epoch_range, registered_root},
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
        io::{self, Write},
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

impl AxService {
    pub fn start(self) -> io::Result<JoinHandle<()>> {
        let bank = self.banks.root();
        let epoch = bank.epoch();
        if let Some(vote) = self.voter {
            let keys = self.blockstore.ax_keys(&bank, vote, epoch, None)?;
            self.cluster.publish_ax_table(vote, epoch, keys.to_bytes());
        }
        // A fresh genesis has no preceding epoch. Allow gossip to bootstrap
        // before voting, without making an offline peer a permanent barrier.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.exit.load(Ordering::Relaxed) && !self.sync(&bank, epoch)? {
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
                // Key generation and failed local registrations must never
                // prevent downloading keys needed to verify peer votes.
                thread::scope(|scope| {
                    scope.spawn(|| self.sync_epochs());
                    while !self.exit.load(Ordering::Relaxed) {
                        if let Err(err) = self.run_epoch() {
                            error!("Ax epoch preparation failed: {err}");
                            thread::sleep(Duration::from_secs(1));
                        }
                    }
                });
            })
    }

    fn sync_epochs(&self) {
        let mut ready = HashSet::new();
        while !self.exit.load(Ordering::Relaxed) {
            let bank = self.banks.root();
            let epoch = bank.epoch();
            ready.retain(|&target| target >= epoch);
            for target in [epoch, epoch.saturating_add(1)] {
                if ready.contains(&target) {
                    continue;
                }
                match self.sync(&bank, target) {
                    Ok(true) => {
                        ready.insert(target);
                        info!("All Ax tables ready epoch={target} at_slot={}", bank.slot());
                    }
                    Ok(false) => (),
                    Err(err) => warn!("Ax table sync failed for epoch {target}: {err}"),
                }
            }
            drop(bank);
            thread::sleep(Duration::from_millis(if ready.len() == 2 {
                500
            } else {
                100
            }));
        }
    }

    /// Resolve stake membership from the bank. No table supplied by a peer
    /// becomes usable until it hashes to the registered root for that voter.
    fn sync(&self, bank: &Bank, epoch: Epoch) -> io::Result<bool> {
        let range = epoch_range(bank, epoch)?;
        let Some(stakes) = bank.get_rank_map(range.first_slot()) else {
            return Ok(false);
        };
        let mut complete = true;
        for (_, voter) in stakes.iter() {
            let vote = voter.vote_account_pubkey;
            if registered_root(bank, &vote, epoch).is_none() {
                complete = false;
                continue;
            }
            if self.blockstore.ax_keys(bank, vote, epoch, None).is_ok() {
                continue;
            }
            if Some(vote) == self.voter {
                // A missing local table can be in the process of being
                // restored. Continue polling the other voters in this epoch.
                let path = self.directory.join(format!("{vote}.{epoch}.ax-public"));
                if fs::read(path)
                    .and_then(|bytes| self.blockstore.ax_keys(bank, vote, epoch, Some(&bytes)))
                    .is_err()
                {
                    complete = false;
                }
            } else if let Some(bytes) =
                self.cluster
                    .pull_ax_table(voter.node_pubkey, vote, epoch, range.public_table_len())
            {
                if let Err(err) = self.blockstore.ax_keys(bank, vote, epoch, Some(&bytes)) {
                    warn!("Rejected Ax gossip table for {vote} epoch {epoch}: {err}");
                    complete = false;
                }
            } else {
                complete = false;
            }
        }
        Ok(complete)
    }

    fn prepare_next(&self, bank: &Bank, vote: Pubkey, epoch: Epoch) -> io::Result<[u8; 32]> {
        let keys = local_table(
            &self.directory,
            vote,
            epoch,
            epoch_range(bank, epoch)?,
            registered_root(bank, &vote, epoch),
        )?;
        self.cluster.publish_ax_table(vote, epoch, keys.to_bytes());
        info!("Ax table available on gossip vote={vote} epoch={epoch}");
        Ok(keys.root())
    }

    fn run_epoch(&self) -> io::Result<()> {
        let bank = self.banks.root();
        let epoch = bank.epoch();
        let next = epoch
            .checked_add(1)
            .ok_or_else(|| io::Error::other("epoch overflow"))?;
        self.cluster.prune_ax_tables(epoch.saturating_sub(1));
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
