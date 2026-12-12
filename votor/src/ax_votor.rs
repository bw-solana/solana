//! Ax vote transport and authentication against the rooted bank’s Ax registry.

use {
    agave_bls_sigverify::bls_sigverifier::MAX_VOTE_SLOT_DISTANCE_FROM_ROOT,
    agave_votor_messages::{
        ax::{
            AX_FALLBACK_PROOF_BYTES, AX_REVEAL_SIGNATURE_BYTES, AX_WOTS_SIGNATURE_BYTES,
            AxEpochPublicKeys, AxMessage, AxSignature, AxSigner,
        },
        consensus_message::{Block, BlockId},
    },
    agave_votor_transport::endpoint::{Datagram, EgressMessage},
    bytes::Bytes,
    crossbeam_channel::{Receiver, Sender, bounded},
    parking_lot::Mutex,
    solana_clock::{Epoch, Slot},
    solana_hash::Hash,
    solana_ledger::{
        blockstore::{
            Blockstore,
            ax::{epoch_range, registered_root},
        },
        leader_schedule_cache::LeaderScheduleCache,
    },
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    std::{
        collections::{BTreeMap, VecDeque},
        fs, io,
        path::PathBuf,
        sync::Arc,
        time::{Duration, Instant},
    },
    tokio::sync::mpsc,
};

const WIRE_MAGIC: &[u8] = b"Ax\x02";
const WIRE_HEADER_LEN: usize = WIRE_MAGIC.len() + 2 + 2 + 1 + 8 + 1;
const MAX_PACKET_LEN: usize =
    WIRE_HEADER_LEN + 32 + AX_WOTS_SIGNATURE_BYTES + AX_FALLBACK_PROOF_BYTES;
const MAX_PARENT_READY_LOOKAHEAD: Slot = 40;
const OWN_QUEUE_CAPACITY: usize = 1024;
const MAX_FLUSH_MESSAGES: usize = 64;

// QUIC authenticates the requesting peer. A request never carries stake or
// a return address. The response is the original leader's normal Notar packet.
const REPAIR_MAGIC: &[u8] = b"AxR\x02";

fn repair_request(block: Block, version: u16) -> Bytes {
    Bytes::from(
        [
            REPAIR_MAGIC,
            &version.to_le_bytes(),
            &block.slot.to_le_bytes(),
            block.block_id.as_bytes(),
        ]
        .concat(),
    )
}

fn decode_repair(bytes: &[u8], version: u16) -> Option<Block> {
    let bytes = bytes
        .strip_prefix(REPAIR_MAGIC)?
        .strip_prefix(version.to_le_bytes().as_slice())?;
    let (slot, id) = bytes.split_first_chunk::<8>()?;
    Some(Block {
        slot: Slot::from_le_bytes(*slot),
        block_id: Hash::new_from_array(id.try_into().ok()?).into(),
    })
}

// Bound both database reads and responses, even across many authenticated peers.
#[derive(Default)]
struct RepairBudget {
    window: Option<Instant>,
    total: u32,
    peers: BTreeMap<Pubkey, u32>,
}

impl RepairBudget {
    fn admit(&mut self, peer: Pubkey, now: Instant) -> bool {
        if self
            .window
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(1))
        {
            self.window = Some(now);
            self.total = 0;
            self.peers.clear();
        }
        if self.total >= 64 {
            return false;
        }
        let count = self.peers.entry(peer).or_default();
        if *count >= 16 {
            return false;
        }
        *count = count.saturating_add(1);
        self.total = self.total.saturating_add(1);
        true
    }
}

#[derive(Clone, Copy)]
pub(crate) struct VerifiedAxMessage {
    pub(crate) message: AxMessage,
    pub(crate) rank: u16,
    pub(crate) ordinal: u8,
    pub(crate) is_own: bool,
    pub(crate) stake: u64,
    pub(crate) total_stake: u64,
}

struct AxPacket<'a> {
    rank: u16,
    message: AxMessage,
    signature: AxSignature,
    // The signature recovers the leaf. Only fallback and skip messages need
    // a path from that leaf to the root in the authenticated slot row.
    proof: &'a [u8],
}

impl<'a> AxPacket<'a> {
    fn encode(&self, shred_version: u16) -> Bytes {
        let (tag, slot, block_id) = match self.message {
            AxMessage::Notar(block) => (1, block.slot, Some(block.block_id)),
            AxMessage::NotarFallback(block) => (2, block.slot, Some(block.block_id)),
            AxMessage::Finalize(slot) => (3, slot, None),
            AxMessage::Skip(slot) => (4, slot, None),
            AxMessage::SkipFallback(slot) => (5, slot, None),
            AxMessage::NotarApproval(block) => (6, block.slot, Some(block.block_id)),
            AxMessage::NotarFallbackApproval(block) => (7, block.slot, Some(block.block_id)),
            AxMessage::SkipApproval(slot) => (8, slot, None),
        };
        let block_id_len = block_id.as_ref().map_or(0, |id| id.as_bytes().len());
        let mut bytes = Vec::with_capacity(
            WIRE_HEADER_LEN
                .saturating_add(block_id_len)
                .saturating_add(self.signature.as_bytes().len())
                .saturating_add(self.proof.len()),
        );
        bytes.extend_from_slice(WIRE_MAGIC);
        bytes.extend_from_slice(&shred_version.to_le_bytes());
        bytes.extend_from_slice(&self.rank.to_le_bytes());
        bytes.push(tag);
        bytes.extend_from_slice(&slot.to_le_bytes());
        if let Some(block_id) = block_id {
            bytes.extend_from_slice(block_id.as_bytes());
        }
        bytes.push(self.signature.ordinal());
        bytes.extend_from_slice(self.signature.as_bytes());
        bytes.extend_from_slice(self.proof);
        Bytes::from(bytes)
    }

    fn decode(bytes: &'a [u8], shred_version: u16) -> Option<Self> {
        if bytes.len() > MAX_PACKET_LEN {
            return None;
        }
        let bytes = bytes
            .strip_prefix(WIRE_MAGIC)?
            .strip_prefix(shred_version.to_le_bytes().as_slice())?;
        let (rank, bytes) = bytes.split_first_chunk::<2>()?;
        let (&tag, bytes) = bytes.split_first()?;
        let (slot, mut bytes) = bytes.split_first_chunk::<8>()?;
        let slot = Slot::from_le_bytes(*slot);
        let message = match tag {
            1 | 2 | 6 | 7 => {
                let (id, rest) = bytes.split_first_chunk::<32>()?;
                bytes = rest;
                let block = Block {
                    slot,
                    block_id: BlockId::from(Hash::new_from_array(*id)),
                };
                match tag {
                    1 => AxMessage::Notar(block),
                    2 => AxMessage::NotarFallback(block),
                    6 => AxMessage::NotarApproval(block),
                    _ => AxMessage::NotarFallbackApproval(block),
                }
            }
            3 => AxMessage::Finalize(slot),
            4 => AxMessage::Skip(slot),
            5 => AxMessage::SkipFallback(slot),
            8 => AxMessage::SkipApproval(slot),
            _ => return None,
        };
        let (&ordinal, body) = bytes.split_first()?;
        let expected_signature_len = if message.block().is_some() {
            AX_WOTS_SIGNATURE_BYTES
        } else {
            AX_REVEAL_SIGNATURE_BYTES
        };
        let (signature, proof) = body.split_at_checked(expected_signature_len)?;
        if proof.len() != message.proof_len() {
            return None;
        }
        Some(Self {
            rank: u16::from_le_bytes(*rank),
            message,
            signature: AxSignature::from_bytes(ordinal, signature).ok()?,
            proof,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
struct AxBroadcast {
    bytes: Bytes,
    proof_len: usize,
}

#[derive(Default)]
struct AxOutbox {
    root_slot: Slot,
    sent: BTreeMap<Slot, Vec<AxBroadcast>>,
    pending_local: VecDeque<VerifiedAxMessage>,
    pending_remote: VecDeque<(Slot, AxBroadcast)>,
}

impl AxOutbox {
    fn prune(&mut self, root_slot: Slot) {
        if root_slot <= self.root_slot {
            return;
        }
        self.root_slot = root_slot;
        self.sent = self.sent.split_off(&root_slot);
        self.pending_local
            .retain(|item| item.message.slot() >= root_slot);
        self.pending_remote.retain(|(slot, _)| *slot >= root_slot);
    }

    fn enqueue(&mut self, item: VerifiedAxMessage, bytes: Bytes) {
        let slot = item.message.slot();
        if slot < self.root_slot
            || slot
                > self
                    .root_slot
                    .saturating_add(MAX_VOTE_SLOT_DISTANCE_FROM_ROOT)
        {
            return;
        }
        let sent = self.sent.entry(slot).or_default();
        let packet = AxBroadcast {
            bytes,
            proof_len: item.message.proof_len(),
        };
        if sent.contains(&packet) {
            return;
        }
        sent.push(packet.clone());
        self.pending_local.push_back(item);
        self.pending_remote.push_back((slot, packet));
    }

    fn refresh(&mut self) {
        // Finish the previous round before queueing another one. This keeps later
        // packets reachable when the QUIC queue can only accept part of a round.
        if self.pending_remote.is_empty() {
            self.pending_remote
                .extend(self.sent.iter().flat_map(|(&slot, packets)| {
                    packets.iter().cloned().map(move |packet| (slot, packet))
                }));
        }
    }

    fn flush(&mut self, local: &Sender<VerifiedAxMessage>, remote: &mpsc::Sender<EgressMessage>) {
        for _ in 0..MAX_FLUSH_MESSAGES {
            let Some(&item) = self.pending_local.front() else {
                break;
            };
            if local.try_send(item).is_err() {
                break;
            }
            self.pending_local.pop_front();
        }
        for _ in 0..MAX_FLUSH_MESSAGES {
            let Some((slot, packet)) = self.pending_remote.front() else {
                break;
            };
            if remote
                .try_send(EgressMessage::Broadcast(packet.bytes.clone()))
                .is_err()
            {
                break;
            }
            if packet.proof_len != 0 {
                // Count each successful handoff to QUIC, including refreshes.
                log::info!(
                    "Ax fallback broadcast slot={slot} proof_bytes={}",
                    packet.proof_len
                );
            }
            self.pending_remote.pop_front();
        }
    }
}

pub struct AxVotor {
    directory: PathBuf,
    vote_account: Option<Pubkey>,
    shred_version: u16,
    egress: mpsc::Sender<EgressMessage>,
    own_sender: Sender<VerifiedAxMessage>,
    own_receiver: Receiver<VerifiedAxMessage>,
    signers: Mutex<BTreeMap<Epoch, AxSigner>>,
    blockstore: Arc<Blockstore>,
    leaders: Arc<LeaderScheduleCache>,
    outbox: Mutex<AxOutbox>,
    repair_budget: Mutex<RepairBudget>,
}

impl AxVotor {
    pub fn new(
        directory: PathBuf,
        blockstore: Arc<Blockstore>,
        leaders: Arc<LeaderScheduleCache>,
        vote_account: Option<Pubkey>,
        shred_version: u16,
        egress: mpsc::Sender<EgressMessage>,
    ) -> io::Result<Self> {
        if !directory.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Ax key directory is missing",
            ));
        }
        let (own_sender, own_receiver) = bounded(OWN_QUEUE_CAPACITY);
        Ok(Self {
            directory,
            vote_account,
            shred_version,
            egress,
            own_sender,
            own_receiver,
            signers: Mutex::default(),
            blockstore,
            leaders,
            outbox: Mutex::default(),
            repair_budget: Mutex::default(),
        })
    }

    /// A Notar by the scheduled leader doubles as its block commitment.
    /// A different staked validator's Notar counts as a vote only.
    fn record_leader_vote(
        &self,
        bank: &Bank,
        vote_account: Pubkey,
        message: AxMessage,
        signature: &AxSignature,
    ) -> io::Result<bool> {
        if let AxMessage::Notar(block) = message
            && let Some(leader) = self.leaders.slot_leader_at(block.slot, Some(bank))
            && leader.vote_address == vote_account
        {
            let fresh = self
                .blockstore
                .store_ax_commitment(block, signature)
                .map_err(io::Error::other)?;
            if fresh && self.vote_account == Some(vote_account) {
                log::info!(
                    "Signed Ax leader commitment slot={} id={}",
                    block.slot,
                    block.block_id
                );
            }
            return Ok(fresh);
        }
        Ok(false)
    }

    pub(crate) fn has_commitment(&self, bank: &Bank, block: Block) -> bool {
        self.leaders
            .slot_leader_at(block.slot, Some(bank))
            .is_some_and(|leader| {
                self.blockstore
                    .has_ax_commitment(bank, leader.vote_address, block)
                    .unwrap_or(false)
            })
    }

    pub fn sign_rotation(&self, bank: &Bank, next_root: [u8; 32]) -> io::Result<Vec<u8>> {
        let vote = self
            .vote_account
            .ok_or_else(|| io::Error::other("no local Ax voter"))?;
        let keys = self.local_keys(bank, vote)?;
        let mut signers = self.signers.lock();
        let signer = self.signer(bank, vote, bank.epoch(), &mut signers)?;
        signer
            .sign_rotation_with_keys(&keys, next_root)
            .map_err(io::Error::other)
    }

    fn path(&self, vote_account: Pubkey, epoch: Epoch, kind: &str) -> PathBuf {
        self.directory
            .join(format!("{vote_account}.{epoch}.ax-{kind}"))
    }

    /// Transiently load our own table for startup validation and rotation.
    /// Regular signing and verification use only the authenticated page.
    fn local_keys(&self, bank: &Bank, vote: Pubkey) -> io::Result<AxEpochPublicKeys> {
        let epoch = bank.epoch();
        let root = registered_root(bank, &vote, epoch)
            .ok_or_else(|| io::Error::other("missing or malformed local Ax root"))?;
        let bytes = fs::read(self.path(vote, epoch, "public"))?;
        AxEpochPublicKeys::from_bytes(epoch_range(bank, epoch)?, root, &bytes)
            .map_err(io::Error::other)
    }

    fn signer<'a>(
        &self,
        bank: &Bank,
        vote_account: Pubkey,
        epoch: Epoch,
        signers: &'a mut BTreeMap<Epoch, AxSigner>,
    ) -> io::Result<&'a mut AxSigner> {
        signers.retain(|epoch, _| *epoch >= bank.epoch());
        match signers.entry(epoch) {
            std::collections::btree_map::Entry::Occupied(entry) => Ok(entry.into_mut()),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let seed = fs::read(self.path(vote_account, epoch, "seed"))?
                    .try_into()
                    .map_err(|_| io::Error::other("expected a 32-byte Ax epoch seed"))?;
                let signer = AxSigner::open(
                    epoch_range(bank, epoch)?,
                    seed,
                    self.path(vote_account, epoch, "journal"),
                )
                .map_err(io::Error::other)?;
                Ok(entry.insert(signer))
            }
        }
    }

    /// Checks the local voter's pinned public table, seed, and locked signing journal at startup.
    pub fn validate_local(&self, bank: &Bank) -> io::Result<()> {
        if let Some(vote_account) = self.vote_account {
            let keys = self.local_keys(bank, vote_account)?;
            let mut signers = self.signers.lock();
            let signer = self.signer(bank, vote_account, bank.epoch(), &mut signers)?;
            if !signer.matches_public_seed(&keys) {
                return Err(io::Error::other(
                    "Ax signer does not match the epoch public table",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn receiver(&self) -> Receiver<VerifiedAxMessage> {
        self.own_receiver.clone()
    }

    /// Called on a bounded cadence by the consensus service. Try a different
    /// ranked validator on each retry in case the leader is unavailable.
    pub(crate) fn repair_missing(&self, bank: &Bank, node: Pubkey, now: Instant) {
        let Some((block, attempt)) = self.blockstore.next_ax_repair(bank.slot(), now) else {
            return;
        };
        let Some(stakes) = bank.get_rank_map(bank.slot()) else {
            return;
        };
        let peers: Vec<_> = stakes
            .iter()
            .map(|(_, voter)| voter.node_pubkey)
            .filter(|peer| *peer != node)
            .collect();
        let index = attempt.wrapping_add(block.slot as usize);
        if let Some(index) = index.checked_rem(peers.len()) {
            let _ = self.egress.try_send(EgressMessage::Unicast {
                peer: peers[index],
                message: repair_request(block, self.shred_version),
            });
        }
    }

    fn reply_to_repair(&self, bank: &Bank, peer: Pubkey, block: Block) -> Option<()> {
        if block.slot.abs_diff(bank.slot()) > MAX_VOTE_SLOT_DISTANCE_FROM_ROOT
            || !self.repair_budget.lock().admit(peer, Instant::now())
        {
            return None;
        }
        let leader = self.leaders.slot_leader_at(block.slot, Some(bank))?;
        let rank = *bank
            .get_rank_map(block.slot)?
            .get_rank_for_vote_pubkey(&leader.vote_address)?;
        let signature = self
            .blockstore
            .ax_commitment(bank, leader.vote_address, block)
            .ok()??;
        let packet = AxPacket {
            rank,
            message: AxMessage::Notar(block),
            signature,
            proof: &[],
        };
        self.egress
            .try_send(EgressMessage::Unicast {
                peer,
                message: packet.encode(self.shred_version),
            })
            .ok()
    }

    pub(crate) fn verify(
        &self,
        bank: &Bank,
        highest_parent_ready: Slot,
        datagram: &Datagram,
    ) -> Option<VerifiedAxMessage> {
        let bytes = &datagram.message;
        if let Some(block) = decode_repair(bytes, self.shred_version) {
            let _ = self.reply_to_repair(bank, datagram.peer_pubkey, block);
            return None;
        }
        let packet = AxPacket::decode(bytes, self.shred_version)?;
        let slot = packet.message.slot();
        if !Self::admit_slot(slot, bank.slot(), highest_parent_ready) {
            return None;
        }
        let stakes = bank.get_rank_map(slot)?;
        let entry = stakes.get_pubkey_stake_entry(packet.rank.into())?;
        let page = self
            .blockstore
            .ax_page(bank, entry.vote_account_pubkey, slot, None)
            .ok()?;
        page.verify(packet.message, &packet.signature, packet.proof)
            .ok()?;
        // A repaired commitment is for a lagging node. Do not amplify the
        // unicast exchange into another cluster-wide broadcast.
        let repaired = matches!(packet.message, AxMessage::Notar(block)
            if self.blockstore.requested_ax_repair(block));
        if self
            .record_leader_vote(
                bank,
                entry.vote_account_pubkey,
                packet.message,
                &packet.signature,
            )
            .ok()?
            && !repaired
        {
            // Forward the authenticated leader's exact vote once. This gives
            // peers a second path when a direct QUIC datagram goes missing.
            // Repeated copies are deduplicated by block ID and voter rank.
            let _ = self
                .egress
                .try_send(EgressMessage::Broadcast(bytes.clone()));
        }
        Some(VerifiedAxMessage {
            message: packet.message,
            rank: packet.rank,
            ordinal: packet.signature.ordinal(),
            is_own: self.vote_account == Some(entry.vote_account_pubkey),
            stake: entry.stake.get().get(),
            total_stake: stakes.total_stake().get().get(),
        })
    }

    fn admit_slot(slot: Slot, root: Slot, highest_parent_ready: Slot) -> bool {
        let last = highest_parent_ready
            .max(root)
            .saturating_add(MAX_PARENT_READY_LOOKAHEAD)
            .min(root.saturating_add(MAX_VOTE_SLOT_DISTANCE_FROM_ROOT));
        (root..=last).contains(&slot)
    }

    pub(crate) fn publish(&self, bank: &Bank, node: &Pubkey, message: AxMessage) -> io::Result<()> {
        let Some(vote_account) = self.vote_account else {
            return Ok(());
        };
        let slot = message.slot();
        if slot < bank.slot() || slot > bank.slot().saturating_add(MAX_VOTE_SLOT_DISTANCE_FROM_ROOT)
        {
            return Ok(());
        }
        let stakes = bank
            .get_rank_map(slot)
            .ok_or_else(|| io::Error::other("missing epoch stake"))?;
        let rank = *stakes
            .get_rank_for_vote_pubkey(&vote_account)
            .ok_or_else(|| io::Error::other("local Ax voter has no epoch stake"))?;
        let entry = stakes
            .get_pubkey_stake_entry(rank.into())
            .ok_or_else(|| io::Error::other("local Ax voter has no ranked stake"))?;
        if entry.node_pubkey != *node {
            return Err(io::Error::other(
                "local Ax voter does not belong to the validator identity",
            ));
        }
        let epoch = bank.epoch_schedule().get_epoch(slot);
        let page = self.blockstore.ax_page(bank, vote_account, slot, None)?;
        let mut signers = self.signers.lock();
        let signer = self.signer(bank, vote_account, epoch, &mut signers)?;
        if !page.matches_signer(signer) {
            return Err(io::Error::other(
                "Ax signer does not match the authenticated page",
            ));
        }
        let signature = signer.sign(message).map_err(io::Error::other)?;
        let proof = signer
            .fallback_proof(message, signature.ordinal())
            .map_err(io::Error::other)?;
        drop(signers);
        page.verify(message, &signature, &proof)
            .map_err(io::Error::other)?;
        self.record_leader_vote(bank, vote_account, message, &signature)?;

        let ordinal = signature.ordinal();
        let bytes = AxPacket {
            rank,
            message,
            signature,
            proof: &proof,
        }
        .encode(self.shred_version);
        let verified = VerifiedAxMessage {
            message,
            rank,
            ordinal,
            is_own: true,
            stake: entry.stake.get().get(),
            total_stake: stakes.total_stake().get().get(),
        };
        let mut outbox = self.outbox.lock();
        outbox.prune(bank.slot());
        outbox.enqueue(verified, bytes);
        outbox.flush(&self.own_sender, &self.egress);
        Ok(())
    }

    pub(crate) fn prune(&self, root_slot: Slot) {
        self.outbox.lock().prune(root_slot);
    }

    pub(crate) fn flush_pending(&self) {
        self.outbox.lock().flush(&self.own_sender, &self.egress);
    }

    pub(crate) fn refresh(&self, root_slot: Slot) {
        let mut outbox = self.outbox.lock();
        outbox.prune(root_slot);
        outbox.refresh();
        outbox.flush(&self.own_sender, &self.egress);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ax_peers(
        dir: &std::path::Path,
    ) -> (
        Bank,
        Pubkey,
        AxVotor,
        AxVotor,
        mpsc::Receiver<EgressMessage>,
    ) {
        use {
            agave_votor_messages::ax::AxEpoch,
            solana_account::Account,
            solana_entry::block_commitment::{COMMITMENT_REGISTRY_OWNER, ax_epoch_key_address},
            solana_epoch_schedule::EpochSchedule,
            solana_runtime::genesis_utils::{
                ValidatorVoteKeypairs, create_genesis_config_with_vote_accounts,
            },
            solana_signer::Signer,
        };
        let validators = [ValidatorVoteKeypairs::new_rand()];
        let vote = validators[0].vote_keypair.pubkey();
        let mut config = create_genesis_config_with_vote_accounts(
            10_000_000_000,
            &validators,
            vec![1_000_000_000],
        )
        .genesis_config;
        config.epoch_schedule = EpochSchedule::custom(32, 32, false);
        // Neither Votor has a local epoch table. The sender holds a seed and
        // a journal. Both peers receive just the first authenticated page.
        fs::write(dir.join(format!("{vote}.0.ax-seed")), [7; 32]).unwrap();
        let keys = AxSigner::initialize(
            AxEpoch::new(0, 32).unwrap(),
            [7; 32],
            dir.join(format!("{vote}.0.ax-journal")),
        )
        .unwrap()
        .public_keys();
        config.accounts.insert(
            ax_epoch_key_address(&vote, 0),
            Account {
                lamports: 10_000_000,
                owner: COMMITMENT_REGISTRY_OWNER,
                data: keys.root().to_vec(),
                ..Default::default()
            },
        );
        let bank = Bank::new_for_tests(&config);
        let leaders = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        let make_votor = |name: &str, voter: Option<Pubkey>| {
            let store = Arc::new(Blockstore::open(&dir.join(name)).unwrap());
            store
                .ax_page(&bank, vote, 0, Some(&keys.page_bytes(0).unwrap()))
                .unwrap();
            let (tx, rx) = mpsc::channel(4);
            (
                AxVotor::new(dir.to_path_buf(), store, leaders.clone(), voter, 9, tx).unwrap(),
                rx,
            )
        };
        let (server, rx) = make_votor("server", Some(vote));
        let (client, _) = make_votor("client", None);
        (
            bank,
            validators[0].node_keypair.pubkey(),
            server,
            client,
            rx,
        )
    }

    #[test]
    fn ax_only_fallback_and_skip_packets_require_merkle_proofs() {
        let dir = tempfile::tempdir().unwrap();
        let (bank, node, server, client, mut rx) = ax_peers(dir.path());
        let block = Block::new_unique(1);
        for message in [
            AxMessage::Notar(block),
            AxMessage::Finalize(block.slot),
            AxMessage::NotarApproval(block),
            AxMessage::NotarFallback(Block::new_unique(2)),
            AxMessage::NotarFallbackApproval(Block::new_unique(2)),
            AxMessage::Skip(3),
            AxMessage::SkipFallback(3),
            AxMessage::SkipApproval(3),
        ] {
            server.publish(&bank, &node, message).unwrap();
            let EgressMessage::Broadcast(bytes) = rx.try_recv().unwrap() else {
                panic!("expected a broadcast vote");
            };
            let packet = AxPacket::decode(&bytes, 9).unwrap();
            let mut datagram = Datagram {
                peer_pubkey: node,
                peer_address: "127.0.0.1:1234".parse().unwrap(),
                message: bytes.clone(),
            };
            assert_eq!(client.verify(&bank, 0, &datagram).unwrap().message, message);
            if matches!(
                message,
                AxMessage::Notar(_) | AxMessage::Finalize(_) | AxMessage::NotarApproval(_)
            ) {
                assert!(packet.proof.is_empty());
                continue;
            }
            assert_eq!(packet.proof.len(), 128);
            let mut tampered = bytes.to_vec();
            *tampered.last_mut().unwrap() ^= 1;
            datagram.message = tampered.into();
            assert!(client.verify(&bank, 0, &datagram).is_none());
            datagram.message = bytes.slice(..bytes.len().checked_sub(packet.proof.len()).unwrap());
            assert!(client.verify(&bank, 0, &datagram).is_none());
        }
        // The second page hasn't arrived yet, so the signer must wait.
        assert!(
            server
                .publish(&bank, &node, AxMessage::Finalize(16))
                .is_err()
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn ax_repair_unicasts_and_reauthenticates_original_leader_vote() {
        let dir = tempfile::tempdir().unwrap();
        let (bank, node, server, client, mut rx) = ax_peers(dir.path());
        let block = Block::new_unique(1);
        server
            .publish(&bank, &node, AxMessage::Notar(block))
            .unwrap();
        let EgressMessage::Broadcast(original) = rx.try_recv().unwrap() else {
            panic!("expected a leader broadcast");
        };
        let request = Datagram {
            peer_pubkey: Pubkey::new_unique(),
            peer_address: "127.0.0.1:1234".parse().unwrap(),
            message: repair_request(block, 9),
        };
        assert!(server.verify(&bank, 0, &request).is_none());
        let EgressMessage::Unicast { peer, message } = rx.try_recv().unwrap() else {
            panic!("expected a unicast repair response");
        };
        assert_eq!(peer, request.peer_pubkey);
        assert_eq!(original, message);
        let mut tampered = message.to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        let mut reply = Datagram {
            peer_pubkey: Pubkey::new_unique(),
            peer_address: "127.0.0.1:1235".parse().unwrap(),
            message: tampered.into(),
        };
        assert!(client.verify(&bank, 0, &reply).is_none());
        assert!(!client.has_commitment(&bank, block));
        reply.message = message;
        assert_eq!(
            client.verify(&bank, 0, &reply).unwrap().message,
            AxMessage::Notar(block)
        );
        assert!(client.has_commitment(&bank, block));
    }

    #[test]
    fn ax_repair_requests_are_distinct_exact_and_rate_limited() {
        let block = Block::new_unique(42);
        let bytes = repair_request(block, 9);
        assert_eq!(decode_repair(&bytes, 9), Some(block));
        assert_eq!(decode_repair(&bytes, 8), None);
        assert_eq!(decode_repair(&bytes[..45], 9), None);
        assert_eq!(decode_repair(&[bytes.as_ref(), &[0]].concat(), 9), None);
        assert!(AxPacket::decode(&bytes, 9).is_none());

        let now = Instant::now();
        let mut budget = RepairBudget::default();
        let peer = Pubkey::new_unique();
        for _ in 0..16 {
            assert!(budget.admit(peer, now));
        }
        assert!(!budget.admit(peer, now));
        for _ in 16..64 {
            assert!(budget.admit(Pubkey::new_unique(), now));
        }
        assert!(!budget.admit(Pubkey::new_unique(), now));
        assert!(budget.admit(peer, now + Duration::from_secs(1)));
    }

    #[test]
    fn ax_packets_round_trip_with_exact_signature_lengths() {
        const VERSION: u16 = 42;
        let block = Block {
            slot: 123,
            block_id: Hash::new_from_array([7; 32]).into(),
        };
        for (message, ordinal) in [
            (AxMessage::Notar(block), 0),
            (AxMessage::NotarFallback(block), 2),
            (AxMessage::NotarApproval(block), 0),
            (AxMessage::NotarFallbackApproval(block), 3),
            (AxMessage::Finalize(block.slot), 0),
            (AxMessage::Skip(block.slot), 0),
            (AxMessage::SkipFallback(block.slot), 0),
            (AxMessage::SkipApproval(block.slot), 0),
        ] {
            let signature_len = if message.block().is_some() {
                AX_WOTS_SIGNATURE_BYTES
            } else {
                AX_REVEAL_SIGNATURE_BYTES
            };
            let packet = AxPacket {
                rank: 222,
                message,
                signature: AxSignature::from_bytes(ordinal, &vec![8; signature_len]).unwrap(),
                proof: &[7; AX_FALLBACK_PROOF_BYTES][..message.proof_len()],
            };
            let bytes = packet.encode(VERSION);
            assert!(bytes.len() <= MAX_PACKET_LEN);
            let decoded = AxPacket::decode(&bytes, VERSION).unwrap();
            assert_eq!(decoded.rank, packet.rank);
            assert_eq!(decoded.message, message);
            assert_eq!(decoded.signature, packet.signature);
            assert_eq!(decoded.proof, packet.proof);
            assert!(AxPacket::decode(&bytes, 99).is_none());
            let mut legacy = bytes.to_vec();
            legacy[2] = 1;
            assert!(AxPacket::decode(&legacy, VERSION).is_none());
            assert!(AxPacket::decode(&bytes[..bytes.len().saturating_sub(1)], VERSION).is_none());
            let mut trailing = bytes.to_vec();
            trailing.push(0);
            assert!(AxPacket::decode(&trailing, VERSION).is_none());
        }

        let wrong_signature_kind = AxPacket {
            rank: 222,
            message: AxMessage::Notar(block),
            signature: AxSignature::from_bytes(0, &[0; AX_REVEAL_SIGNATURE_BYTES]).unwrap(),
            proof: &[],
        };
        assert!(AxPacket::decode(&wrong_signature_kind.encode(VERSION), VERSION).is_none());
    }

    #[test]
    fn ax_admits_approval_for_the_root_slot() {
        assert!(AxVotor::admit_slot(100, 100, 105));
        assert!(!AxVotor::admit_slot(99, 100, 105));
        assert!(AxVotor::admit_slot(145, 100, 105));
        assert!(!AxVotor::admit_slot(146, 100, 105));
        assert!(!AxVotor::admit_slot(40_000, 100, 40_000));
    }

    fn own_approval(slot: Slot) -> VerifiedAxMessage {
        VerifiedAxMessage {
            message: AxMessage::SkipApproval(slot),
            rank: 0,
            ordinal: 0,
            is_own: true,
            stake: 1,
            total_stake: 1,
        }
    }

    #[test]
    fn ax_outbox_drains_saturated_queues_and_bounds_refresh_rounds() {
        let (local_tx, local_rx) = bounded(1);
        let (remote_tx, mut remote_rx) = mpsc::channel(1);
        let mut outbox = AxOutbox::default();

        let first = Bytes::from_static(b"first");
        let second = Bytes::from_static(b"second");
        outbox.enqueue(own_approval(10), first.clone());
        outbox.enqueue(own_approval(11), second.clone());
        outbox.enqueue(own_approval(11), second.clone());

        outbox.flush(&local_tx, &remote_tx);
        assert_eq!(outbox.pending_local.len(), 1);
        assert_eq!(outbox.pending_remote.len(), 1);
        outbox.refresh();
        assert_eq!(outbox.pending_remote.len(), 1);
        assert_eq!(local_rx.try_recv().unwrap().message.slot(), 10);
        let EgressMessage::Broadcast(packet) = remote_rx.try_recv().unwrap() else {
            panic!("expected a broadcast");
        };
        assert_eq!(packet, first);

        outbox.flush(&local_tx, &remote_tx);
        assert_eq!(local_rx.try_recv().unwrap().message.slot(), 11);
        let EgressMessage::Broadcast(packet) = remote_rx.try_recv().unwrap() else {
            panic!("expected a broadcast");
        };
        assert_eq!(packet, second);
        assert!(outbox.pending_local.is_empty());
        assert!(outbox.pending_remote.is_empty());

        outbox.prune(11);
        outbox.prune(10);
        outbox.refresh();
        outbox.refresh();
        assert_eq!(outbox.pending_remote.len(), 1);
        outbox.flush(&local_tx, &remote_tx);
        let EgressMessage::Broadcast(packet) = remote_rx.try_recv().unwrap() else {
            panic!("expected a broadcast");
        };
        assert_eq!(packet, second);
        assert!(local_rx.try_recv().is_err());
    }
}
