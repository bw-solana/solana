//! Ax vote transport and authentication against the genesis-pinned epoch roots.

use {
    agave_bls_sigverify::bls_sigverifier::MAX_VOTE_SLOT_DISTANCE_FROM_ROOT,
    agave_votor_messages::{
        ax::{
            AX_REVEAL_SIGNATURE_BYTES, AX_WOTS_SIGNATURE_BYTES, AxEpoch, AxEpochPublicKeys,
            AxMessage, AxSignature, AxSigner,
        },
        consensus_message::{Block, BlockId},
    },
    agave_votor_transport::endpoint::EgressMessage,
    bytes::Bytes,
    crossbeam_channel::{Receiver, Sender, bounded},
    parking_lot::Mutex,
    solana_account::ReadableAccount,
    solana_clock::{Epoch, Slot},
    solana_entry::block_commitment::{ax_epoch_key_address, parse_registered_key},
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    std::{
        collections::{BTreeMap, HashMap, VecDeque, hash_map::Entry},
        fs, io,
        path::PathBuf,
        sync::Arc,
    },
    tokio::sync::mpsc,
};

const WIRE_MAGIC: &[u8] = b"Ax\x01";
const WIRE_HEADER_LEN: usize = WIRE_MAGIC.len() + 2 + 2 + 1 + 8 + 1;
const MAX_PACKET_LEN: usize = WIRE_HEADER_LEN + 32 + AX_WOTS_SIGNATURE_BYTES;
const MAX_PARENT_READY_LOOKAHEAD: Slot = 40;
const OWN_QUEUE_CAPACITY: usize = 1024;
const MAX_FLUSH_MESSAGES: usize = 64;

#[derive(Clone, Copy)]
pub(crate) struct VerifiedAxMessage {
    pub(crate) message: AxMessage,
    pub(crate) rank: u16,
    pub(crate) ordinal: u8,
    pub(crate) is_own: bool,
    pub(crate) stake: u64,
    pub(crate) total_stake: u64,
}

struct AxPacket {
    rank: u16,
    message: AxMessage,
    signature: AxSignature,
}

impl AxPacket {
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
                .saturating_add(self.signature.as_bytes().len()),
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
        Bytes::from(bytes)
    }

    fn decode(bytes: &[u8], shred_version: u16) -> Option<Self> {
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
        let (&ordinal, signature) = bytes.split_first()?;
        let expected_signature_len = if message.block().is_some() {
            AX_WOTS_SIGNATURE_BYTES
        } else {
            AX_REVEAL_SIGNATURE_BYTES
        };
        if signature.len() != expected_signature_len {
            return None;
        }
        Some(Self {
            rank: u16::from_le_bytes(*rank),
            message,
            signature: AxSignature::from_bytes(ordinal, signature).ok()?,
        })
    }
}

#[derive(Default)]
struct AxOutbox {
    root_slot: Slot,
    sent: BTreeMap<Slot, Vec<Bytes>>,
    pending_local: VecDeque<VerifiedAxMessage>,
    pending_remote: VecDeque<(Slot, Bytes)>,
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
        if sent.contains(&bytes) {
            return;
        }
        sent.push(bytes.clone());
        self.pending_local.push_back(item);
        self.pending_remote.push_back((slot, bytes));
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
            let Some((_, packet)) = self.pending_remote.front() else {
                break;
            };
            if remote
                .try_send(EgressMessage::Broadcast(packet.clone()))
                .is_err()
            {
                break;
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
    public_keys: Mutex<HashMap<(Pubkey, Epoch), Arc<AxEpochPublicKeys>>>,
    outbox: Mutex<AxOutbox>,
}

impl AxVotor {
    pub fn new(
        directory: PathBuf,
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
            public_keys: Mutex::default(),
            outbox: Mutex::default(),
        })
    }

    fn keys(
        &self,
        bank: &Bank,
        vote_account: Pubkey,
        epoch: Epoch,
    ) -> io::Result<Arc<AxEpochPublicKeys>> {
        let mut keys = self.public_keys.lock();
        keys.retain(|&(_, epoch), _| epoch >= bank.epoch().saturating_sub(1));
        let entry = match keys.entry((vote_account, epoch)) {
            Entry::Occupied(entry) => return Ok(Arc::clone(entry.get())),
            Entry::Vacant(entry) => entry,
        };
        let account = bank
            .get_account(&ax_epoch_key_address(&vote_account, epoch))
            .ok_or_else(|| io::Error::other("missing Ax epoch root in genesis registry"))?;
        let root = parse_registered_key(account.owner(), account.data())
            .ok_or_else(|| io::Error::other("invalid Ax epoch root in genesis registry"))?;
        let bytes = fs::read(self.path(vote_account, epoch, "public"))?;
        let table = AxEpochPublicKeys::from_bytes(Self::epoch(bank, epoch)?, root, &bytes)
            .map_err(io::Error::other)?;
        Ok(Arc::clone(entry.insert(Arc::new(table))))
    }

    fn epoch(bank: &Bank, epoch: Epoch) -> io::Result<AxEpoch> {
        let schedule = bank.epoch_schedule();
        let slots = u32::try_from(schedule.get_slots_in_epoch(epoch)).map_err(io::Error::other)?;
        AxEpoch::new(schedule.get_first_slot_in_epoch(epoch), slots).map_err(io::Error::other)
    }

    fn path(&self, vote_account: Pubkey, epoch: Epoch, kind: &str) -> PathBuf {
        self.directory
            .join(format!("{vote_account}.{epoch}.ax-{kind}"))
    }

    fn signer<'a>(
        &self,
        bank: &Bank,
        vote_account: Pubkey,
        epoch: Epoch,
        keys: &AxEpochPublicKeys,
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
                    Self::epoch(bank, epoch)?,
                    seed,
                    self.path(vote_account, epoch, "journal"),
                )
                .map_err(io::Error::other)?;
                if !signer.matches_public_seed(keys) {
                    return Err(io::Error::other(
                        "Ax signer does not match the epoch public table",
                    ));
                }
                Ok(entry.insert(signer))
            }
        }
    }

    /// Checks the local voter's pinned public table, seed, and locked signing journal at startup.
    pub fn validate_local(&self, bank: &Bank) -> io::Result<()> {
        if let Some(vote_account) = self.vote_account {
            let epoch = bank.epoch();
            let keys = self.keys(bank, vote_account, epoch)?;
            self.signer(bank, vote_account, epoch, &keys, &mut self.signers.lock())?;
        }
        Ok(())
    }

    pub(crate) fn receiver(&self) -> Receiver<VerifiedAxMessage> {
        self.own_receiver.clone()
    }

    pub(crate) fn verify(
        &self,
        bank: &Bank,
        highest_parent_ready: Slot,
        bytes: &[u8],
    ) -> Option<VerifiedAxMessage> {
        let packet = AxPacket::decode(bytes, self.shred_version)?;
        let slot = packet.message.slot();
        if !Self::admit_slot(slot, bank.slot(), highest_parent_ready) {
            return None;
        }
        let stakes = bank.get_rank_map(slot)?;
        let entry = stakes.get_pubkey_stake_entry(packet.rank.into())?;
        let epoch = bank.epoch_schedule().get_epoch(slot);
        let keys = self.keys(bank, entry.vote_account_pubkey, epoch).ok()?;
        keys.verify(packet.message, &packet.signature).ok()?;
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
        let keys = self.keys(bank, vote_account, epoch)?;
        let mut signers = self.signers.lock();
        let signer = self.signer(bank, vote_account, epoch, &keys, &mut signers)?;
        let signature = signer.sign(message).map_err(io::Error::other)?;
        keys.verify(message, &signature).map_err(io::Error::other)?;
        drop(signers);

        let ordinal = signature.ordinal();
        let bytes = AxPacket {
            rank,
            message,
            signature,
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
            };
            let bytes = packet.encode(VERSION);
            assert!(bytes.len() <= MAX_PACKET_LEN);
            let decoded = AxPacket::decode(&bytes, VERSION).unwrap();
            assert_eq!(decoded.rank, packet.rank);
            assert_eq!(decoded.message, message);
            assert_eq!(decoded.signature, packet.signature);
            assert!(AxPacket::decode(&bytes, 99).is_none());
            assert!(AxPacket::decode(&bytes[..bytes.len().saturating_sub(1)], VERSION).is_none());
            let mut trailing = bytes.to_vec();
            trailing.push(0);
            assert!(AxPacket::decode(&trailing, VERSION).is_none());
        }

        let wrong_signature_kind = AxPacket {
            rank: 222,
            message: AxMessage::Notar(block),
            signature: AxSignature::from_bytes(0, &[0; AX_REVEAL_SIGNATURE_BYTES]).unwrap(),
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
