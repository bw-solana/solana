//! Quantumglow's Ax epoch keys and detached one-time signatures.
//!
//! This profile instantiates §5.2 of the Alpenglow v1.2 whitepaper with
//! SHA-256, 24-byte WOTS-TS chain values, radix 32, and target sum 781.
//! The epoch root also commits to a separate radix-64 one-time rotation key.
//! A public epoch table is usable after authenticating its Merkle root.

mod rotation;
pub use rotation::{AX_ROTATION_PROOF_BYTES, verify_rotation};

use {
    crate::{consensus_message::Block, vote::Vote},
    rayon::prelude::*,
    solana_clock::Slot,
    solana_sha256_hasher::hashv,
    std::{
        collections::HashMap,
        fs::{File, OpenOptions},
        io::{self, Read, Write},
        path::Path,
    },
    thiserror::Error,
};

const VALUE_BYTES: usize = 24;
const WOTS_CHAINS: usize = 39;
const VOTE_WOTS: Wots<WOTS_CHAINS> = Wots {
    digit_bits: 5,
    target_sum: 781,
};
const RANDOMIZER_BYTES: usize = 16;
const WOTS_KEYS_PER_SLOT: usize = 9;
const KEYS_PER_SLOT: usize = 13;
const SLOT_TREE_LEAVES: usize = 16;
const PUBLIC_SEED_BYTES: usize = 32;
const MAX_EPOCH_SLOTS: u32 = 432_000;
const JOURNAL_MAGIC: &[u8; 8] = b"AGAVEAX1";
const JOURNAL_HEADER_BYTES: usize = JOURNAL_MAGIC.len() + PUBLIC_SEED_BYTES;
const JOURNAL_ENTRY_BYTES: usize = size_of::<u32>() + size_of::<AxRoot>();
const JOURNAL_RECORD_BYTES: usize = JOURNAL_ENTRY_BYTES + size_of::<AxRoot>();

type OneTimeValue = [u8; VALUE_BYTES];
type PublicSeed = [u8; PUBLIC_SEED_BYTES];

/// Length of a detached signature on a 0-bit message.
pub const AX_REVEAL_SIGNATURE_BYTES: usize = VALUE_BYTES;
/// Length of a detached signature on a block-bearing message.
pub const AX_WOTS_SIGNATURE_BYTES: usize = RANDOMIZER_BYTES + WOTS_CHAINS * VALUE_BYTES;
/// Merkle commitment registered for a validator's Ax epoch key.
pub type AxRoot = [u8; 32];

/// Ax failures. A damaged or unavailable signing journal prevents signing.
#[derive(Debug, Error)]
pub enum AxError {
    /// The epoch range is empty, too large, or overflowing.
    #[error("invalid Ax epoch slot range")]
    InvalidEpoch,
    /// The message slot is outside the epoch range.
    #[error("slot {0} falls outside the Ax epoch")]
    SlotOutsideEpoch(Slot),
    /// The detached signature has invalid bytes, length, or ordinal.
    #[error("invalid Ax signature")]
    InvalidSignature,
    /// The public epoch table does not match the registered root or epoch size.
    #[error("Ax public epoch keys do not match the registered root or epoch size")]
    InvalidPublicKeys,
    /// All one-time keys reserved for this type and slot have been used.
    #[error("Ax one-time keys for this message type and slot are exhausted")]
    Exhausted,
    /// No valid target-sum encoding was found in the permitted attempts.
    #[error("Ax target-sum grinding did not converge")]
    GrindingExhausted,
    /// The journal is corrupt or belongs to another seed or epoch.
    #[error("invalid Ax signing journal")]
    InvalidJournal,
    /// The journal could not be opened, locked, or updated durably.
    #[error("Ax signing journal I/O: {0}")]
    JournalIo(#[from] io::Error),
}

/// An Ax epoch key's slot range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AxEpoch {
    first_slot: Slot,
    slots: u32,
}

impl AxEpoch {
    /// Creates Ax epoch parameters from the cluster's slot schedule.
    pub fn new(first_slot: Slot, slots: u32) -> Result<Self, AxError> {
        let last_offset = slots.checked_sub(1).ok_or(AxError::InvalidEpoch)?;
        if slots > MAX_EPOCH_SLOTS || first_slot.checked_add(u64::from(last_offset)).is_none() {
            return Err(AxError::InvalidEpoch);
        }
        Ok(Self { first_slot, slots })
    }

    /// Returns the first slot covered by this key.
    pub fn first_slot(self) -> Slot {
        self.first_slot
    }

    /// Returns the number of slots covered by this key.
    pub fn slots(self) -> u32 {
        self.slots
    }

    fn bytes(self) -> [u8; 12] {
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&self.first_slot.to_le_bytes());
        bytes[8..].copy_from_slice(&self.slots.to_le_bytes());
        bytes
    }

    fn key_count(self) -> usize {
        (self.slots as usize).saturating_mul(KEYS_PER_SLOT)
    }

    /// Exact size of a public table including its public seed and epoch rotation key.
    pub fn public_table_len(self) -> usize {
        self.key_count()
            .saturating_mul(VALUE_BYTES)
            .saturating_add(PUBLIC_SEED_BYTES)
            .saturating_add(size_of::<AxRoot>())
    }

    fn key_range(self, message: AxMessage) -> Result<(u32, u8), AxError> {
        let slot = message.slot();
        let offset = slot
            .checked_sub(self.first_slot)
            .filter(|offset| *offset < u64::from(self.slots))
            .ok_or(AxError::SlotOutsideEpoch(slot))? as u32;
        let (kind, capacity) = message.key_range();
        let first_key = offset
            .saturating_mul(KEYS_PER_SLOT as u32)
            .saturating_add(kind);
        Ok((first_key, capacity))
    }
}

/// A vote or approval with a dedicated set of Ax keys in each slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AxMessage {
    /// Notarization vote.
    Notar(Block),
    /// Notarization fallback vote.
    NotarFallback(Block),
    /// Finalization vote.
    Finalize(Slot),
    /// Skip vote.
    Skip(Slot),
    /// Skip fallback vote.
    SkipFallback(Slot),
    /// Notarization approval.
    NotarApproval(Block),
    /// Notarization fallback approval.
    NotarFallbackApproval(Block),
    /// Skip approval.
    SkipApproval(Slot),
}

impl AxMessage {
    /// Converts a consensus vote covered by the Ax epoch table.
    pub fn from_vote(vote: Vote) -> Option<Self> {
        Some(match vote {
            Vote::Notarize(vote) => Self::Notar(vote.block),
            Vote::NotarizeFallback(vote) => Self::NotarFallback(vote.block),
            Vote::Finalize(vote) => Self::Finalize(vote.slot),
            Vote::Skip(vote) => Self::Skip(vote.slot),
            Vote::SkipFallback(vote) => Self::SkipFallback(vote.slot),
            Vote::Genesis(_) => return None,
        })
    }

    /// Returns the vote or approval's slot.
    pub fn slot(self) -> Slot {
        match self {
            Self::Notar(block)
            | Self::NotarFallback(block)
            | Self::NotarApproval(block)
            | Self::NotarFallbackApproval(block) => block.slot,
            Self::Finalize(slot)
            | Self::Skip(slot)
            | Self::SkipFallback(slot)
            | Self::SkipApproval(slot) => slot,
        }
    }

    /// Returns the block carried by a notarization vote or approval.
    pub fn block(self) -> Option<Block> {
        match self {
            Self::Notar(block)
            | Self::NotarFallback(block)
            | Self::NotarApproval(block)
            | Self::NotarFallbackApproval(block) => Some(block),
            Self::Finalize(_) | Self::Skip(_) | Self::SkipFallback(_) | Self::SkipApproval(_) => {
                None
            }
        }
    }

    fn key_range(self) -> (u32, u8) {
        match self {
            Self::Notar(_) => (0, 1),
            Self::NotarFallback(_) => (1, 3),
            Self::NotarApproval(_) => (4, 1),
            Self::NotarFallbackApproval(_) => (5, 4),
            Self::Finalize(_) => (9, 1),
            Self::Skip(_) => (10, 1),
            Self::SkipFallback(_) => (11, 1),
            Self::SkipApproval(_) => (12, 1),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SignatureBytes {
    Reveal(OneTimeValue),
    Wots(Box<[u8; AX_WOTS_SIGNATURE_BYTES]>),
}

/// Detached Ax signature and ordinal among the keys reserved for the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AxSignature {
    ordinal: u8,
    bytes: SignatureBytes,
}

impl AxSignature {
    /// Parses the fixed-size detached bytes and their separately encoded ordinal.
    pub fn from_bytes(ordinal: u8, bytes: &[u8]) -> Result<Self, AxError> {
        let bytes = match bytes.len() {
            AX_REVEAL_SIGNATURE_BYTES if ordinal == 0 => {
                SignatureBytes::Reveal(bytes.try_into().unwrap())
            }
            AX_WOTS_SIGNATURE_BYTES if ordinal < 4 => {
                SignatureBytes::Wots(Box::new(bytes.try_into().unwrap()))
            }
            _ => return Err(AxError::InvalidSignature),
        };
        Ok(Self { ordinal, bytes })
    }

    /// Returns the ordinal to encode alongside the message and signature.
    pub fn ordinal(&self) -> u8 {
        self.ordinal
    }

    /// Returns the detached signature bytes.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.bytes {
            SignatureBytes::Reveal(bytes) => bytes,
            SignatureBytes::Wots(bytes) => bytes.as_slice(),
        }
    }
}

/// Public one-time keys authenticated by a validator's registered epoch root.
#[derive(Clone)]
pub struct AxEpochPublicKeys {
    epoch: AxEpoch,
    table_root: AxRoot,
    rotation_key: AxRoot,
    public_seed: PublicSeed,
    keys: Vec<OneTimeValue>,
}

impl AxEpochPublicKeys {
    /// Derives the full public key table, for pre-distribution before an epoch starts.
    pub fn derive(epoch: AxEpoch, secret_seed: &[u8; 32]) -> Self {
        let public_seed = public_seed(epoch, secret_seed);
        let mut keys = vec![[0; VALUE_BYTES]; epoch.key_count()];
        keys.par_iter_mut().enumerate().for_each(|(index, key)| {
            let is_wots = index % KEYS_PER_SLOT < WOTS_KEYS_PER_SLOT;
            let index = index as u32;
            *key = if is_wots {
                VOTE_WOTS.public_key(secret_seed, &public_seed, index)[..VALUE_BYTES]
                    .try_into()
                    .unwrap()
            } else {
                let secret = secret_value(secret_seed, &public_seed, index, 0);
                reveal_commitment(&public_seed, index, &secret)
            };
        });
        let table_root = epoch_root(epoch, &public_seed, &keys);
        let rotation_key = rotation::public_key(secret_seed, &table_root);
        Self {
            epoch,
            table_root,
            rotation_key,
            public_seed,
            keys,
        }
    }

    /// Authenticates a distributed public table against a trusted validator epoch root.
    pub fn from_bytes(epoch: AxEpoch, pinned_root: AxRoot, bytes: &[u8]) -> Result<Self, AxError> {
        if bytes.len() != epoch.public_table_len() {
            return Err(AxError::InvalidPublicKeys);
        }
        let (public_seed, bytes) = bytes.split_first_chunk::<PUBLIC_SEED_BYTES>().unwrap();
        let (bytes, rotation_key) = bytes.split_last_chunk::<32>().unwrap();
        let keys = bytes.as_chunks::<VALUE_BYTES>().0;
        let table_root = epoch_root(epoch, public_seed, keys);
        if rotation::commit(&table_root, rotation_key) != pinned_root {
            return Err(AxError::InvalidPublicKeys);
        }
        Ok(Self {
            epoch,
            table_root,
            rotation_key: *rotation_key,
            public_seed: *public_seed,
            keys: keys.to_vec(),
        })
    }

    /// Returns the Ax root to register before the epoch.
    pub fn root(&self) -> AxRoot {
        rotation::commit(&self.table_root, &self.rotation_key)
    }

    /// Returns the slot range covered by this public key table.
    pub fn epoch(&self) -> AxEpoch {
        self.epoch
    }

    /// Serializes the public seed, ordered one-time keys, and rotation key for gossip.
    pub fn to_bytes(&self) -> Vec<u8> {
        let keys = self.keys.as_flattened();
        let mut bytes = Vec::with_capacity(self.epoch.public_table_len());
        bytes.extend_from_slice(&self.public_seed);
        bytes.extend_from_slice(keys);
        bytes.extend_from_slice(&self.rotation_key);
        bytes
    }

    /// Verifies a detached signature against its assigned key in the authenticated table.
    pub fn verify(&self, message: AxMessage, signature: &AxSignature) -> Result<(), AxError> {
        let (start, capacity) = self.epoch.key_range(message)?;
        if signature.ordinal >= capacity {
            return Err(AxError::InvalidSignature);
        }
        let index = start.saturating_add(u32::from(signature.ordinal));
        let key = recover_public_key(&self.public_seed, index, message, signature)?;
        if key != self.keys[index as usize] {
            return Err(AxError::InvalidSignature);
        }
        Ok(())
    }
}

/// Ax signer with an exclusively locked and durable one-time key journal.
pub struct AxSigner {
    epoch: AxEpoch,
    secret_seed: [u8; 32],
    public_seed: PublicSeed,
    journal: File,
    signed: HashMap<u32, AxRoot>,
    journal_failed: bool,
}

impl AxSigner {
    /// Creates a fresh signing journal for a new epoch key.
    ///
    /// Keep the journal for the epoch key's lifetime. Restoring an older journal or
    /// initializing another journal for the same key can reuse one-time keys.
    pub fn initialize(
        epoch: AxEpoch,
        secret_seed: [u8; 32],
        journal_path: impl AsRef<Path>,
    ) -> Result<Self, AxError> {
        let journal_path = journal_path.as_ref();
        let mut journal = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .open(journal_path)?;
        journal.try_lock().map_err(io::Error::from)?;
        let public_seed = public_seed(epoch, &secret_seed);
        journal.write_all(JOURNAL_MAGIC)?;
        journal.write_all(&public_seed)?;
        journal.sync_all()?;
        #[cfg(unix)]
        {
            let parent = journal_path
                .parent()
                .filter(|path| !path.as_os_str().is_empty());
            File::open(parent.unwrap_or_else(|| Path::new(".")))?.sync_all()?;
        }
        Ok(Self {
            epoch,
            secret_seed,
            public_seed,
            journal,
            signed: HashMap::new(),
            journal_failed: false,
        })
    }

    /// Opens the existing journal for this epoch key. Missing state is an error.
    pub fn open(
        epoch: AxEpoch,
        secret_seed: [u8; 32],
        journal_path: impl AsRef<Path>,
    ) -> Result<Self, AxError> {
        let mut journal = OpenOptions::new()
            .read(true)
            .append(true)
            .open(journal_path)?;
        journal.try_lock().map_err(io::Error::from)?;
        let file_len =
            usize::try_from(journal.metadata()?.len()).map_err(|_| AxError::InvalidJournal)?;
        // The final journal index is reserved for authorizing the next epoch root.
        let key_count = epoch.key_count().saturating_add(1);
        let entries_len = file_len
            .checked_sub(JOURNAL_HEADER_BYTES)
            .ok_or(AxError::InvalidJournal)?;
        if entries_len > key_count.saturating_mul(JOURNAL_RECORD_BYTES)
            || !entries_len.is_multiple_of(JOURNAL_RECORD_BYTES)
        {
            return Err(AxError::InvalidJournal);
        }

        let public_seed = public_seed(epoch, &secret_seed);
        let mut header = [0; JOURNAL_HEADER_BYTES];
        journal.read_exact(&mut header)?;
        if &header[..JOURNAL_MAGIC.len()] != JOURNAL_MAGIC
            || header[JOURNAL_MAGIC.len()..] != public_seed
        {
            return Err(AxError::InvalidJournal);
        }

        let mut signed = HashMap::new();
        let records = entries_len / JOURNAL_RECORD_BYTES;
        for _ in 0..records {
            let mut record = [0; JOURNAL_RECORD_BYTES];
            journal.read_exact(&mut record)?;
            let (entry, authenticator) = record.split_at(JOURNAL_ENTRY_BYTES);
            if authenticator != journal_authenticator(&secret_seed, &public_seed, entry) {
                return Err(AxError::InvalidJournal);
            }
            let (index, value) = entry.split_at(size_of::<u32>());
            let index = u32::from_le_bytes(index.try_into().unwrap());
            if index as usize >= key_count
                || signed.insert(index, value.try_into().unwrap()).is_some()
            {
                return Err(AxError::InvalidJournal);
            }
        }
        Ok(Self {
            epoch,
            secret_seed,
            public_seed,
            journal,
            signed,
            journal_failed: false,
        })
    }

    /// Derives the public key table for distribution or comparison with a pinned root.
    pub fn public_keys(&self) -> AxEpochPublicKeys {
        AxEpochPublicKeys::derive(self.epoch, &self.secret_seed)
    }

    /// Checks that an authenticated public table has this signer's epoch and public seed.
    pub fn matches_public_seed(&self, keys: &AxEpochPublicKeys) -> bool {
        self.epoch == keys.epoch && self.public_seed == keys.public_seed
    }

    /// Signs a message once and returns the same signature on retry.
    ///
    /// The one-time key assignment is recorded durably before returning the signature.
    pub fn sign(&mut self, message: AxMessage) -> Result<AxSignature, AxError> {
        if self.journal_failed {
            return Err(AxError::InvalidJournal);
        }
        let (start, capacity) = self.epoch.key_range(message)?;
        let value = message
            .block()
            .map_or([0; 32], |block| *block.block_id.as_bytes());
        for ordinal in 0..capacity {
            let index = start.saturating_add(u32::from(ordinal));
            match self.signed.get(&index) {
                Some(previous) if *previous == value => {
                    return self.sign_reserved(index, ordinal, message);
                }
                Some(_) => continue,
                None => {
                    let signature = self.sign_reserved(index, ordinal, message)?;
                    self.persist(index, value)?;
                    return Ok(signature);
                }
            }
        }
        Err(AxError::Exhausted)
    }

    fn persist(&mut self, index: u32, value: AxRoot) -> Result<(), AxError> {
        let mut record = [0; JOURNAL_RECORD_BYTES];
        let (entry, authenticator) = record.split_at_mut(JOURNAL_ENTRY_BYTES);
        entry[..size_of::<u32>()].copy_from_slice(&index.to_le_bytes());
        entry[size_of::<u32>()..].copy_from_slice(&value);
        authenticator.copy_from_slice(&journal_authenticator(
            &self.secret_seed,
            &self.public_seed,
            entry,
        ));
        let persisted = self
            .journal
            .write_all(&record)
            .and_then(|()| self.journal.sync_data());
        if let Err(error) = persisted {
            self.journal_failed = true;
            return Err(error.into());
        }
        self.signed.insert(index, value);
        Ok(())
    }

    fn sign_reserved(
        &self,
        index: u32,
        ordinal: u8,
        message: AxMessage,
    ) -> Result<AxSignature, AxError> {
        let bytes = if let Some(block) = message.block() {
            let mut bytes = Box::new([0; AX_WOTS_SIGNATURE_BYTES]);
            VOTE_WOTS.sign(
                &self.secret_seed,
                &self.public_seed,
                index,
                block.block_id.as_bytes(),
                bytes.as_mut_slice(),
            )?;
            SignatureBytes::Wots(bytes)
        } else {
            SignatureBytes::Reveal(secret_value(&self.secret_seed, &self.public_seed, index, 0))
        };
        Ok(AxSignature { ordinal, bytes })
    }
}

fn public_seed(epoch: AxEpoch, secret: &[u8; 32]) -> PublicSeed {
    *hashv(&[b"AGAVE_AX_PUBLIC_SEED_V1", secret, &epoch.bytes()]).as_bytes()
}

fn journal_authenticator(secret: &[u8; 32], seed: &PublicSeed, entry: &[u8]) -> AxRoot {
    *hashv(&[b"AGAVE_AX_JOURNAL_V1", secret, seed, entry]).as_bytes()
}

fn secret_value(secret: &[u8; 32], seed: &PublicSeed, index: u32, chain: u8) -> OneTimeValue {
    hash24(&[
        b"AGAVE_AX_SECRET_V1",
        secret,
        seed,
        &index.to_le_bytes(),
        &[chain],
    ])
}

fn reveal_commitment(seed: &PublicSeed, index: u32, value: &OneTimeValue) -> OneTimeValue {
    hash24(&[b"AGAVE_AX_REVEAL_V1", seed, &index.to_le_bytes(), value])
}

fn chain_value(
    seed: &PublicSeed,
    index: u32,
    chain: u8,
    start: u8,
    end: u8,
    mut value: OneTimeValue,
) -> OneTimeValue {
    let address = index.to_le_bytes();
    for step in start..end {
        value = hash24(&[b"AGAVE_AX_CHAIN_V1", seed, &address, &[chain, step], &value]);
    }
    value
}

/// WOTS-TS with fixed-size chain values, shared by votes and root rotations.
struct Wots<const CHAINS: usize> {
    digit_bits: usize,
    target_sum: u16,
}

impl<const CHAINS: usize> Wots<CHAINS> {
    fn chain_end(&self) -> u8 {
        (1u8 << self.digit_bits).saturating_sub(1)
    }

    fn compress(seed: &PublicSeed, index: u32, tips: &[OneTimeValue; CHAINS]) -> AxRoot {
        *hashv(&[
            b"AGAVE_AX_WOTS_PK_V1",
            seed,
            &index.to_le_bytes(),
            tips.as_flattened(),
        ])
        .as_bytes()
    }

    fn public_key(&self, secret: &AxRoot, seed: &PublicSeed, index: u32) -> AxRoot {
        let tips = std::array::from_fn(|chain| {
            let chain = chain as u8;
            let value = secret_value(secret, seed, index, chain);
            chain_value(seed, index, chain, 0, self.chain_end(), value)
        });
        Self::compress(seed, index, &tips)
    }

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "39 base-32 or 32 base-64 digits fit in the hash"
    )]
    fn message_digits(
        &self,
        seed: &PublicSeed,
        index: u32,
        payload: &AxRoot,
        randomizer: &[u8; RANDOMIZER_BYTES],
    ) -> Option<[u8; CHAINS]> {
        let digest = hashv(&[
            b"AGAVE_AX_WOTS_MESSAGE_V1",
            seed,
            &index.to_le_bytes(),
            payload,
            randomizer,
        ]);
        let digits = std::array::from_fn(|chain| {
            let bit = chain * self.digit_bits;
            let byte = bit / 8;
            let word = u16::from_le_bytes(digest.as_bytes()[byte..byte + 2].try_into().unwrap());
            ((word >> (bit % 8)) & u16::from(self.chain_end())) as u8
        });
        (digits.iter().copied().map(u16::from).sum::<u16>() == self.target_sum).then_some(digits)
    }

    fn sign(
        &self,
        secret: &AxRoot,
        seed: &PublicSeed,
        index: u32,
        payload: &AxRoot,
        output: &mut [u8],
    ) -> Result<(), AxError> {
        let initial_randomizer = hashv(&[
            b"AGAVE_AX_RANDOMIZER_V1",
            secret,
            seed,
            &index.to_le_bytes(),
            payload,
        ]);
        let initial_randomizer = u128::from_le_bytes(
            initial_randomizer.as_bytes()[..RANDOMIZER_BYTES]
                .try_into()
                .unwrap(),
        );
        let (randomizer, digits) = (0..=u32::MAX)
            .find_map(|counter| {
                let randomizer = initial_randomizer
                    .wrapping_add(u128::from(counter))
                    .to_le_bytes();
                let digits = self.message_digits(seed, index, payload, &randomizer)?;
                Some((randomizer, digits))
            })
            .ok_or(AxError::GrindingExhausted)?;
        output[..RANDOMIZER_BYTES].copy_from_slice(&randomizer);
        let values = output[RANDOMIZER_BYTES..].as_chunks_mut::<VALUE_BYTES>().0;
        for (chain, (&steps, output)) in digits.iter().zip(values).enumerate() {
            let chain = chain as u8;
            let value = secret_value(secret, seed, index, chain);
            *output = chain_value(seed, index, chain, 0, steps, value);
        }
        Ok(())
    }

    fn recover(
        &self,
        seed: &PublicSeed,
        index: u32,
        payload: &AxRoot,
        signature: &[u8],
    ) -> Result<AxRoot, AxError> {
        let (randomizer, values) = signature
            .split_first_chunk::<RANDOMIZER_BYTES>()
            .ok_or(AxError::InvalidSignature)?;
        let (values, rest) = values.as_chunks::<VALUE_BYTES>();
        if values.len() != CHAINS || !rest.is_empty() {
            return Err(AxError::InvalidSignature);
        }
        let digits = self
            .message_digits(seed, index, payload, randomizer)
            .ok_or(AxError::InvalidSignature)?;
        let tips = std::array::from_fn(|chain| {
            chain_value(
                seed,
                index,
                chain as u8,
                digits[chain],
                self.chain_end(),
                values[chain],
            )
        });
        Ok(Self::compress(seed, index, &tips))
    }
}

fn recover_public_key(
    seed: &PublicSeed,
    index: u32,
    message: AxMessage,
    signature: &AxSignature,
) -> Result<OneTimeValue, AxError> {
    match (message.block(), &signature.bytes) {
        (None, SignatureBytes::Reveal(value)) => Ok(reveal_commitment(seed, index, value)),
        (Some(block), SignatureBytes::Wots(bytes)) => {
            let key =
                VOTE_WOTS.recover(seed, index, block.block_id.as_bytes(), bytes.as_slice())?;
            Ok(key[..VALUE_BYTES].try_into().unwrap())
        }
        _ => Err(AxError::InvalidSignature),
    }
}

fn hash24(parts: &[&[u8]]) -> OneTimeValue {
    hashv(parts).as_bytes()[..VALUE_BYTES].try_into().unwrap()
}

fn epoch_root(epoch: AxEpoch, seed: &PublicSeed, keys: &[OneTimeValue]) -> AxRoot {
    let empty_slot = *hashv(&[b"AGAVE_AX_EMPTY_SLOT_V1"]).as_bytes();
    let capacity = (epoch.slots as usize).next_power_of_two();
    let mut slot_roots = Vec::with_capacity(capacity);
    keys.par_chunks_exact(KEYS_PER_SLOT)
        .map(slot_tree_root)
        .collect_into_vec(&mut slot_roots);
    slot_roots.resize(capacity, empty_slot);
    let tree_root = merkle_root(&mut slot_roots, b"AGAVE_AX_EPOCH_NODE_V1");
    *hashv(&[b"AGAVE_AX_EPOCH_ROOT_V1", seed, &epoch.bytes(), &tree_root]).as_bytes()
}

fn slot_tree_root(keys: &[OneTimeValue]) -> AxRoot {
    let empty_key = *hashv(&[b"AGAVE_AX_EMPTY_KEY_V1"]).as_bytes();
    let mut leaves = [empty_key; SLOT_TREE_LEAVES];
    for (leaf, key) in leaves.iter_mut().zip(keys) {
        *leaf = *hashv(&[b"AGAVE_AX_OTS_LEAF_V1", key]).as_bytes();
    }
    merkle_root(&mut leaves, b"AGAVE_AX_SLOT_NODE_V1")
}

fn merkle_root(nodes: &mut [AxRoot], domain: &[u8]) -> AxRoot {
    let mut width = nodes.len();
    while width > 1 {
        let next_width = width / 2;
        for parent in 0..next_width {
            let left = parent.saturating_mul(2);
            nodes[parent] = *hashv(&[domain, &nodes[left], &nodes[left | 1]]).as_bytes();
        }
        width = next_width;
    }
    nodes[0]
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_hash::Hash,
        std::{fs, io::Seek},
    };

    const SEED: [u8; 32] = [7; 32];

    fn block(slot: Slot, byte: u8) -> Block {
        Block {
            slot,
            block_id: Hash::new_from_array([byte; 32]).into(),
        }
    }

    #[test]
    fn detached_signatures_match_known_vector_and_authenticate_payload() {
        let epoch = AxEpoch::new(100, 1).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal");
        let mut signer = AxSigner::initialize(epoch, SEED, path).unwrap();
        let keys = signer.public_keys();
        // Reference values computed independently using Python hashlib and integer base-32 digits.
        assert_eq!(
            keys.table_root,
            [
                0x42, 0x58, 0xda, 0x4a, 0x4e, 0x62, 0x85, 0x29, 0x0f, 0x54, 0xc9, 0x24, 0xad, 0xaa,
                0x38, 0x97, 0x0d, 0xdb, 0xfc, 0x83, 0xd1, 0x2a, 0xdc, 0x05, 0xad, 0x51, 0x05, 0x7a,
                0x42, 0x39, 0x81, 0xec,
            ],
        );
        let keys = AxEpochPublicKeys::from_bytes(epoch, keys.root(), &keys.to_bytes()).unwrap();
        let message = AxMessage::Notar(block(100, 2));
        let signature = signer.sign(message).unwrap();
        assert_eq!(signature.as_bytes().len(), 952);
        assert_eq!(
            *hashv(&[signature.as_bytes()]).as_bytes(),
            [
                0x48, 0xa1, 0x1a, 0x2d, 0x5c, 0x6e, 0x09, 0x55, 0x25, 0xe8, 0xee, 0x12, 0xe0, 0x16,
                0xea, 0x6d, 0xc4, 0x64, 0x96, 0x16, 0x65, 0x39, 0xad, 0xab, 0xe1, 0xb5, 0x21, 0x2d,
                0x25, 0x72, 0xae, 0xb6,
            ],
        );
        let decoded = AxSignature::from_bytes(signature.ordinal(), signature.as_bytes()).unwrap();
        assert_eq!(signature, decoded);
        keys.verify(message, &decoded).unwrap();
        assert!(
            keys.verify(AxMessage::Notar(block(100, 3)), &signature)
                .is_err()
        );
        assert!(
            keys.verify(AxMessage::NotarApproval(block(100, 2)), &signature)
                .is_err()
        );
        let mut corrupt = signature.as_bytes().to_vec();
        corrupt[RANDOMIZER_BYTES] ^= 1;
        let corrupt = AxSignature::from_bytes(0, &corrupt).unwrap();
        assert!(keys.verify(message, &corrupt).is_err());
        assert!(AxSignature::from_bytes(1, signature.as_bytes()).is_ok());
        let wrong_ordinal = AxSignature::from_bytes(1, signature.as_bytes()).unwrap();
        assert!(keys.verify(message, &wrong_ordinal).is_err());
    }

    #[test]
    fn epoch_key_table_and_reveals_are_bound_to_coordinates() {
        let epoch = AxEpoch::new(200, 3).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal");
        let mut signer = AxSigner::initialize(epoch, SEED, path).unwrap();
        let keys = signer.public_keys();
        let bytes = keys.to_bytes();
        assert_eq!(
            bytes.len(),
            PUBLIC_SEED_BYTES + 3 * KEYS_PER_SLOT * VALUE_BYTES + size_of::<AxRoot>()
        );
        let different_epoch = AxEpoch::new(201, 3).unwrap();
        assert!(AxEpochPublicKeys::from_bytes(different_epoch, keys.root(), &bytes).is_err());
        assert!(AxEpochPublicKeys::from_bytes(epoch, [0; 32], &bytes).is_err());
        let mut swapped = bytes;
        swapped.swap(
            PUBLIC_SEED_BYTES,
            PUBLIC_SEED_BYTES + KEYS_PER_SLOT * VALUE_BYTES,
        );
        assert!(AxEpochPublicKeys::from_bytes(epoch, keys.root(), &swapped).is_err());

        let message = AxMessage::Skip(201);
        let signature = signer.sign(message).unwrap();
        assert_eq!(signature.as_bytes().len(), 24);
        keys.verify(message, &signature).unwrap();
        assert!(keys.verify(AxMessage::Skip(202), &signature).is_err());
        assert!(
            keys.verify(AxMessage::SkipApproval(201), &signature)
                .is_err()
        );
        assert!(keys.verify(AxMessage::Finalize(201), &signature).is_err());
        assert!(
            keys.verify(AxMessage::SkipFallback(201), &signature)
                .is_err()
        );
        assert!(
            keys.verify(AxMessage::Notar(block(201, 2)), &signature)
                .is_err()
        );
        assert!(AxSignature::from_bytes(1, signature.as_bytes()).is_err());
        assert!(matches!(
            signer.sign(AxMessage::Skip(203)),
            Err(AxError::SlotOutsideEpoch(203))
        ));
    }

    #[test]
    fn journal_prevents_one_time_key_reuse_across_restart() {
        let epoch = AxEpoch::new(300, 1).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal");
        assert!(AxSigner::open(epoch, SEED, &path).is_err());
        let mut signer = AxSigner::initialize(epoch, SEED, &path).unwrap();
        let keys = signer.public_keys();
        assert!(AxSigner::open(epoch, SEED, &path).is_err());
        let notar = AxMessage::Notar(block(300, 1));
        let notar_signature = signer.sign(notar).unwrap();
        let fallback = AxMessage::NotarFallback(block(300, 1));
        let fallback_signature = signer.sign(fallback).unwrap();
        assert_eq!(fallback_signature.ordinal(), 0);
        drop(signer);

        assert!(AxSigner::open(epoch, [8; 32], &path).is_err());
        let mut signer = AxSigner::open(epoch, SEED, &path).unwrap();
        assert_eq!(signer.sign(notar).unwrap(), notar_signature);
        assert_eq!(signer.sign(fallback).unwrap(), fallback_signature);
        assert!(matches!(
            signer.sign(AxMessage::Notar(block(300, 2))),
            Err(AxError::Exhausted)
        ));
        for ordinal in 1..3 {
            let message = AxMessage::NotarFallback(block(300, ordinal + 1));
            let signature = signer.sign(message).unwrap();
            assert_eq!(signature.ordinal(), ordinal);
            keys.verify(message, &signature).unwrap();
        }
        assert!(matches!(
            signer.sign(AxMessage::NotarFallback(block(300, 4))),
            Err(AxError::Exhausted),
        ));
        drop(signer);

        let mut journal = fs::OpenOptions::new().write(true).open(&path).unwrap();
        journal
            .seek(io::SeekFrom::Start(JOURNAL_HEADER_BYTES as u64))
            .unwrap();
        journal.write_all(&[9]).unwrap();
        drop(journal);
        assert!(matches!(
            AxSigner::open(epoch, SEED, &path),
            Err(AxError::InvalidJournal)
        ));
    }
}
