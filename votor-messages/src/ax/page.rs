//! Authenticate a small range of Ax keys without downloading the epoch table.
//!
//! Slot i keeps its original 13 one-time key addresses. The slot leaf commits
//! to Notar, Finalize, NotarApproval and a subtree for the other ten keys.
//! A fallback signature recovers its own public key and carries four siblings
//! to authenticate it to that subtree. No other public key must be fetched.

use {
    super::{
        AxEpoch, AxEpochPublicKeys, AxError, AxMessage, AxRoot, AxSignature, AxSigner,
        KEYS_PER_SLOT, OneTimeValue, PUBLIC_SEED_BYTES, PublicSeed, VALUE_BYTES, derive_key, hashv,
        recover_public_key, rotation,
    },
    rayon::prelude::*,
    solana_clock::Slot,
};

/// Number of slots in an aligned page, except for a shorter last page.
pub const AX_PAGE_SLOTS: u32 = 16;
/// Bytes per compact slot, excluding the per-page header and epoch authentication path.
pub const AX_SLOT_BYTES: usize = HAPPY_BYTES + size_of::<AxRoot>();
/// Sibling hashes attached to signatures outside the three pre-distributed keys.
pub const AX_FALLBACK_PROOF_BYTES: usize = FALLBACK_WIDTH.ilog2() as usize * size_of::<AxRoot>();

const HEADER_BYTES: usize = PUBLIC_SEED_BYTES + size_of::<AxRoot>();
const PAGE_KEYS: usize = AX_PAGE_SLOTS as usize * KEYS_PER_SLOT;
const HAPPY: [usize; 3] = [0, 9, 4];
const HAPPY_BYTES: usize = HAPPY.len() * VALUE_BYTES;
const FALLBACK: [usize; 10] = [1, 2, 3, 5, 6, 7, 8, 10, 11, 12];
const FALLBACK_WIDTH: usize = FALLBACK.len().next_power_of_two();
const FALLBACK_NODE: &[u8] = b"AGAVE_AX_SLOT_NODE_V1";
const EPOCH_NODE: &[u8] = b"AGAVE_AX_EPOCH_NODE_V1";

type SlotRow = [u8; AX_SLOT_BYTES];

impl AxEpoch {
    /// Number of pages covering the epoch.
    pub fn page_count(self) -> u32 {
        self.slots.div_ceil(AX_PAGE_SLOTS)
    }

    /// The page covering a slot. Page numbers start at zero at each epoch boundary.
    pub fn page_index(self, slot: Slot) -> Result<u32, AxError> {
        let offset = slot
            .checked_sub(self.first_slot)
            .filter(|offset| *offset < u64::from(self.slots))
            .ok_or(AxError::SlotOutsideEpoch(slot))?;
        Ok(offset as u32 / AX_PAGE_SLOTS)
    }

    /// Canonical length of the page on the wire, including its epoch Merkle path.
    pub fn page_len(self, page: u32) -> Result<usize, AxError> {
        let depth = self.page_count().next_power_of_two().ilog2() as usize;
        Ok(self
            .page_payload_len(page)?
            .saturating_add(depth.saturating_mul(size_of::<AxRoot>())))
    }

    fn page_payload_len(self, page: u32) -> Result<usize, AxError> {
        if page >= self.page_count() {
            return Err(AxError::InvalidPublicKeys);
        }
        let first = page.saturating_mul(AX_PAGE_SLOTS);
        let rows = self.slots.saturating_sub(first).min(AX_PAGE_SLOTS) as usize;
        Ok(HEADER_BYTES.saturating_add(rows.saturating_mul(AX_SLOT_BYTES)))
    }

    // Preserve the epoch tree's minimum power-of-two padding for short epochs.
    fn page_width(self) -> usize {
        self.slots.next_power_of_two().min(AX_PAGE_SLOTS) as usize
    }
}

impl AxMessage {
    /// The exact number of sibling bytes required after the detached signature.
    pub fn proof_len(self) -> usize {
        if HAPPY.contains(&(self.key_range().0 as usize)) {
            0
        } else {
            AX_FALLBACK_PROOF_BYTES
        }
    }
}

fn parent(domain: &[u8], left: &AxRoot, right: &AxRoot) -> AxRoot {
    *hashv(&[domain, left, right]).as_bytes()
}

fn merkle_root(nodes: &mut [AxRoot], domain: &[u8]) -> AxRoot {
    let mut width = nodes.len();
    while width > 1 {
        width /= 2;
        for i in 0..width {
            let left = i.saturating_mul(2);
            nodes[i] = parent(domain, &nodes[left], &nodes[left | 1]);
        }
    }
    nodes[0]
}

// Direction bits come from the authenticated page number or one-time key
// address. Callers validate the exact depth before folding the path.
fn fold_path(domain: &[u8], mut node: AxRoot, mut index: usize, path: &[u8]) -> AxRoot {
    for sibling in path.as_chunks::<32>().0 {
        node = if index & 1 == 0 {
            parent(domain, &node, sibling)
        } else {
            parent(domain, sibling, &node)
        };
        index >>= 1;
    }
    node
}

fn fallback_leaf(key: &OneTimeValue) -> AxRoot {
    *hashv(&[b"AGAVE_AX_OTS_LEAF_V1", key]).as_bytes()
}

fn fallback_leaves(key: impl Fn(usize) -> OneTimeValue) -> [AxRoot; FALLBACK_WIDTH] {
    let mut leaves = [*hashv(&[b"AGAVE_AX_EMPTY_KEY_V1"]).as_bytes(); FALLBACK_WIDTH];
    for (leaf, index) in leaves.iter_mut().zip(FALLBACK) {
        *leaf = fallback_leaf(&key(index));
    }
    leaves
}

fn compact_slot(keys: &[OneTimeValue; KEYS_PER_SLOT]) -> SlotRow {
    let mut row = [0; AX_SLOT_BYTES];
    for (target, index) in row.as_chunks_mut::<VALUE_BYTES>().0.iter_mut().zip(HAPPY) {
        target.copy_from_slice(&keys[index]);
    }
    let mut leaves = fallback_leaves(|i| keys[i]);
    row[HAPPY_BYTES..].copy_from_slice(&merkle_root(&mut leaves, FALLBACK_NODE));
    row
}

fn slot_leaf(row: &SlotRow) -> AxRoot {
    *hashv(&[b"AGAVE_AX_COMPACT_SLOT_V1", row]).as_bytes()
}

fn page_root(epoch: AxEpoch, hashes: impl Iterator<Item = AxRoot>) -> AxRoot {
    let mut leaves = [*hashv(&[b"AGAVE_AX_EMPTY_SLOT_V1"]).as_bytes(); AX_PAGE_SLOTS as usize];
    for (leaf, hash) in leaves.iter_mut().zip(hashes) {
        *leaf = hash;
    }
    merkle_root(&mut leaves[..epoch.page_width()], EPOCH_NODE)
}

fn table_root(epoch: AxEpoch, seed: &PublicSeed, root: &AxRoot) -> AxRoot {
    *hashv(&[b"AGAVE_AX_EPOCH_ROOT_V1", seed, &epoch.bytes(), root]).as_bytes()
}

/// The publisher keeps only the levels at or above the page roots. Binary
/// heap indices place the root at 1 and the sibling of any node i at i ^ 1.
#[derive(Clone)]
pub(super) struct PageTree(Box<[AxRoot]>);

impl PageTree {
    pub(super) fn new(epoch: AxEpoch, keys: &[OneTimeValue]) -> Self {
        let width = epoch.page_count().next_power_of_two() as usize;
        let mut nodes = vec![[0; 32]; width.saturating_mul(2)];
        let empty = page_root(epoch, std::iter::empty());
        nodes[width..].fill(empty);
        nodes[width..]
            .par_iter_mut()
            .zip(keys.par_chunks(PAGE_KEYS))
            .for_each(|(node, page)| {
                let hashes = page
                    .as_chunks::<KEYS_PER_SLOT>()
                    .0
                    .iter()
                    .map(|keys| slot_leaf(&compact_slot(keys)));
                *node = page_root(epoch, hashes);
            });
        for i in (1..width).rev() {
            let left = i.saturating_mul(2);
            nodes[i] = parent(EPOCH_NODE, &nodes[left], &nodes[left | 1]);
        }
        Self(nodes.into_boxed_slice())
    }

    pub(super) fn table_root(&self, epoch: AxEpoch, seed: &PublicSeed) -> AxRoot {
        table_root(epoch, seed, &self.0[1])
    }

    fn append_path(&self, page: u32, bytes: &mut Vec<u8>) {
        let mut index = (self.0.len() / 2).saturating_add(page as usize);
        while index > 1 {
            bytes.extend_from_slice(&self.0[index ^ 1]);
            index >>= 1;
        }
    }
}

impl AxEpochPublicKeys {
    /// Encode one compact page as seed, rotation key, ordered rows and a
    /// bottom-up authentication path. The epoch and page index are supplied
    /// separately by the receiver, never inferred from untrusted bytes.
    pub fn page_bytes(&self, page: u32) -> Result<Vec<u8>, AxError> {
        let mut bytes = Vec::with_capacity(self.epoch.page_len(page)?);
        bytes.extend_from_slice(&self.public_seed);
        bytes.extend_from_slice(&self.rotation_key);
        let offset = (page as usize).saturating_mul(PAGE_KEYS);
        for slot in self.keys[offset..]
            .as_chunks::<KEYS_PER_SLOT>()
            .0
            .iter()
            .take(AX_PAGE_SLOTS as usize)
        {
            bytes.extend_from_slice(&compact_slot(slot));
        }
        self.pages.append_path(page, &mut bytes);
        Ok(bytes)
    }
}

impl AxSigner {
    /// Derive the authentication path on demand from this slot's one-time keys.
    /// It is empty for Notar, Finalize and NotarApproval.
    pub fn fallback_proof(&self, message: AxMessage, ordinal: u8) -> Result<Vec<u8>, AxError> {
        let index = self.epoch.key_index(message, ordinal)? as usize;
        let Some(position) = FALLBACK.iter().position(|&i| i == index % KEYS_PER_SLOT) else {
            return Ok(Vec::new());
        };
        let first = index.saturating_sub(index % KEYS_PER_SLOT);
        let mut leaves = fallback_leaves(|i| {
            derive_key(
                &self.secret_seed,
                &self.public_seed,
                first.saturating_add(i) as u32,
            )
        });
        // The sibling subtrees of a leaf are disjoint. Reduce each one in
        // place, from the neighboring leaf up to half of the subtree.
        let mut proof = Vec::with_capacity(AX_FALLBACK_PROOF_BYTES);
        for level in 0..FALLBACK_WIDTH.ilog2() {
            let sibling = ((position >> level) ^ 1) << level;
            let subtree = &mut leaves[sibling..][..1 << level];
            proof.extend_from_slice(&merkle_root(subtree, FALLBACK_NODE));
        }
        Ok(proof)
    }
}

/// A compact range of verification keys authenticated against the on-chain
/// root. The epoch Merkle path is discarded after verification.
#[derive(Clone)]
pub struct AxPage {
    epoch: AxEpoch,
    first_slot: Slot,
    // Seed and rotation key followed by just the remaining rows. No spare
    // capacity holding the discarded Merkle proof or already expired rows.
    bytes: Box<[u8]>,
}

impl AxPage {
    /// Authenticate precisely the requested page against the registered root.
    pub fn from_bytes(
        epoch: AxEpoch,
        pinned_root: AxRoot,
        page: u32,
        bytes: &[u8],
    ) -> Result<Self, AxError> {
        if bytes.len() != epoch.page_len(page)? {
            return Err(AxError::InvalidPublicKeys);
        }
        let (payload, path) = bytes.split_at(epoch.page_payload_len(page)?);
        let (seed, rest) = payload.split_first_chunk::<PUBLIC_SEED_BYTES>().unwrap();
        let (rotation_key, rows) = rest.split_first_chunk::<32>().unwrap();
        let rows = rows.as_chunks::<AX_SLOT_BYTES>().0;
        let subtree = page_root(epoch, rows.iter().map(slot_leaf));
        let tree = fold_path(EPOCH_NODE, subtree, page as usize, path);
        if rotation::commit(&table_root(epoch, seed, &tree), rotation_key) != pinned_root {
            return Err(AxError::InvalidPublicKeys);
        }
        Ok(Self {
            epoch,
            first_slot: epoch
                .first_slot
                .saturating_add(u64::from(page.saturating_mul(AX_PAGE_SLOTS))),
            bytes: payload.into(),
        })
    }

    /// Epoch schedule authenticated by the page.
    pub fn epoch(&self) -> AxEpoch {
        self.epoch
    }

    /// The first remaining slot after pruning.
    pub fn first_slot(&self) -> Slot {
        self.first_slot
    }

    /// Number of slot rows still resident.
    pub fn slot_count(&self) -> usize {
        self.bytes.len().saturating_sub(HEADER_BYTES) / AX_SLOT_BYTES
    }

    /// Forget expired rows, retaining only the authenticated suffix of the page.
    /// Allocate exactly the retained payload so even partially used pages release
    /// expired key material. A completely expired page releases its header too.
    pub fn retain_from(&mut self, slot: Slot) {
        let expired = slot
            .saturating_sub(self.first_slot)
            .min(self.slot_count() as Slot);
        if expired == 0 {
            return;
        }
        self.first_slot = self.first_slot.saturating_add(expired);
        if expired == self.slot_count() as Slot {
            self.bytes = Box::default();
            return;
        }
        let (header, rows) = self.bytes.split_at(HEADER_BYTES);
        let kept = &rows[(expired as usize).saturating_mul(AX_SLOT_BYTES)..];
        self.bytes = [header, kept].concat().into_boxed_slice();
    }

    /// Public material remaining in the verifier cache, excluding allocator
    /// overhead, page coordinates and the discarded epoch authentication path.
    pub fn public_bytes(&self) -> usize {
        self.bytes.len()
    }

    /// Checks that the signer's epoch and public seed match the authenticated page.
    pub fn matches_signer(&self, signer: &AxSigner) -> bool {
        self.epoch == signer.epoch && self.bytes.starts_with(&signer.public_seed)
    }

    /// Verify a vote or approval using only the compact row for this exact
    /// slot. A fallback public key is recovered from its signature and the
    /// supplied siblings must authenticate it to the row's ten-key subtree.
    pub fn verify(
        &self,
        message: AxMessage,
        signature: &AxSignature,
        proof: &[u8],
    ) -> Result<(), AxError> {
        let index = self.epoch.key_index(message, signature.ordinal)?;
        if proof.len() != message.proof_len() {
            return Err(AxError::InvalidSignature);
        }
        let row_index = message
            .slot()
            .checked_sub(self.first_slot)
            .filter(|&offset| offset < self.slot_count() as Slot)
            .ok_or(AxError::InvalidSignature)?;
        let seed = self.bytes.first_chunk::<PUBLIC_SEED_BYTES>().unwrap();
        let row = &self.bytes[HEADER_BYTES..].as_chunks::<AX_SLOT_BYTES>().0[row_index as usize];
        let offset = index as usize % KEYS_PER_SLOT;
        let key = recover_public_key(seed, index, message, signature)?;
        let valid = if let Some(i) = HAPPY.iter().position(|&i| i == offset) {
            row.as_chunks::<VALUE_BYTES>().0[i] == key
        } else {
            let position = FALLBACK
                .iter()
                .position(|&i| i == offset)
                .ok_or(AxError::InvalidSignature)?;
            let root = fold_path(FALLBACK_NODE, fallback_leaf(&key), position, proof);
            row[HAPPY_BYTES..] == root
        };
        valid.then_some(()).ok_or(AxError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::consensus_message::Block, std::sync::LazyLock};

    const SEED: [u8; 32] = [7; 32];
    static KEYS: LazyLock<AxEpochPublicKeys> =
        LazyLock::new(|| AxEpochPublicKeys::derive(AxEpoch::new(100, 37).unwrap(), &SEED));

    fn page(index: u32) -> AxPage {
        let bytes = KEYS.page_bytes(index).unwrap();
        AxPage::from_bytes(KEYS.epoch(), KEYS.root(), index, &bytes).unwrap()
    }

    #[test]
    fn page_coordinates_are_relative_to_epoch_and_strictly_bounded() {
        let epoch = AxEpoch::new(10_000, 10_000).unwrap();
        assert_eq!(epoch.page_count(), 625);
        assert_eq!(epoch.page_index(10_000).unwrap(), 0);
        assert_eq!(epoch.page_index(19_999).unwrap(), 624);
        assert_eq!(epoch.page_len(624).unwrap(), 2048);
        assert!(epoch.page_len(625).is_err());
        assert!(epoch.page_len(u32::MAX).is_err());
        assert!(epoch.page_index(9_999).is_err());
        assert!(epoch.page_index(20_000).is_err());
        assert!(epoch.page_index(u64::MAX).is_err());

        let last = AxEpoch::new(u64::MAX, 1).unwrap();
        let keys = AxEpochPublicKeys::derive(last, &SEED);
        let bytes = keys.page_bytes(0).unwrap();
        assert_eq!(bytes.len(), 168);
        let page = AxPage::from_bytes(last, keys.root(), 0, &bytes).unwrap();
        assert_eq!(page.first_slot(), u64::MAX);
        assert_eq!(page.slot_count(), 1);
    }

    #[test]
    fn page_commits_to_schedule_position_header_rows_and_siblings() {
        let epoch = KEYS.epoch();
        let root = KEYS.root();
        let wire = KEYS.page_bytes(1).unwrap();
        assert!(KEYS.page_bytes(3).is_err());
        assert!(AxPage::from_bytes(epoch, root, 0, &wire).is_err());
        assert!(AxPage::from_bytes(epoch, [0; 32], 1, &wire).is_err());
        for other in [AxEpoch::new(101, 37), AxEpoch::new(100, 38)] {
            assert!(AxPage::from_bytes(other.unwrap(), root, 1, &wire).is_err());
        }
        for offset in [0, 32, 64, 88, 112, 136, 1727, 1728, 1791] {
            let mut modified = wire.clone();
            modified[offset] ^= 1;
            assert!(AxPage::from_bytes(epoch, root, 1, &modified).is_err());
        }
        assert!(AxPage::from_bytes(epoch, root, 1, &wire[1..]).is_err());
        let mut extra = wire;
        extra.push(0);
        assert!(AxPage::from_bytes(epoch, root, 1, &extra).is_err());

        // Independent Python hashlib reference for the padded final page of
        // an epoch with three pages and a non-aligned first slot.
        let bytes = KEYS.page_bytes(2).unwrap();
        assert_eq!(bytes.len(), 648);
        assert_eq!(
            *hashv(&[&bytes]).as_bytes(),
            [
                0xe6, 0xa6, 0xe6, 0xf7, 0xbc, 0x61, 0x3f, 0xc3, 0xd0, 0xe8, 0x87, 0xc0, 0x32, 0x4f,
                0x2d, 0x3b, 0x87, 0x5c, 0xc1, 0x3b, 0x0d, 0x5d, 0xbe, 0xf2, 0x83, 0xf1, 0x8e, 0xe1,
                0x8d, 0x7f, 0xfa, 0xfb
            ]
        );
        let restored = AxEpochPublicKeys::from_bytes(epoch, root, &KEYS.to_bytes()).unwrap();
        assert_eq!(restored.page_bytes(2).unwrap(), bytes);
        let last = page(2);
        assert_eq!(last.first_slot(), 132);
        assert_eq!(last.slot_count(), 5);
        assert_eq!(last.public_bytes(), 64 + 5 * 104);
    }

    #[test]
    fn pruning_drops_expired_keys_without_renumbering_remaining_ones() {
        let dir = tempfile::tempdir().unwrap();
        let mut signer =
            AxSigner::initialize(KEYS.epoch(), SEED, dir.path().join("journal")).unwrap();
        let different =
            AxSigner::initialize(KEYS.epoch(), [8; 32], dir.path().join("other")).unwrap();
        let expired = AxMessage::Finalize(122);
        let kept = AxMessage::Finalize(123);
        let before = signer.sign(expired).unwrap();
        let after = signer.sign(kept).unwrap();
        let mut keys = page(1);
        assert!(keys.matches_signer(&signer));
        assert!(!keys.matches_signer(&different));
        assert_eq!(keys.public_bytes(), 64 + 16 * 104);
        keys.verify(expired, &before, &[]).unwrap();
        keys.retain_from(123);
        keys.retain_from(100);
        assert_eq!(keys.first_slot(), 123);
        assert_eq!(keys.slot_count(), 9);
        assert_eq!(keys.public_bytes(), 64 + 9 * 104);
        assert!(keys.verify(expired, &before, &[]).is_err());
        keys.verify(kept, &after, &[]).unwrap();
        keys.retain_from(u64::MAX);
        assert_eq!(keys.slot_count(), 0);
        assert_eq!(keys.public_bytes(), 0);
        assert!(keys.verify(kept, &after, &[]).is_err());
    }

    #[test]
    fn all_thirteen_key_addresses_verify_with_only_their_required_proofs() {
        let dir = tempfile::tempdir().unwrap();
        let mut signer =
            AxSigner::initialize(KEYS.epoch(), SEED, dir.path().join("journal")).unwrap();
        let keys = page(2);
        let wrong = page(1);
        let block = || Block::new_unique(136);
        let messages = [
            AxMessage::Notar(block()),
            AxMessage::NotarFallback(block()),
            AxMessage::NotarFallback(block()),
            AxMessage::NotarFallback(block()),
            AxMessage::NotarApproval(block()),
            AxMessage::NotarFallbackApproval(block()),
            AxMessage::NotarFallbackApproval(block()),
            AxMessage::NotarFallbackApproval(block()),
            AxMessage::NotarFallbackApproval(block()),
            AxMessage::Finalize(136),
            AxMessage::Skip(136),
            AxMessage::SkipFallback(136),
            AxMessage::SkipApproval(136),
        ];
        for (offset, message) in messages.into_iter().enumerate() {
            let sig = signer.sign(message).unwrap();
            let proof = signer.fallback_proof(message, sig.ordinal()).unwrap();
            assert_eq!(
                proof.len(),
                if matches!(offset, 0 | 4 | 9) { 0 } else { 128 }
            );
            assert_eq!(proof.len(), message.proof_len());
            KEYS.verify(message, &sig).unwrap();
            keys.verify(message, &sig, &proof).unwrap();
            assert!(wrong.verify(message, &sig, &proof).is_err());
            assert!(keys.verify(message, &sig, &[0; 129]).is_err());
            if !proof.is_empty() {
                assert!(keys.verify(message, &sig, &[]).is_err());
                assert!(keys.verify(message, &sig, &proof[..127]).is_err());
                for i in [0, 32, 64, 96] {
                    let mut modified = proof.clone();
                    modified[i] ^= 1;
                    assert!(keys.verify(message, &sig, &modified).is_err());
                }
            }
        }
        let skip = AxMessage::SkipApproval(136);
        let proof = signer.fallback_proof(skip, 0).unwrap();
        assert_eq!(
            *hashv(&[&proof]).as_bytes(),
            [
                0x28, 0x81, 0xce, 0xeb, 0x64, 0x67, 0x7a, 0x10, 0x51, 0xa1, 0x3d, 0x05, 0xbf, 0xe6,
                0x86, 0x5c, 0x48, 0x0c, 0x5a, 0x6d, 0xbf, 0x0b, 0x36, 0xe6, 0x26, 0x74, 0x07, 0x85,
                0x6f, 0x86, 0x38, 0x94
            ]
        );
        assert!(signer.fallback_proof(skip, 1).is_err());
        let sig = signer.sign(skip).unwrap();
        let another = signer.fallback_proof(AxMessage::Skip(136), 0).unwrap();
        assert!(keys.verify(skip, &sig, &another).is_err());
        assert!(
            keys.verify(AxMessage::SkipApproval(135), &sig, &proof)
                .is_err()
        );
    }
}
