//! One-time authorization of an epoch's successor root.
//!
//! The on-chain root is a two-leaf commitment to the slot table root and
//! a dedicated WOTS-TS public key. Revealing both leaves lets the registry
//! verify a rotation without loading the slot table. Radix 64 keeps the
//! proof small enough to submit in a legacy Solana transaction.

use super::{
    AxEpochPublicKeys, AxError, AxRoot, AxSigner, RANDOMIZER_BYTES, VALUE_BYTES, Wots, hashv,
};

// This address is disjoint from every slot key. The table root also serves
// as the public seed for these chains, binding them to this epoch's table.
const ROTATION_INDEX: u32 = u32::MAX;
const ROTATION_CHAINS: usize = 32;
const ROTATION_WOTS: Wots<ROTATION_CHAINS> = Wots {
    digit_bits: 6,
    target_sum: 1008,
};
const PREFIX_BYTES: usize = 2 * size_of::<AxRoot>();
/// Byte length of an authorization proof for the next epoch's root.
pub const AX_ROTATION_PROOF_BYTES: usize =
    PREFIX_BYTES + RANDOMIZER_BYTES + ROTATION_CHAINS * VALUE_BYTES;

pub(super) fn public_key(secret: &AxRoot, table_root: &AxRoot) -> AxRoot {
    ROTATION_WOTS.public_key(secret, table_root, ROTATION_INDEX)
}

pub(super) fn commit(table_root: &AxRoot, rotation_key: &AxRoot) -> AxRoot {
    *hashv(&[b"AGAVE_AX_EPOCH_ROOT_V2", table_root, rotation_key]).as_bytes()
}

fn payload(current: &AxRoot, next: &AxRoot) -> AxRoot {
    *hashv(&[b"AGAVE_AX_ROTATION_V1", current, next]).as_bytes()
}

impl AxSigner {
    /// Authorizes one successor root, deriving the current public table from scratch.
    /// Use [Self::sign_rotation_with_keys] when the authenticated table is available.
    pub fn sign_rotation(&mut self, next_root: AxRoot) -> Result<Vec<u8>, AxError> {
        self.sign_rotation_with_keys(&self.public_keys(), next_root)
    }

    /// Signs one successor root under a dedicated key. Retries reproduce the
    /// same proof even after a restart. The caller supplies the current epoch's
    /// public table authenticated against the on-chain root.
    pub fn sign_rotation_with_keys(
        &mut self,
        current: &AxEpochPublicKeys,
        next_root: AxRoot,
    ) -> Result<Vec<u8>, AxError> {
        if self.journal_failed {
            return Err(AxError::InvalidJournal);
        }
        if !self.matches_public_seed(current)
            || public_key(&self.secret_seed, &current.table_root) != current.rotation_key
        {
            return Err(AxError::InvalidPublicKeys);
        }
        let message = payload(&current.root(), &next_root);
        let journal_index = self.epoch.key_count() as u32;
        match self.signed.get(&journal_index) {
            Some(previous) if *previous != message => return Err(AxError::Exhausted),
            Some(_) => (),
            None => self.persist(journal_index, message)?,
        }
        let mut proof = vec![0; AX_ROTATION_PROOF_BYTES];
        proof[..32].copy_from_slice(&current.table_root);
        proof[32..PREFIX_BYTES].copy_from_slice(&current.rotation_key);
        ROTATION_WOTS.sign(
            &self.secret_seed,
            &current.table_root,
            ROTATION_INDEX,
            &message,
            &mut proof[PREFIX_BYTES..],
        )?;
        Ok(proof)
    }
}

/// Verifies that the current on-chain Ax root authorizes the successor root.
/// The registry must separately enforce the voter, epoch and write-once rules.
pub fn verify_rotation(current_root: AxRoot, next_root: AxRoot, proof: &[u8]) -> bool {
    if proof.len() != AX_ROTATION_PROOF_BYTES {
        return false;
    }
    let (table_root, rest) = proof.split_first_chunk::<32>().unwrap();
    let (rotation_key, signature) = rest.split_first_chunk::<32>().unwrap();
    commit(table_root, rotation_key) == current_root
        && ROTATION_WOTS
            .recover(
                table_root,
                ROTATION_INDEX,
                &payload(&current_root, &next_root),
                signature,
            )
            .is_ok_and(|key| key == *rotation_key)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::ax::{AxEpoch, AxMessage},
    };

    #[test]
    fn rotation_is_authenticated_and_journaled_separately() {
        let epoch = AxEpoch::new(100, 1).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal");
        let mut signer = AxSigner::initialize(epoch, [7; 32], &path).unwrap();
        let current = signer.public_keys();
        let next = [3; 32];
        let proof = signer.sign_rotation_with_keys(&current, next).unwrap();
        assert_eq!(proof.len(), 848);
        // Independent SHA-256 reference using integer base-64 digits.
        assert_eq!(
            current.root(),
            [
                0x25, 0x33, 0xf4, 0x23, 0x81, 0x2a, 0xe8, 0xe6, 0x65, 0x60, 0x6a, 0xf4, 0x32, 0xa7,
                0xff, 0x91, 0x8a, 0xdd, 0xce, 0xc8, 0x6c, 0x27, 0x88, 0xbf, 0x2e, 0x9c, 0x8a, 0x13,
                0xe7, 0x1a, 0xb4, 0xef
            ]
        );
        assert_eq!(
            *hashv(&[&proof]).as_bytes(),
            [
                0xab, 0x57, 0x40, 0xf2, 0x57, 0x21, 0xb7, 0x09, 0x07, 0xf8, 0xab, 0x4c, 0x60, 0x28,
                0x37, 0xf6, 0xd1, 0x28, 0x5e, 0x7f, 0xa9, 0x6d, 0xcb, 0x68, 0x43, 0x0f, 0x4e, 0xb9,
                0xd9, 0x2d, 0x39, 0x8e
            ]
        );
        assert!(verify_rotation(current.root(), next, &proof));
        assert!(!verify_rotation([0; 32], next, &proof));
        assert!(!verify_rotation(current.root(), [4; 32], &proof));
        assert!(!verify_rotation(current.root(), next, &proof[1..]));
        for offset in [0, 32, 64, 80, 847] {
            let mut modified = proof.clone();
            modified[offset] ^= 1;
            assert!(!verify_rotation(current.root(), next, &modified));
        }
        let mut bytes = current.to_bytes();
        assert_eq!(bytes.len(), epoch.public_table_len());
        *bytes.last_mut().unwrap() ^= 1;
        assert!(AxEpochPublicKeys::from_bytes(epoch, current.root(), &bytes).is_err());
        let vote = signer.sign(AxMessage::Skip(100)).unwrap();
        drop(signer);
        let mut signer = AxSigner::open(epoch, [7; 32], &path).unwrap();
        assert_eq!(signer.sign_rotation(next).unwrap(), proof);
        assert!(matches!(
            signer.sign_rotation([4; 32]),
            Err(AxError::Exhausted)
        ));
        assert_eq!(signer.sign(AxMessage::Skip(100)).unwrap(), vote);
    }
}
