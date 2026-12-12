//! Terminal authentication for blocks on an opt-in Quantumglow cluster.

use {
    sha2::{Digest, Sha384},
    slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey},
    solana_address::Address as Pubkey,
    solana_clock::Slot,
    std::{io, path::Path, sync::LazyLock},
};

pub const BLOCK_COMMITMENT_SIGNATURE_LEN: usize = 7856;
pub const BLOCK_COMMITMENT_CONFIG: &[u8] = b"quantumglow-v1";
const TRAILER_MAGIC: &[u8] = b"quantumglow-block-commitment-v1";
const SIGNING_CONTEXT: &[u8] = b"agave-quantumglow-block-v1";
const TRAILER_LEN: usize = TRAILER_MAGIC.len() + BLOCK_COMMITMENT_SIGNATURE_LEN;

// Off-curve SHA-256 digest of "agave-quantumglow-genesis-registry-v1" followed by 0x00.
// No validator can sign for the owner or install a program at this address.
pub const COMMITMENT_REGISTRY_OWNER: Pubkey = Pubkey::new_from_array([
    228, 136, 79, 47, 177, 216, 91, 166, 240, 49, 252, 123, 17, 23, 142, 158, 122, 152, 91, 85, 170,
    182, 248, 172, 89, 208, 25, 84, 210, 103, 183, 147,
]);

pub fn commitment_config_address() -> Pubkey {
    static ADDRESS: LazyLock<Pubkey> =
        LazyLock::new(|| Pubkey::find_program_address(&[b"config"], &COMMITMENT_REGISTRY_OWNER).0);
    *ADDRESS
}

pub fn commitment_key_address(leader: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"block-key", leader.as_ref()], &COMMITMENT_REGISTRY_OWNER).0
}

pub fn ax_epoch_key_address(vote_account: &Pubkey, epoch: u64) -> Pubkey {
    Pubkey::find_program_address(
        &[b"ax-epoch", vote_account.as_ref(), &epoch.to_le_bytes()],
        &COMMITMENT_REGISTRY_OWNER,
    )
    .0
}

pub fn commitment_enabled(owner: &Pubkey, data: &[u8]) -> bool {
    *owner == COMMITMENT_REGISTRY_OWNER && data == BLOCK_COMMITMENT_CONFIG
}

pub fn parse_registered_key(owner: &Pubkey, data: &[u8]) -> Option<[u8; 32]> {
    if *owner != COMMITMENT_REGISTRY_OWNER {
        return None;
    }
    data.try_into().ok()
}

/// Hashes the ordered, length-delimited block components up to the trailer.
#[derive(Clone)]
pub struct BlockBodyHasher(Sha384);

impl Default for BlockBodyHasher {
    fn default() -> Self {
        let mut hasher = Sha384::new();
        hasher.update(b"agave-quantumglow-block-body-v1");
        Self(hasher)
    }
}

impl BlockBodyHasher {
    pub fn update_component(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }

    pub fn digest(&self) -> [u8; 48] {
        self.0.clone().finalize().into()
    }
}

pub struct BlockCommitmentKeypair(SigningKey<Sha2_128s>);

impl BlockCommitmentKeypair {
    pub fn read(path: &Path) -> io::Result<Self> {
        Self::from_bytes(&std::fs::read(path)?)
    }

    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        SigningKey::try_from(bytes).map(Self).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a 64-byte SLH-DSA-SHA2-128s keypair",
            )
        })
    }

    pub fn verifying_key(&self) -> [u8; 32] {
        self.0.as_ref().to_bytes().into()
    }

    pub fn sign(
        &self,
        slot: Slot,
        leader: &Pubkey,
        body_digest: &[u8; 48],
    ) -> [u8; BLOCK_COMMITMENT_SIGNATURE_LEN] {
        self.0
            .try_sign_with_context(
                &signing_message(slot, leader, body_digest),
                SIGNING_CONTEXT,
                None,
            )
            .expect("fixed SLH-DSA context is at most 255 bytes")
            .to_bytes()
            .into()
    }
}

fn signing_message(slot: Slot, leader: &Pubkey, body_digest: &[u8; 48]) -> [u8; 88] {
    let mut message = [0; 88];
    message[..8].copy_from_slice(&slot.to_le_bytes());
    message[8..40].copy_from_slice(leader.as_ref());
    message[40..].copy_from_slice(body_digest);
    message
}

pub fn verify_commitment(
    key: &[u8; 32],
    slot: Slot,
    leader: &Pubkey,
    body_digest: &[u8; 48],
    signature: &[u8; BLOCK_COMMITMENT_SIGNATURE_LEN],
) -> bool {
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::<Sha2_128s>::try_from(key.as_slice()),
        Signature::<Sha2_128s>::try_from(signature.as_slice()),
    ) else {
        return false;
    };
    key.try_verify_with_context(
        &signing_message(slot, leader, body_digest),
        SIGNING_CONTEXT,
        &signature,
    )
    .is_ok()
}

pub fn append_commitment(
    component: &mut Vec<u8>,
    signature: &[u8; BLOCK_COMMITMENT_SIGNATURE_LEN],
) {
    component.extend_from_slice(TRAILER_MAGIC);
    component.extend_from_slice(signature);
}

pub fn split_commitment(
    component: &[u8],
) -> Option<(&[u8], &[u8; BLOCK_COMMITMENT_SIGNATURE_LEN])> {
    let (tick, trailer) = component.split_at_checked(component.len().checked_sub(TRAILER_LEN)?)?;
    let signature = trailer.strip_prefix(TRAILER_MAGIC)?.try_into().ok()?;
    Some((tick, signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_addresses_are_off_curve() {
        let leader = Pubkey::new_from_array([9; 32]);
        assert!(!COMMITMENT_REGISTRY_OWNER.is_on_curve());
        assert!(!commitment_config_address().is_on_curve());
        assert!(!commitment_key_address(&leader).is_on_curve());
        assert!(!ax_epoch_key_address(&leader, 0).is_on_curve());
    }

    #[test]
    fn commitment_covers_slot_leader_and_ordered_components() {
        let signing_key =
            SigningKey::<Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        let key = BlockCommitmentKeypair(signing_key);
        let leader = Pubkey::new_from_array([9; 32]);
        let mut body = BlockBodyHasher::default();
        body.update_component(b"header");
        body.update_component(b"last tick");
        let digest = body.digest();
        let signature = key.sign(12, &leader, &digest);
        let mut terminal = b"last tick".to_vec();
        append_commitment(&mut terminal, &signature);

        let (tick, signature) = split_commitment(&terminal).unwrap();
        assert_eq!(tick, b"last tick");
        assert!(verify_commitment(
            &key.verifying_key(),
            12,
            &leader,
            &digest,
            signature
        ));
        assert!(!verify_commitment(
            &key.verifying_key(),
            13,
            &leader,
            &digest,
            signature
        ));
        assert!(!verify_commitment(
            &key.verifying_key(),
            12,
            &Pubkey::new_from_array([8; 32]),
            &digest,
            signature,
        ));

        let mut reordered = BlockBodyHasher::default();
        reordered.update_component(tick);
        reordered.update_component(b"header");
        assert!(!verify_commitment(
            &key.verifying_key(),
            12,
            &leader,
            &reordered.digest(),
            signature,
        ));

        terminal.push(0);
        assert!(split_commitment(&terminal).is_none());
    }
}
