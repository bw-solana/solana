//! On-chain registry for Quantumglow's one-time vote and block commitment keys.

use {solana_address::Address as Pubkey, std::sync::LazyLock};

pub const BLOCK_COMMITMENT_CONFIG: &[u8] = b"quantumglow-v3";

// Opt-in native registry id. Off-curve SHA-256 digest of
// "agave-quantumglow-genesis-registry-v1" followed by 0x00.
pub const COMMITMENT_REGISTRY_OWNER: Pubkey = Pubkey::new_from_array([
    228, 136, 79, 47, 177, 216, 91, 166, 240, 49, 252, 123, 17, 23, 142, 158, 122, 152, 91, 85,
    170, 182, 248, 172, 89, 208, 25, 84, 210, 103, 183, 147,
]);

pub fn commitment_config_address() -> Pubkey {
    static ADDRESS: LazyLock<Pubkey> =
        LazyLock::new(|| Pubkey::find_program_address(&[b"config"], &COMMITMENT_REGISTRY_OWNER).0);
    *ADDRESS
}

pub fn ax_epoch_key_seeds<'a>(vote: &'a Pubkey, epoch: &'a [u8; 8]) -> [&'a [u8]; 3] {
    [b"ax-epoch", vote.as_ref(), epoch]
}

pub fn ax_epoch_key_address(vote_account: &Pubkey, epoch: u64) -> Pubkey {
    Pubkey::find_program_address(
        &ax_epoch_key_seeds(vote_account, &epoch.to_le_bytes()),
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ax_registry_separates_voters_and_epochs() {
        let voter = Pubkey::new_unique();
        let address = ax_epoch_key_address(&voter, 0);
        assert!(!address.is_on_curve());
        assert_ne!(address, ax_epoch_key_address(&voter, 1));
        assert_ne!(address, ax_epoch_key_address(&Pubkey::new_unique(), 0));
        assert!(!commitment_enabled(
            &COMMITMENT_REGISTRY_OWNER,
            b"quantumglow-v2"
        ));
    }
}
