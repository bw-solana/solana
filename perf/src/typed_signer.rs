use {
    ml_dsa::{MlDsa44, Signature, VerifyingKey},
    solana_message::v2::ML_DSA_44_SCHEME,
    solana_pubkey::Pubkey,
    solana_sdk_ids::system_program,
    solana_sha256_hasher::hash,
};

const ADDRESS_DOMAIN: &[u8] = b"typed-signer";

pub fn find_ml_dsa_44_address(public_key: &[u8; 1312]) -> (Pubkey, u8) {
    let key_hash = hash(public_key);
    Pubkey::find_program_address(
        &[ADDRESS_DOMAIN, &[ML_DSA_44_SCHEME], key_hash.as_ref()],
        &system_program::ID,
    )
}

pub fn verify_ml_dsa_44(
    payer: &Pubkey,
    message: &[u8],
    bump: u8,
    public_key: &[u8; 1312],
    signature: &[u8; 2420],
) -> bool {
    let key_hash = hash(public_key);
    let address = Pubkey::create_program_address(
        &[
            ADDRESS_DOMAIN,
            &[ML_DSA_44_SCHEME],
            key_hash.as_ref(),
            &[bump],
        ],
        &system_program::ID,
    );
    if address.as_ref() != Ok(payer) {
        return false;
    }

    let Some(signature) = Signature::<MlDsa44>::decode(signature.into()) else {
        return false;
    };
    VerifyingKey::<MlDsa44>::decode(public_key.into()).verify_with_context(message, &[], &signature)
}
