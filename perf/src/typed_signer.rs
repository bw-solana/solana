use {
    ml_dsa::MlDsa44,
    slh_dsa::Sha2_128s,
    solana_message::v2::{
        ML_DSA_44_PUBLIC_KEY_SIZE, ML_DSA_44_SCHEME, ML_DSA_44_SIGNATURE_SIZE,
        SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE, SLH_DSA_SHA2_128S_SCHEME,
        SLH_DSA_SHA2_128S_SIGNATURE_SIZE,
    },
    solana_pubkey::Pubkey,
    solana_sdk_ids::system_program,
    solana_sha256_hasher::hash,
};

const ADDRESS_DOMAIN: &[u8] = b"typed-signer";

fn find_address(scheme: u8, public_key: &[u8]) -> (Pubkey, u8) {
    let key_hash = hash(public_key);
    Pubkey::find_program_address(
        &[ADDRESS_DOMAIN, &[scheme], key_hash.as_ref()],
        &system_program::ID,
    )
}

fn verify_address(payer: &Pubkey, scheme: u8, bump: u8, public_key: &[u8]) -> bool {
    let key_hash = hash(public_key);
    let address = Pubkey::create_program_address(
        &[ADDRESS_DOMAIN, &[scheme], key_hash.as_ref(), &[bump]],
        &system_program::ID,
    );
    address.as_ref() == Ok(payer)
}

pub fn find_ml_dsa_44_address(public_key: &[u8; ML_DSA_44_PUBLIC_KEY_SIZE]) -> (Pubkey, u8) {
    find_address(ML_DSA_44_SCHEME, public_key)
}

pub fn verify_ml_dsa_44(
    payer: &Pubkey,
    message: &[u8],
    bump: u8,
    public_key: &[u8; ML_DSA_44_PUBLIC_KEY_SIZE],
    signature: &[u8; ML_DSA_44_SIGNATURE_SIZE],
) -> bool {
    if !verify_address(payer, ML_DSA_44_SCHEME, bump, public_key) {
        return false;
    }

    let Some(signature) = ml_dsa::Signature::<MlDsa44>::decode(signature.into()) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa44>::decode(public_key.into()).verify_with_context(
        message,
        &[],
        &signature,
    )
}

pub fn find_slh_dsa_sha2_128s_address(
    public_key: &[u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE],
) -> (Pubkey, u8) {
    find_address(SLH_DSA_SHA2_128S_SCHEME, public_key)
}

pub fn verify_slh_dsa_sha2_128s(
    payer: &Pubkey,
    message: &[u8],
    bump: u8,
    public_key: &[u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE],
    signature: &[u8; SLH_DSA_SHA2_128S_SIGNATURE_SIZE],
) -> bool {
    if !verify_address(payer, SLH_DSA_SHA2_128S_SCHEME, bump, public_key) {
        return false;
    }

    let (Ok(public_key), Ok(signature)) = (
        slh_dsa::VerifyingKey::<Sha2_128s>::try_from(public_key.as_slice()),
        slh_dsa::Signature::try_from(signature.as_slice()),
    ) else {
        return false;
    };
    public_key
        .try_verify_with_context(message, &[], &signature)
        .is_ok()
}
