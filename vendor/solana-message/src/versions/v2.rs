//! The transaction v2 message and its separately serialized typed signer.

use {super::v1, alloc::sync::Arc, solana_hash::Hash};

pub const V2_PREFIX: u8 = 0x82;
pub const MAX_TRANSACTION_SIZE: usize = 16_384;
pub const ED25519_SCHEME: u8 = 0;
pub const ED25519_SIGNATURE_SIZE: usize = 64;
pub const ML_DSA_44_SCHEME: u8 = 1;
pub const ML_DSA_44_PUBLIC_KEY_SIZE: usize = 1312;
pub const ML_DSA_44_SIGNATURE_SIZE: usize = 2420;
pub const SLH_DSA_SHA2_128S_SCHEME: u8 = 2;
pub const SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE: usize = 32;
pub const SLH_DSA_SHA2_128S_SIGNATURE_SIZE: usize = 7856;

/// Complete typed signer record length, including the scheme byte.
pub fn signer_size(scheme: u8) -> Option<usize> {
    match scheme {
        ED25519_SCHEME => Some(1 + ED25519_SIGNATURE_SIZE),
        ML_DSA_44_SCHEME => Some(2 + ML_DSA_44_PUBLIC_KEY_SIZE + ML_DSA_44_SIGNATURE_SIZE),
        SLH_DSA_SHA2_128S_SCHEME => {
            Some(2 + SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE + SLH_DSA_SHA2_128S_SIGNATURE_SIZE)
        }
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypedSigner(Arc<[u8]>);

impl TypedSigner {
    pub fn from_wire(bytes: &[u8]) -> Option<Self> {
        (signer_size(*bytes.first()?)? == bytes.len()).then(|| Self(bytes.into()))
    }

    pub fn from_parts(scheme: u8, payload: &[u8]) -> Option<Self> {
        let size = signer_size(scheme)?;
        if payload.len() != size - 1 {
            return None;
        }
        let mut bytes = Arc::<[u8]>::new_uninit_slice(size);
        let bytes_mut = Arc::get_mut(&mut bytes)?;
        bytes_mut[0].write(scheme);
        for (dst, src) in bytes_mut[1..].iter_mut().zip(payload) {
            dst.write(*src);
        }
        // SAFETY: Each element was initialized above.
        Some(Self(unsafe { bytes.assume_init() }))
    }

    pub fn ed25519(signature: [u8; ED25519_SIGNATURE_SIZE]) -> Self {
        let mut bytes = [ED25519_SCHEME; 1 + ED25519_SIGNATURE_SIZE];
        bytes[1..].copy_from_slice(&signature);
        Self(bytes.as_slice().into())
    }

    pub fn ml_dsa_44(
        bump: u8,
        public_key: &[u8; ML_DSA_44_PUBLIC_KEY_SIZE],
        signature: &[u8; ML_DSA_44_SIGNATURE_SIZE],
    ) -> Self {
        let mut bytes = [0; 2 + ML_DSA_44_PUBLIC_KEY_SIZE + ML_DSA_44_SIGNATURE_SIZE];
        bytes[0] = ML_DSA_44_SCHEME;
        bytes[1] = bump;
        let (key_bytes, signature_bytes) = bytes[2..].split_at_mut(ML_DSA_44_PUBLIC_KEY_SIZE);
        key_bytes.copy_from_slice(public_key);
        signature_bytes.copy_from_slice(signature);
        Self(bytes.as_slice().into())
    }

    pub fn slh_dsa_sha2_128s(
        bump: u8,
        public_key: &[u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE],
        signature: &[u8; SLH_DSA_SHA2_128S_SIGNATURE_SIZE],
    ) -> Self {
        let mut bytes =
            [0; 2 + SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE + SLH_DSA_SHA2_128S_SIGNATURE_SIZE];
        bytes[0] = SLH_DSA_SHA2_128S_SCHEME;
        bytes[1] = bump;
        let (key_bytes, signature_bytes) =
            bytes[2..].split_at_mut(SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE);
        key_bytes.copy_from_slice(public_key);
        signature_bytes.copy_from_slice(signature);
        Self(bytes.as_slice().into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Debug)]
pub struct Message {
    inner: v1::Message,
    authorization: Option<(TypedSigner, Hash)>,
}

impl PartialEq for Message {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner && self.typed_signer() == other.typed_signer()
    }
}

impl Eq for Message {}

impl Message {
    pub fn new(inner: v1::Message) -> Self {
        Self {
            inner,
            authorization: None,
        }
    }

    pub fn as_v1(&self) -> &v1::Message {
        &self.inner
    }

    pub fn into_v1(self) -> v1::Message {
        self.inner
    }

    pub fn into_parts(self) -> (v1::Message, Option<(TypedSigner, Hash)>) {
        (self.inner, self.authorization)
    }

    pub(super) fn set_recent_blockhash(&mut self, hash: Hash) {
        self.inner.lifetime_specifier = hash;
        self.authorization = None;
    }

    /// Attach the typed authorization and the hash of the exact message bytes.
    pub fn with_signer(mut self, signer: TypedSigner, hash: Hash) -> Self {
        self.authorization = Some((signer, hash));
        self
    }

    pub fn typed_signer(&self) -> Option<&TypedSigner> {
        self.authorization.as_ref().map(|(signer, _)| signer)
    }

    pub fn precomputed_hash(&self) -> Option<Hash> {
        self.authorization.as_ref().map(|(_, hash)| hash.clone())
    }

    pub fn size(&self) -> usize {
        1 + self.inner.size()
    }
}

#[cfg(feature = "stable-abi")]
impl solana_frozen_abi::stable_abi::StableAbi for Message {
    fn random_with_context(
        rng: &mut (impl solana_frozen_abi::rand::RngCore + ?Sized),
        _: (),
    ) -> Self {
        Self::new(v1::Message::random(rng))
    }
}

#[cfg(feature = "frozen-abi")]
impl solana_frozen_abi::abi_example::AbiExample for Message {
    fn example() -> Self {
        Self::new(v1::Message::example())
    }
}
