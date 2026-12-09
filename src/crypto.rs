//! Post-quantum crypto layer. No elliptic curves anywhere.
//! Signatures: ML-DSA-65 (FIPS 204, NIST level 3). Hashing: SHA3-256.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha3::{Digest, Sha3_256};

pub type Hash = [u8; 32];
pub type Address = [u8; 32];

/// Version byte on every key/signature: lets the scheme be swapped later (crypto agility).
pub const SCHEME_MLDSA65: u8 = 1;

/// Domain-separation contexts (passed as FIPS 204 ctx) so a tx sig can never be replayed as a vote.
pub const CTX_TX: &[u8] = b"qchain/tx/v1";
pub const CTX_VOTE: &[u8] = b"qchain/vote/v1";
pub const CTX_P2P: &[u8] = b"qchain/p2p/v1";

pub fn sha3(data: &[u8]) -> Hash {
    Sha3_256::digest(data).into()
}

pub fn address_of(pk: &[u8]) -> Address {
    let mut v = vec![SCHEME_MLDSA65];
    v.extend_from_slice(pk);
    sha3(&v)
}

pub struct Keypair {
    sk: ml_dsa_65::PrivateKey,
    pub pk: Vec<u8>,
}

impl Keypair {
    pub fn generate() -> Self {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
        Keypair { sk, pk: pk.into_bytes().to_vec() }
    }
    /// Deterministic key from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Keypair { sk, pk: pk.into_bytes().to_vec() }
    }
    pub fn address(&self) -> Address {
        address_of(&self.pk)
    }
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        self.sk.try_sign(msg, ctx).expect("sign").to_vec()
    }
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; ml_dsa_65::PK_LEN]>::try_from(pk),
        <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig),
    ) else {
        return false;
    };
    match ml_dsa_65::PublicKey::try_from_bytes(pk) {
        Ok(pk) => pk.verify(msg, &sig, ctx),
        Err(_) => false,
    }
}

pub fn short(h: &[u8]) -> String {
    hex::encode(&h[..6])
}

/// Bounded deserializer for untrusted bytes (same encoding as bincode::serialize, but
/// length-limited so a hostile peer can't make us allocate gigabytes).
pub fn de<T: serde::de::DeserializeOwned>(b: &[u8]) -> Option<T> {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(b.len() as u64)
        .deserialize(b)
        .ok()
}
