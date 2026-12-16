// Offline storage for public keys only. The seed travels with the ciphertext,
// so this removes plaintext from the package but is not a secret store.
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicKeys {
    pub challenge_public_key: String,
    pub proof_encryption_public_key: String,
    pub login_public_key: String,
}

pub fn cipher(seed: &[u8]) -> Result<Aes256Gcm, ()> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"Device Proof Agent"), seed)
        .expand(b"offline public keys v1", &mut *key)
        .map_err(|_| ())?;
    Aes256Gcm::new_from_slice(&*key).map_err(|_| ())
}

pub fn fingerprint(plaintext: &[u8]) -> String {
    format!("{:x}", Sha256::digest(plaintext))
}

pub fn open(bytes: &[u8], approved_fingerprint: &str) -> Result<PublicKeys, ()> {
    let (seed, rest) = bytes.split_at_checked(32).ok_or(())?;
    let (nonce, ciphertext) = rest.split_at_checked(12).ok_or(())?;
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| ())?;
    let plaintext = Zeroizing::new(
        cipher(seed)?
            .decrypt(&nonce.into(), ciphertext)
            .map_err(|_| ())?,
    );
    // A valid GCM tag alone cannot establish who created an offline bundle.
    if fingerprint(&plaintext) != approved_fingerprint {
        return Err(());
    }
    serde_json::from_slice(&plaintext).map_err(|_| ())
}
