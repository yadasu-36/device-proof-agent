use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::DhP256HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::EncodePublicKey;
use rand_core::{OsRng, TryRngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{ChallengeAction, ChallengeClaims, DeviceProof, ProofError};

const INFO: &[u8] = b"DPA-SEALED-PROOF-V1\0";
type ProofKem = DhP256HkdfSha256;

pub fn recipient_hash(key: &VerifyingKey) -> Result<String, ProofError> {
    let spki = key.to_public_key_der().map_err(|_| ProofError::Envelope)?;
    Ok(crate::hex(&Sha256::digest(spki.as_bytes())))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealedProof {
    pub encapsulated_key: String,
    pub ciphertext: String,
}

impl SealedProof {
    pub fn encrypt(proof: &DeviceProof, recipient: &VerifyingKey) -> Result<Self, ProofError> {
        if recipient_hash(recipient)? != proof.payload.challenge.proof_key_hash {
            return Err(ProofError::Envelope);
        }
        let public =
            <ProofKem as Kem>::PublicKey::from_bytes(recipient.to_encoded_point(false).as_bytes())
                .map_err(|_| ProofError::Envelope)?;
        let plaintext =
            Zeroizing::new(serde_json::to_vec(proof).map_err(|_| ProofError::Envelope)?);
        let (encapsulated, ciphertext) =
            hpke::single_shot_seal::<AesGcm256, HkdfSha256, ProofKem, _>(
                &OpModeS::Base,
                &public,
                INFO,
                &plaintext,
                &proof.payload.challenge.canonical_bytes(),
                &mut OsRng.unwrap_err(),
            )
            .map_err(|_| ProofError::Envelope)?;
        Ok(Self {
            encapsulated_key: URL_SAFE_NO_PAD.encode(encapsulated.to_bytes()),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        })
    }

    pub fn open_and_verify(
        &self,
        recipient: &p256::SecretKey,
        expected: &ChallengeClaims,
        trusted_device: &VerifyingKey,
        now: u64,
    ) -> Result<DeviceProof, ProofError> {
        let spki = trusted_device
            .to_public_key_der()
            .map_err(|_| ProofError::InvalidProof)?;
        self.open_and_verify_spki(recipient, expected, spki.as_bytes(), now)
    }

    pub fn open_and_verify_spki(
        &self,
        recipient: &p256::SecretKey,
        expected: &ChallengeClaims,
        trusted_spki: &[u8],
        now: u64,
    ) -> Result<DeviceProof, ProofError> {
        let proof = self.decrypt(recipient, expected, now)?;
        proof.verify_for_spki(expected, trusted_spki, now)?;
        Ok(proof)
    }

    pub fn open_for_enrollment(
        &self,
        recipient: &p256::SecretKey,
        expected: &ChallengeClaims,
        now: u64,
    ) -> Result<DeviceProof, ProofError> {
        if expected.action == ChallengeAction::Login {
            return Err(ProofError::InvalidProof);
        }
        let proof = self.decrypt(recipient, expected, now)?;
        let spki = URL_SAFE_NO_PAD
            .decode(&proof.payload.public_key_spki)
            .map_err(|_| ProofError::InvalidProof)?;
        proof.verify_for_spki(expected, &spki, now)?;
        Ok(proof)
    }

    fn decrypt(
        &self,
        recipient: &p256::SecretKey,
        expected: &ChallengeClaims,
        now: u64,
    ) -> Result<DeviceProof, ProofError> {
        crate::validate_claims(expected, now)?;
        if recipient_hash(&recipient.public_key().into())? != expected.proof_key_hash {
            return Err(ProofError::Envelope);
        }
        if self.encapsulated_key.len() != 87 || self.ciphertext.len() > 128 * 1024 {
            return Err(ProofError::Envelope);
        }
        let private =
            <ProofKem as Kem>::PrivateKey::from_bytes(&Zeroizing::new(recipient.to_bytes())[..])
                .map_err(|_| ProofError::Envelope)?;
        let encapsulated = <ProofKem as Kem>::EncappedKey::from_bytes(
            &URL_SAFE_NO_PAD
                .decode(&self.encapsulated_key)
                .map_err(|_| ProofError::Envelope)?,
        )
        .map_err(|_| ProofError::Envelope)?;
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&self.ciphertext)
            .map_err(|_| ProofError::Envelope)?;
        let plaintext = Zeroizing::new(
            hpke::single_shot_open::<AesGcm256, HkdfSha256, ProofKem>(
                &OpModeR::Base,
                &private,
                &encapsulated,
                INFO,
                &ciphertext,
                &expected.canonical_bytes(),
            )
            .map_err(|_| ProofError::Envelope)?,
        );
        serde_json::from_slice(&plaintext).map_err(|_| ProofError::Envelope)
    }
}
