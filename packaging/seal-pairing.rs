// Rotation tool. Only the three validated public SPKI fields enter the bundle.
#[path = "../src/pairing.rs"]
mod pairing;

use std::io::Write;

use aes_gcm::aead::Aead;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::DecodePublicKey;
use rand_core::{OsRng, TryRngCore};
use rsa::traits::PublicKeyParts;
use serde_json::Value;
use zeroize::Zeroizing;

fn main() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    let source = args.next().ok_or("Provide the paired public profile")?;
    let output = args.next().ok_or("Provide a new output path")?;
    if args.next().is_some() {
        return Err("Expected an input profile and an output path");
    }
    let data = std::fs::read(source).map_err(|_| "Cannot read profile")?;
    let profile: Value = serde_json::from_slice(&data).map_err(|_| "Invalid JSON")?;
    let public_key = |value: &Value| {
        URL_SAFE_NO_PAD
            .decode(value.as_str().ok_or("Missing public key")?)
            .map_err(|_| "Invalid public key encoding")
    };
    let challenge = public_key(&profile["challengePublicKey"])?;
    let proof = public_key(&profile["proofEncryptionPublicKey"])?;
    let login = public_key(
        profile["window"]
            .get("loginPublicKey")
            .unwrap_or(&profile["loginPublicKey"]),
    )?;
    let p256 =
        |bytes: &[u8]| VerifyingKey::from_public_key_der(bytes).map_err(|_| "Expected P-256 SPKI");
    let rsa = rsa::RsaPublicKey::from_public_key_der(&login).map_err(|_| "Expected RSA SPKI")?;
    if p256(&challenge)? == p256(&proof)? || rsa.n().bits() < 2048 {
        return Err("Use independent P-256 keys and RSA of at least 2048 bits");
    }
    let keys = pairing::PublicKeys {
        challenge_public_key: URL_SAFE_NO_PAD.encode(challenge),
        proof_encryption_public_key: URL_SAFE_NO_PAD.encode(proof),
        login_public_key: URL_SAFE_NO_PAD.encode(login),
    };
    let mut seed = [0; 32];
    let mut nonce = [0; 12];
    OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|_| "Cannot generate seed")?;
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "Cannot generate nonce")?;
    let clear = Zeroizing::new(serde_json::to_vec(&keys).map_err(|_| "Cannot encode keys")?);
    let encrypted = pairing::cipher(&seed)
        .map_err(|_| "Cannot initialize cipher")?
        .encrypt(&nonce.into(), clear.as_slice())
        .map_err(|_| "Cannot seal keys")?;
    let bundle = [&seed[..], &nonce, &encrypted].concat();
    let fingerprint = pairing::fingerprint(&clear);
    if pairing::open(&bundle, &fingerprint) != Ok(keys) {
        return Err("Pairing round trip failed");
    }
    let mut file = std::fs::File::create_new(output).map_err(|_| "Use a new output file")?;
    file.write_all(&bundle)
        .map_err(|_| "Cannot write pairing")?;
    println!("Public key set SHA-256 {fingerprint}");
    Ok(())
}
