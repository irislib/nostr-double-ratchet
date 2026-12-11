use crate::{DevicePubkey, Result, SendOptions, SessionState};
use hkdf::hmac::{Hmac, Mac};
use hkdf::HkdfExtract;
use nostr::nips::nip44;
use nostr::{PublicKey, SecretKey};
use rand::{CryptoRng, RngCore};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Stack-only NIP-44 v2 MAC prefilter for multi-key trials.
///
/// Rejects non-matching keys with hardware-accelerated SHA-256 and zero heap
/// allocations; any MAC hit still delegates to canonical `nip44::v2::decrypt_to_bytes`.
pub(crate) struct Nip44Trial<'a> {
    ciphertext: &'a [u8],
    parts: Option<(&'a [u8], &'a [u8], &'a [u8])>,
}

impl<'a> Nip44Trial<'a> {
    pub(crate) fn new(ciphertext: &'a [u8]) -> Self {
        let parts =
            (ciphertext.len() >= 99 && ciphertext[0] == nip44::Version::V2.as_u8()).then(|| {
                let mac_start = ciphertext.len() - 32;
                (
                    &ciphertext[1..33],
                    &ciphertext[1..mac_start],
                    &ciphertext[mac_start..],
                )
            });
        Self { ciphertext, parts }
    }

    pub(crate) fn matches_mac(&self, key: &[u8]) -> bool {
        let Some((nonce, authenticated, expected_mac)) = self.parts else {
            return false;
        };
        // NIP-44 v2 HKDF-Expand(key, nonce, 76): hmac_key is bytes [44..76] = T2[12..32] || T3[0..12].
        let base = HmacSha256::new_from_slice(key).expect("32-byte key is valid");
        let mut h = base.clone();
        h.update(nonce);
        h.update(&[1]);
        let t1 = h.finalize().into_bytes();

        let mut h = base.clone();
        h.update(&t1);
        h.update(nonce);
        h.update(&[2]);
        let t2 = h.finalize().into_bytes();

        let mut h = base;
        h.update(&t2);
        h.update(nonce);
        h.update(&[3]);
        let t3 = h.finalize().into_bytes();

        let mut hmac_key = [0u8; 32];
        hmac_key[..20].copy_from_slice(&t2[12..]);
        hmac_key[20..].copy_from_slice(&t3[..12]);

        let mut mac = HmacSha256::new_from_slice(&hmac_key).expect("32-byte key is valid");
        mac.update(authenticated);
        mac.verify_slice(expected_mac).is_ok()
    }

    pub(crate) fn try_decrypt(&self, key: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.matches_mac(key) {
            return None;
        }
        let conversation_key = nip44::v2::ConversationKey::new(*key);
        nip44::v2::decrypt_to_bytes(&conversation_key, self.ciphertext).ok()
    }

    pub(crate) fn try_decrypt_conversation(
        &self,
        conversation_key: &nip44::v2::ConversationKey,
    ) -> Option<Vec<u8>> {
        if !self.matches_mac(conversation_key.as_bytes()) {
            return None;
        }
        nip44::v2::decrypt_to_bytes(conversation_key, self.ciphertext).ok()
    }
}

pub(crate) fn expand_pair(prk: &[u8]) -> ([u8; 32], [u8; 32]) {
    // Keep the protocol's separate info values, not one 64-byte expansion.
    let base = HmacSha256::new_from_slice(prk).expect("PRK length is valid");
    let mut first = base.clone();
    first.update(&[1u8, 1u8]);
    let mut second = base;
    second.update(&[2u8, 1u8]);
    (
        first.finalize().into_bytes().into(),
        second.finalize().into_bytes().into(),
    )
}

pub fn kdf(input1: &[u8], input2: &[u8], num_outputs: usize) -> Vec<[u8; 32]> {
    let mut extract = HkdfExtract::<Sha256>::new(Some(input2));
    extract.input_ikm(input1);
    let (prk, _) = extract.finalize();
    let base = HmacSha256::new_from_slice(&prk).expect("PRK length is valid");

    let mut outputs = Vec::with_capacity(num_outputs);
    for i in 1..=num_outputs {
        let mut h = base.clone();
        h.update(&[i as u8, 1u8]);
        outputs.push(h.finalize().into_bytes().into());
    }
    outputs
}

pub(crate) fn kdf2(input1: &[u8], input2: &[u8]) -> [[u8; 32]; 2] {
    let mut extract = HkdfExtract::<Sha256>::new(Some(input2));
    extract.input_ikm(input1);
    let (prk, _) = extract.finalize();
    let (first, second) = expand_pair(&prk);
    [first, second]
}

pub fn pubkey_from_hex(hex_str: &str) -> Result<PublicKey> {
    let bytes = hex::decode(hex_str)?;
    if bytes.len() != 32 {
        return Err(crate::Error::InvalidEvent(
            "Invalid pubkey length".to_string(),
        ));
    }
    PublicKey::from_slice(&bytes).map_err(|error| crate::Error::InvalidEvent(error.to_string()))
}

pub fn resolve_expiration_seconds(options: &SendOptions, now_seconds: u64) -> Result<Option<u64>> {
    let has_expires_at = options.expires_at.is_some();
    let has_ttl = options.ttl_seconds.is_some();
    if has_expires_at && has_ttl {
        return Err(crate::Error::InvalidEvent(
            "Provide either expires_at or ttl_seconds, not both".to_string(),
        ));
    }

    if let Some(expires_at) = options.expires_at {
        return Ok(Some(expires_at));
    }

    if let Some(ttl) = options.ttl_seconds {
        return now_seconds
            .checked_add(ttl)
            .ok_or_else(|| crate::Error::InvalidEvent("ttl_seconds overflow".to_string()))
            .map(Some);
    }

    Ok(None)
}

pub fn secret_key_from_bytes(bytes: &[u8; 32]) -> Result<SecretKey> {
    SecretKey::from_slice(bytes).map_err(Into::into)
}

pub(crate) fn device_pubkey_from_secret_bytes(bytes: &[u8; 32]) -> Result<DevicePubkey> {
    let secret = secret_key_from_bytes(bytes)?;
    let public = nostr::Keys::new(secret).public_key();
    Ok(DevicePubkey::from_nostr(public))
}

pub(crate) fn random_secret_key_bytes<R>(rng: &mut R) -> Result<[u8; 32]>
where
    R: RngCore + CryptoRng,
{
    loop {
        let mut candidate = [0u8; 32];
        rng.fill_bytes(&mut candidate);
        if nostr::SecretKey::from_slice(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
}

pub fn deep_copy_state(state: &SessionState) -> SessionState {
    state.clone()
}

pub fn serialize_session_state(state: &SessionState) -> Result<String> {
    serde_json::to_string(state).map_err(|e| crate::Error::Serialization(e.to_string()))
}

pub fn deserialize_session_state(data: &str) -> Result<SessionState> {
    serde_json::from_str(data).map_err(|e| crate::Error::Serialization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_pair_derivation_matches_generic_hkdf() {
        for seed in [0, 1, 7, 255] {
            for input_len in [0, 1, 32, 64, 255] {
                for salt_len in [0, 1, 32, 65] {
                    let input = (0..input_len)
                        .map(|index| index as u8 ^ seed)
                        .collect::<Vec<_>>();
                    let salt = (0..salt_len)
                        .map(|index| (salt_len - index) as u8 ^ seed)
                        .collect::<Vec<_>>();
                    assert_eq!(kdf2(&input, &salt).as_slice(), kdf(&input, &salt, 2));
                }
            }
        }
    }

    #[test]
    fn nip44_trial_matches_canonical_decrypt_and_rejects_tampering() {
        let key = [7u8; 32];
        let wrong_key = [8u8; 32];
        let conv = nip44::v2::ConversationKey::new(key);
        for size in [1usize, 32, 33, 255, 1024, 16_384, 65_000] {
            let plaintext = vec![b'a'; size];
            let ciphertext = nip44::v2::encrypt_to_bytes(&conv, &plaintext).unwrap();
            assert_eq!(
                Nip44Trial::new(&ciphertext).try_decrypt(&key),
                Some(plaintext)
            );
            assert!(Nip44Trial::new(&ciphertext)
                .try_decrypt(&wrong_key)
                .is_none());
            for pos in [0, 1, 33, ciphertext.len() - 1] {
                let mut tampered = ciphertext.clone();
                tampered[pos] ^= 1;
                assert!(Nip44Trial::new(&tampered).try_decrypt(&key).is_none());
            }
        }
        assert!(Nip44Trial::new(&[]).try_decrypt(&key).is_none());
        assert!(Nip44Trial::new(&[2u8; 98]).try_decrypt(&key).is_none());
    }
}
