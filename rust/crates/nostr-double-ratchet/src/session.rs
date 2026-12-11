use crate::utils::Nip44Trial;
use crate::{
    kdf2, random_secret_key_bytes, secret_key_from_bytes, DevicePubkey, DomainError,
    ProtocolContext, Result, UnixSeconds, MAX_SKIP,
};
use base64::Engine;
use nostr::nips::nip44::{self, Version};
use nostr::PublicKey;
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    pub number: u32,
    pub previous_chain_length: u32,
    pub next_public_key: DevicePubkey,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SerializableKeyPair {
    pub public_key: DevicePubkey,
    #[serde(with = "hex::serde")]
    pub private_key: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SkippedKeysEntry {
    #[serde(with = "crate::serde_hex::btreemap_u32")]
    pub message_keys: BTreeMap<u32, [u8; 32]>,
    /// NIP-44 conversation keys that decrypt this sender's headers. Kept with
    /// the skipped message keys so a late message stays readable after the
    /// local ratchet key its header was encrypted to has rotated out.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "crate::serde_hex::vec"
    )]
    pub header_keys: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionState {
    #[serde(default)]
    pub metadata_privacy_version: u8,
    #[serde(with = "hex::serde")]
    pub root_key: [u8; 32],
    pub their_current_nostr_public_key: Option<DevicePubkey>,
    pub their_next_nostr_public_key: Option<DevicePubkey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub our_previous_nostr_key: Option<SerializableKeyPair>,
    pub our_current_nostr_key: Option<SerializableKeyPair>,
    pub our_next_nostr_key: SerializableKeyPair,
    #[serde(default, with = "crate::serde_hex::option")]
    pub receiving_chain_key: Option<[u8; 32]>,
    #[serde(default, with = "crate::serde_hex::option")]
    pub sending_chain_key: Option<[u8; 32]>,
    pub sending_chain_message_number: u32,
    pub receiving_chain_message_number: u32,
    pub previous_sending_chain_message_count: u32,
    pub skipped_keys: BTreeMap<DevicePubkey, SkippedKeysEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageEnvelope {
    #[serde(default)]
    pub metadata_privacy_version: u8,
    pub sender: DevicePubkey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<DevicePubkey>,
    pub signer_secret_key: [u8; 32],
    pub created_at: UnixSeconds,
    pub encrypted_header: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone)]
pub struct SendPlan {
    pub next_state: SessionState,
    pub envelope: MessageEnvelope,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SendOutcome {
    pub envelope: MessageEnvelope,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ReceivePlan {
    pub next_state: SessionState,
    pub payload: Vec<u8>,
    pub sender: DevicePubkey,
}

#[derive(Debug, Clone)]
pub struct ReceiveOutcome {
    pub payload: Vec<u8>,
    pub sender: DevicePubkey,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub state: SessionState,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderDecryptionTarget {
    Current,
    Next,
    Previous,
    Skipped,
}

impl Session {
    pub fn from_state(state: SessionState) -> Self {
        Self {
            state,
            name: String::new(),
        }
    }

    pub fn new(state: SessionState, name: String) -> Self {
        Self { state, name }
    }

    pub fn init(
        their_ephemeral_nostr_public_key: PublicKey,
        our_ephemeral_nostr_private_key: [u8; 32],
        is_initiator: bool,
        shared_secret: [u8; 32],
        _name: Option<String>,
    ) -> Result<Self> {
        let mut rng = OsRng;
        let mut ctx = ProtocolContext::new(
            UnixSeconds(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            ),
            &mut rng,
        );
        let peer = DevicePubkey::from_bytes(their_ephemeral_nostr_public_key.to_bytes());
        let mut session = if is_initiator {
            Self::new_initiator(
                &mut ctx,
                peer,
                our_ephemeral_nostr_private_key,
                shared_secret,
            )
        } else {
            Self::new_responder(
                &mut ctx,
                peer,
                our_ephemeral_nostr_private_key,
                shared_secret,
            )
        }?;
        session.name = _name.unwrap_or_default();
        Ok(session)
    }

    pub fn new_initiator<R>(
        ctx: &mut ProtocolContext<'_, R>,
        their_ephemeral_public_key: DevicePubkey,
        our_ephemeral_private_key: [u8; 32],
        shared_secret: [u8; 32],
    ) -> Result<Self>
    where
        R: RngCore + CryptoRng,
    {
        Self::init_with_context(
            ctx,
            their_ephemeral_public_key,
            our_ephemeral_private_key,
            true,
            shared_secret,
        )
    }

    pub fn new_responder<R>(
        ctx: &mut ProtocolContext<'_, R>,
        their_ephemeral_public_key: DevicePubkey,
        our_ephemeral_private_key: [u8; 32],
        shared_secret: [u8; 32],
    ) -> Result<Self>
    where
        R: RngCore + CryptoRng,
    {
        Self::init_with_context(
            ctx,
            their_ephemeral_public_key,
            our_ephemeral_private_key,
            false,
            shared_secret,
        )
    }

    fn init_with_context<R>(
        ctx: &mut ProtocolContext<'_, R>,
        their_ephemeral_public_key: DevicePubkey,
        our_ephemeral_private_key: [u8; 32],
        is_initiator: bool,
        shared_secret: [u8; 32],
    ) -> Result<Self>
    where
        R: RngCore + CryptoRng,
    {
        let (their_ephemeral_public_key, our_ephemeral_private_key) = if is_initiator {
            (
                crate::metadata_privacy::private_responder_public_key(
                    our_ephemeral_private_key,
                    their_ephemeral_public_key,
                )?,
                our_ephemeral_private_key,
            )
        } else {
            (
                their_ephemeral_public_key,
                crate::metadata_privacy::private_responder_secret_key(
                    our_ephemeral_private_key,
                    their_ephemeral_public_key,
                )?,
            )
        };
        let our_keys = nostr::Keys::new(secret_key_from_bytes(&our_ephemeral_private_key)?);
        let our_next_private_key = random_secret_key_bytes(ctx.rng)?;
        let our_next_keys = nostr::Keys::new(secret_key_from_bytes(&our_next_private_key)?);

        let (root_key, sending_chain_key, our_current_nostr_key, our_next_nostr_key) =
            if is_initiator {
                let our_current_pubkey = DevicePubkey::from_nostr(our_keys.public_key());
                let conversation_key = nip44::v2::ConversationKey::derive(
                    our_next_keys.secret_key(),
                    &their_ephemeral_public_key.to_nostr()?,
                )?;
                let kdf_outputs = kdf2(&shared_secret, conversation_key.as_bytes());
                (
                    kdf_outputs[0],
                    Some(kdf_outputs[1]),
                    Some(SerializableKeyPair {
                        public_key: our_current_pubkey,
                        private_key: our_ephemeral_private_key,
                    }),
                    SerializableKeyPair {
                        public_key: DevicePubkey::from_nostr(our_next_keys.public_key()),
                        private_key: our_next_private_key,
                    },
                )
            } else {
                (
                    shared_secret,
                    None,
                    None,
                    SerializableKeyPair {
                        public_key: DevicePubkey::from_nostr(our_keys.public_key()),
                        private_key: our_ephemeral_private_key,
                    },
                )
            };

        Ok(Self {
            state: SessionState {
                metadata_privacy_version: crate::METADATA_PRIVACY_VERSION,
                root_key,
                their_current_nostr_public_key: None,
                their_next_nostr_public_key: Some(their_ephemeral_public_key),
                our_previous_nostr_key: None,
                our_current_nostr_key,
                our_next_nostr_key,
                receiving_chain_key: None,
                sending_chain_key,
                sending_chain_message_number: 0,
                receiving_chain_message_number: 0,
                previous_sending_chain_message_count: 0,
                skipped_keys: BTreeMap::new(),
            },
            name: String::new(),
        })
    }

    pub fn can_send(&self) -> bool {
        self.state.metadata_privacy_version == crate::METADATA_PRIVACY_VERSION
            && self.state.their_next_nostr_public_key.is_some()
            && self.state.our_current_nostr_key.is_some()
    }

    pub fn matches_sender(&self, sender: DevicePubkey) -> bool {
        self.state.metadata_privacy_version == crate::METADATA_PRIVACY_VERSION
            && (self.state.their_current_nostr_public_key == Some(sender)
                || self.state.their_next_nostr_public_key == Some(sender)
                || self.state.skipped_keys.contains_key(&sender))
    }

    pub fn plan_send(&self, payload: &[u8], now: UnixSeconds) -> Result<SendPlan> {
        if !self.can_send() {
            return Err(DomainError::CannotSendYet.into());
        }

        let mut next_state = self.state.clone();
        let (header, ciphertext) = ratchet_encrypt(&mut next_state, payload)?;
        let our_current = self
            .state
            .our_current_nostr_key
            .as_ref()
            .ok_or(DomainError::SessionNotReady)?;
        let our_secret = secret_key_from_bytes(&our_current.private_key)?;
        let their_next = self
            .state
            .their_next_nostr_public_key
            .ok_or(DomainError::SessionNotReady)?;
        let encrypted_header = nip44::encrypt(
            &our_secret,
            &their_next.to_nostr()?,
            &serde_json::to_string(&header)?,
            Version::V2,
        )?;

        Ok(SendPlan {
            next_state,
            envelope: MessageEnvelope {
                metadata_privacy_version: crate::METADATA_PRIVACY_VERSION,
                sender: our_current.public_key,
                recipient: None,
                signer_secret_key: our_current.private_key,
                created_at: now,
                encrypted_header,
                ciphertext,
            },
            payload: payload.to_vec(),
        })
    }

    pub fn apply_send(&mut self, plan: SendPlan) -> SendOutcome {
        self.state = plan.next_state;
        SendOutcome {
            envelope: plan.envelope,
            payload: plan.payload,
        }
    }

    pub fn plan_receive<R>(
        &self,
        ctx: &mut ProtocolContext<'_, R>,
        envelope: &MessageEnvelope,
    ) -> Result<ReceivePlan>
    where
        R: RngCore + CryptoRng,
    {
        if envelope.metadata_privacy_version != crate::METADATA_PRIVACY_VERSION
            || !self.matches_sender(envelope.sender)
        {
            return Err(DomainError::UnexpectedSender.into());
        }

        let (header, decryption_target) =
            decrypt_header(&self.state, &envelope.encrypted_header, envelope.sender)?;
        let mut next_state = self.state.clone();
        let previous_chain_sender = next_state
            .their_current_nostr_public_key
            .or(next_state.their_next_nostr_public_key);
        let should_ratchet = decryption_target == HeaderDecryptionTarget::Next;

        let expected_next = next_state.their_next_nostr_public_key;
        if should_ratchet && expected_next != Some(header.next_public_key) {
            next_state.their_current_nostr_public_key = next_state.their_next_nostr_public_key;
            next_state.their_next_nostr_public_key = Some(header.next_public_key);
        }

        if should_ratchet {
            if next_state.receiving_chain_key.is_some() {
                let skipped_sender = previous_chain_sender.ok_or(DomainError::SessionNotReady)?;
                skip_message_keys(
                    &mut next_state,
                    header.previous_chain_length,
                    skipped_sender,
                )?;
            }
            ratchet_step(&mut next_state, ctx.rng)?;
        }

        let payload = if decryption_target == HeaderDecryptionTarget::Skipped {
            // Only a retained message key can open a chain whose header key
            // is no longer one of ours; never advance the current chain for it.
            try_skipped_message_keys(
                &mut next_state,
                &header,
                &envelope.ciphertext,
                envelope.sender,
            )?
            .ok_or_else(|| crate::Error::Decryption("no skipped message key".to_string()))?
        } else {
            ratchet_decrypt(
                &mut next_state,
                &header,
                &envelope.ciphertext,
                envelope.sender,
            )?
        };

        Ok(ReceivePlan {
            next_state,
            payload,
            sender: envelope.sender,
        })
    }

    pub fn apply_receive(&mut self, plan: ReceivePlan) -> ReceiveOutcome {
        self.state = plan.next_state;
        ReceiveOutcome {
            payload: plan.payload,
            sender: plan.sender,
        }
    }

    pub fn close(&self) {}
}

fn ratchet_encrypt(state: &mut SessionState, plaintext: &[u8]) -> Result<(Header, String)> {
    let sending_chain_key = state
        .sending_chain_key
        .ok_or(DomainError::SessionNotReady)?;

    let kdf_outputs = kdf2(&sending_chain_key, &[1u8]);
    state.sending_chain_key = Some(kdf_outputs[0]);
    let message_key = kdf_outputs[1];

    let header = Header {
        number: state.sending_chain_message_number,
        next_public_key: state.our_next_nostr_key.public_key,
        previous_chain_length: state.previous_sending_chain_message_count,
    };

    state.sending_chain_message_number += 1;

    let conversation_key = nip44::v2::ConversationKey::new(message_key);
    let encrypted_bytes = nip44::v2::encrypt_to_bytes(&conversation_key, plaintext)?;
    let ciphertext = base64::engine::general_purpose::STANDARD.encode(encrypted_bytes);
    Ok((header, ciphertext))
}

fn ratchet_decrypt(
    state: &mut SessionState,
    header: &Header,
    ciphertext: &str,
    sender: DevicePubkey,
) -> Result<Vec<u8>> {
    if let Some(plaintext) = try_skipped_message_keys(state, header, ciphertext, sender)? {
        return Ok(plaintext);
    }

    if state.receiving_chain_key.is_none() {
        return Err(DomainError::SessionNotReady.into());
    }

    skip_message_keys(state, header.number, sender)?;

    let receiving_chain_key = state
        .receiving_chain_key
        .ok_or(DomainError::SessionNotReady)?;

    let kdf_outputs = kdf2(&receiving_chain_key, &[1u8]);
    state.receiving_chain_key = Some(kdf_outputs[0]);
    let message_key = kdf_outputs[1];
    state.receiving_chain_message_number += 1;

    let conversation_key = nip44::v2::ConversationKey::new(message_key);
    let ciphertext_bytes = base64::engine::general_purpose::STANDARD
        .decode(ciphertext)
        .map_err(|e| crate::Error::Decryption(e.to_string()))?;

    nip44::v2::decrypt_to_bytes(&conversation_key, &ciphertext_bytes).map_err(Into::into)
}

fn ratchet_step<R>(state: &mut SessionState, rng: &mut R) -> Result<()>
where
    R: RngCore + CryptoRng,
{
    state.previous_sending_chain_message_count = state.sending_chain_message_number;
    state.sending_chain_message_number = 0;
    state.receiving_chain_message_number = 0;

    let our_next_sk = secret_key_from_bytes(&state.our_next_nostr_key.private_key)?;
    let their_next_pk = state
        .their_next_nostr_public_key
        .ok_or(DomainError::SessionNotReady)?
        .to_nostr()?;

    let conversation_key1 = nip44::v2::ConversationKey::derive(&our_next_sk, &their_next_pk)?;
    let kdf_outputs = kdf2(&state.root_key, conversation_key1.as_bytes());
    state.receiving_chain_key = Some(kdf_outputs[1]);
    state.our_previous_nostr_key = state.our_current_nostr_key.take();
    state.our_current_nostr_key = Some(state.our_next_nostr_key.clone());

    let our_next_private_key = random_secret_key_bytes(rng)?;
    let our_next_sk2 = secret_key_from_bytes(&our_next_private_key)?;
    let our_next_public_key =
        DevicePubkey::from_nostr(nostr::Keys::new(our_next_sk2.clone()).public_key());
    state.our_next_nostr_key = SerializableKeyPair {
        public_key: our_next_public_key,
        private_key: our_next_private_key,
    };

    let conversation_key2 = nip44::v2::ConversationKey::derive(&our_next_sk2, &their_next_pk)?;
    let kdf_outputs2 = kdf2(&kdf_outputs[0], conversation_key2.as_bytes());
    state.root_key = kdf_outputs2[0];
    state.sending_chain_key = Some(kdf_outputs2[1]);
    Ok(())
}

fn skip_message_keys(state: &mut SessionState, until: u32, sender: DevicePubkey) -> Result<()> {
    if until <= state.receiving_chain_message_number {
        return Ok(());
    }

    if (until - state.receiving_chain_message_number) as usize > MAX_SKIP {
        return Err(DomainError::TooManySkippedMessages.into());
    }

    let header_key = if state
        .skipped_keys
        .get(&sender)
        .is_none_or(|entry| entry.header_keys.is_empty())
    {
        Some(skipped_header_key(state, sender)?)
    } else {
        None
    };
    let entry = state.skipped_keys.entry(sender).or_default();
    entry.header_keys.extend(header_key);

    while state.receiving_chain_message_number < until {
        let receiving_chain_key = state
            .receiving_chain_key
            .ok_or(DomainError::SessionNotReady)?;
        let kdf_outputs = kdf2(&receiving_chain_key, &[1u8]);
        state.receiving_chain_key = Some(kdf_outputs[0]);
        entry
            .message_keys
            .insert(state.receiving_chain_message_number, kdf_outputs[1]);
        state.receiving_chain_message_number += 1;
    }

    prune_skipped_message_keys(&mut entry.message_keys);
    Ok(())
}

fn try_skipped_message_keys(
    state: &mut SessionState,
    header: &Header,
    ciphertext: &str,
    sender: DevicePubkey,
) -> Result<Option<Vec<u8>>> {
    if let Some(entry) = state.skipped_keys.get_mut(&sender) {
        if let Some(message_key) = entry.message_keys.remove(&header.number) {
            let conversation_key = nip44::v2::ConversationKey::new(message_key);
            let ciphertext_bytes = base64::engine::general_purpose::STANDARD
                .decode(ciphertext)
                .map_err(|e| crate::Error::Decryption(e.to_string()))?;
            let plaintext = nip44::v2::decrypt_to_bytes(&conversation_key, &ciphertext_bytes)?;
            if entry.message_keys.is_empty() {
                state.skipped_keys.remove(&sender);
            }
            return Ok(Some(plaintext));
        }
    }

    Ok(None)
}

fn decrypt_header(
    state: &SessionState,
    encrypted_header: &str,
    sender: DevicePubkey,
) -> Result<(Header, HeaderDecryptionTarget)> {
    let payload = base64::engine::general_purpose::STANDARD
        .decode(encrypted_header)
        .map_err(|_| crate::Error::Parse("invalid header".to_string()))?;
    let trial = Nip44Trial::new(&payload);
    let sender_pk = sender.to_nostr()?;

    // When the sender switched to their announced next key, they encrypted the
    // header to our next ratchet key — try it first to skip a wasted ECDH.
    let prefer_next = state.their_next_nostr_public_key == Some(sender)
        && state.their_current_nostr_public_key != Some(sender);
    let candidates = if prefer_next {
        [
            (
                Some(&state.our_next_nostr_key),
                HeaderDecryptionTarget::Next,
            ),
            (
                state.our_current_nostr_key.as_ref(),
                HeaderDecryptionTarget::Current,
            ),
            (
                state.our_previous_nostr_key.as_ref(),
                HeaderDecryptionTarget::Previous,
            ),
        ]
    } else {
        [
            (
                state.our_current_nostr_key.as_ref(),
                HeaderDecryptionTarget::Current,
            ),
            (
                Some(&state.our_next_nostr_key),
                HeaderDecryptionTarget::Next,
            ),
            (
                state.our_previous_nostr_key.as_ref(),
                HeaderDecryptionTarget::Previous,
            ),
        ]
    };

    for (keypair, target) in candidates {
        let Some(keypair) = keypair else { continue };
        let sk = secret_key_from_bytes(&keypair.private_key)?;
        let conv = nip44::v2::ConversationKey::derive(&sk, &sender_pk)?;
        if let Some(decrypted) = trial.try_decrypt_conversation(&conv) {
            let header: Header = serde_json::from_slice(&decrypted)?;
            return Ok((header, target));
        }
    }

    if let Some(entry) = state.skipped_keys.get(&sender) {
        for header_key in &entry.header_keys {
            if let Some(decrypted) = trial.try_decrypt(header_key) {
                if let Ok(header) = serde_json::from_slice(&decrypted) {
                    return Ok((header, HeaderDecryptionTarget::Skipped));
                }
            }
        }
    }

    Err(crate::Error::Parse("invalid header".to_string()))
}

/// The key a sender chain's headers are encrypted to is the local ratchet key
/// that is current while that chain is being received, which is when its
/// message keys get skipped.
fn skipped_header_key(state: &SessionState, sender: DevicePubkey) -> Result<[u8; 32]> {
    let our_key = state
        .our_current_nostr_key
        .as_ref()
        .unwrap_or(&state.our_next_nostr_key);
    let conversation_key = nip44::v2::ConversationKey::derive(
        &secret_key_from_bytes(&our_key.private_key)?,
        &sender.to_nostr()?,
    )?;
    conversation_key
        .as_bytes()
        .try_into()
        .map_err(|_| crate::Error::Encryption("invalid conversation key".to_string()))
}

fn prune_skipped_message_keys(map: &mut BTreeMap<u32, [u8; 32]>) {
    while map.len() > MAX_SKIP {
        let Some(first) = map.keys().next().copied() else {
            break;
        };
        map.remove(&first);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_pubkey_from_secret_bytes;
    use rand::{rngs::StdRng, SeedableRng};

    fn context(seed: u64) -> ProtocolContext<'static, StdRng> {
        let rng = Box::new(StdRng::seed_from_u64(seed));
        let rng = Box::leak(rng);
        ProtocolContext::new(UnixSeconds(1_700_000_000), rng)
    }

    #[test]
    fn header_json_uses_camel_case_wire_fields() {
        let header = Header {
            number: 3,
            previous_chain_length: 2,
            next_public_key: DevicePubkey::from_bytes([9u8; 32]),
        };

        let json = serde_json::to_value(&header).unwrap();
        assert_eq!(json["number"], serde_json::json!(3));
        assert_eq!(json["previousChainLength"], serde_json::json!(2));
        assert_eq!(
            json["nextPublicKey"],
            serde_json::json!(header.next_public_key.to_string())
        );
        assert!(json.get("previous_chain_length").is_none());
        assert!(json.get("next_public_key").is_none());

        let decoded: Header = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, header);
    }

    #[test]
    fn header_json_rejects_snake_case_wire_fields() {
        let old_header = serde_json::json!({
            "number": 3,
            "previous_chain_length": 2,
            "next_public_key": DevicePubkey::from_bytes([9u8; 32]).to_string(),
        });

        assert!(serde_json::from_value::<Header>(old_header).is_err());
    }

    #[test]
    fn plan_send_and_apply_receive_roundtrip() {
        let alice_secret = [1u8; 32];
        let bob_secret = [2u8; 32];
        let alice_pub = device_pubkey_from_secret_bytes(&alice_secret).unwrap();
        let bob_pub = device_pubkey_from_secret_bytes(&bob_secret).unwrap();
        let shared_secret = [7u8; 32];

        let mut init_ctx_alice = context(1);
        let alice =
            Session::new_initiator(&mut init_ctx_alice, bob_pub, alice_secret, shared_secret)
                .unwrap();
        let mut init_ctx_bob = context(2);
        let mut bob =
            Session::new_responder(&mut init_ctx_bob, alice_pub, bob_secret, shared_secret)
                .unwrap();

        let payload = b"hello".to_vec();
        let send_plan = alice
            .plan_send(&payload, UnixSeconds(1_700_000_010))
            .unwrap();
        let send_outcome = alice.clone().apply_send(send_plan.clone());

        let mut recv_ctx = context(10);
        let receive_plan = bob
            .plan_receive(&mut recv_ctx, &send_outcome.envelope)
            .unwrap();
        let outcome = bob.apply_receive(receive_plan);
        assert_eq!(outcome.payload, payload);
    }

    #[test]
    fn plan_receive_does_not_mutate_original_session() {
        let alice_secret = [3u8; 32];
        let bob_secret = [4u8; 32];
        let alice_pub = device_pubkey_from_secret_bytes(&alice_secret).unwrap();
        let bob_pub = device_pubkey_from_secret_bytes(&bob_secret).unwrap();
        let shared_secret = [8u8; 32];

        let mut init_ctx_alice = context(3);
        let alice =
            Session::new_initiator(&mut init_ctx_alice, bob_pub, alice_secret, shared_secret)
                .unwrap();
        let mut init_ctx_bob = context(4);
        let bob = Session::new_responder(&mut init_ctx_bob, alice_pub, bob_secret, shared_secret)
            .unwrap();
        let bob_before = bob.state.clone();

        let payload = b"typing".to_vec();
        let send_plan = alice
            .plan_send(&payload, UnixSeconds(1_700_000_011))
            .unwrap();

        let mut recv_ctx = context(13);
        let _ = bob
            .plan_receive(&mut recv_ctx, &send_plan.envelope)
            .unwrap();

        assert_eq!(bob.state, bob_before);
    }

    #[test]
    fn duplicate_receive_fails_without_corrupting_state() {
        let alice_secret = [5u8; 32];
        let bob_secret = [6u8; 32];
        let alice_pub = device_pubkey_from_secret_bytes(&alice_secret).unwrap();
        let bob_pub = device_pubkey_from_secret_bytes(&bob_secret).unwrap();
        let shared_secret = [9u8; 32];

        let mut init_ctx_alice = context(5);
        let alice =
            Session::new_initiator(&mut init_ctx_alice, bob_pub, alice_secret, shared_secret)
                .unwrap();
        let mut init_ctx_bob = context(6);
        let mut bob =
            Session::new_responder(&mut init_ctx_bob, alice_pub, bob_secret, shared_secret)
                .unwrap();

        let payload = b"hello".to_vec();
        let send_plan = alice
            .plan_send(&payload, UnixSeconds(1_700_000_012))
            .unwrap();
        let envelope = alice.clone().apply_send(send_plan).envelope;

        let mut recv_ctx = context(15);
        let first_plan = bob.plan_receive(&mut recv_ctx, &envelope).unwrap();
        let _ = bob.apply_receive(first_plan);
        let after_first = bob.state.clone();

        let mut replay_ctx = context(16);
        let replay = bob.plan_receive(&mut replay_ctx, &envelope);
        assert!(replay.is_err());
        assert_eq!(bob.state, after_first);
    }

    fn session_pair(seed: u8) -> (Session, Session) {
        let alice_secret = [seed; 32];
        let bob_secret = [seed + 1; 32];
        let alice_pub = device_pubkey_from_secret_bytes(&alice_secret).unwrap();
        let bob_pub = device_pubkey_from_secret_bytes(&bob_secret).unwrap();
        let shared_secret = [seed + 2; 32];
        let mut alice_ctx = context(u64::from(seed));
        let alice =
            Session::new_initiator(&mut alice_ctx, bob_pub, alice_secret, shared_secret).unwrap();
        let mut bob_ctx = context(u64::from(seed) + 1);
        let bob =
            Session::new_responder(&mut bob_ctx, alice_pub, bob_secret, shared_secret).unwrap();
        (alice, bob)
    }

    fn send(session: &mut Session, payload: &[u8]) -> MessageEnvelope {
        let plan = session
            .plan_send(payload, UnixSeconds(1_700_000_100))
            .unwrap();
        session.apply_send(plan).envelope
    }

    fn receive(session: &mut Session, seed: u64, envelope: &MessageEnvelope) -> Result<Vec<u8>> {
        let mut ctx = context(seed);
        let plan = session.plan_receive(&mut ctx, envelope)?;
        Ok(session.apply_receive(plan).payload)
    }

    /// Bob misses one message of Alice's first chain, then both sides ratchet
    /// until Bob no longer holds the key that chain's headers were encrypted to.
    fn bob_with_late_message(seed: u8) -> (Session, MessageEnvelope) {
        let (mut alice, mut bob) = session_pair(seed);
        let first = send(&mut alice, b"first");
        let late = send(&mut alice, b"late");
        assert_eq!(receive(&mut bob, 100, &first).unwrap(), b"first");

        for round in 0..3u64 {
            let reply = send(&mut bob, b"reply");
            assert_eq!(receive(&mut alice, 200 + round, &reply).unwrap(), b"reply");
            let next = send(&mut alice, b"next");
            assert_ne!(next.sender, late.sender);
            assert_eq!(receive(&mut bob, 300 + round, &next).unwrap(), b"next");
        }
        (bob, late)
    }

    #[test]
    fn late_message_from_old_chain_decrypts_after_our_keys_rotated_out() {
        let (mut bob, late) = bob_with_late_message(40);
        assert!(bob.state.skipped_keys.contains_key(&late.sender));

        assert_eq!(receive(&mut bob, 400, &late).unwrap(), b"late");
        assert!(!bob.state.skipped_keys.contains_key(&late.sender));
    }

    #[test]
    fn replayed_late_message_fails_without_corrupting_state() {
        let (mut bob, late) = bob_with_late_message(50);
        let mut other = bob.clone();
        assert_eq!(receive(&mut bob, 400, &late).unwrap(), b"late");
        let after = bob.state.clone();

        assert!(receive(&mut bob, 401, &late).is_err());
        assert_eq!(bob.state, after);

        // A header that decrypts with a retained header key but names a
        // message whose key is gone must not advance the current chain.
        let entry = other.state.skipped_keys.get_mut(&late.sender).unwrap();
        entry.message_keys.clear();
        entry.message_keys.insert(999, [1u8; 32]);
        let before = other.state.clone();
        assert!(receive(&mut other, 402, &late).is_err());
        assert_eq!(other.state, before);
    }

    #[test]
    fn skipped_header_keys_survive_serialization_and_old_state_still_loads() {
        let (bob, late) = bob_with_late_message(60);
        let json = serde_json::to_value(&bob.state).unwrap();
        let mut restored = Session::from_state(serde_json::from_value(json.clone()).unwrap());
        assert_eq!(restored.state, bob.state);
        assert_eq!(receive(&mut restored, 400, &late).unwrap(), b"late");

        // State written before header keys were retained has no such field.
        let mut old = json;
        for entry in old["skipped_keys"].as_object_mut().unwrap().values_mut() {
            entry.as_object_mut().unwrap().remove("header_keys");
        }
        let mut old = Session::from_state(serde_json::from_value(old).unwrap());
        assert!(old.state.skipped_keys.contains_key(&late.sender));
        let before = old.state.clone();
        assert!(receive(&mut old, 401, &late).is_err());
        assert_eq!(old.state, before);

        // A session with nothing skipped serializes exactly as before.
        let (_, fresh) = session_pair(70);
        let fresh = serde_json::to_string(&fresh.state).unwrap();
        assert!(!fresh.contains("header_keys"));
    }

    #[test]
    fn invalid_sender_is_rejected() {
        let alice_secret = [7u8; 32];
        let bob_secret = [8u8; 32];
        let alice_pub = device_pubkey_from_secret_bytes(&alice_secret).unwrap();
        let shared_secret = [10u8; 32];

        let mut init_ctx_bob = context(7);
        let bob = Session::new_responder(&mut init_ctx_bob, alice_pub, bob_secret, shared_secret)
            .unwrap();

        let mut recv_ctx = context(17);
        let err = bob
            .plan_receive(
                &mut recv_ctx,
                &MessageEnvelope {
                    metadata_privacy_version: crate::METADATA_PRIVACY_VERSION,
                    sender: device_pubkey_from_secret_bytes(&bob_secret).unwrap(),
                    recipient: None,
                    signer_secret_key: bob_secret,
                    created_at: UnixSeconds(1),
                    encrypted_header: "bad".to_string(),
                    ciphertext: "bad".to_string(),
                },
            )
            .unwrap_err();
        assert!(matches!(
            err,
            crate::Error::Domain(DomainError::UnexpectedSender)
        ));
    }
}
