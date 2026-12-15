//! One-to-one messaging using [libsignal](https://github.com/signalapp/libsignal).
//!
//! A [`Device`] borrows the application's stores. A [`Peer`] supplies an address
//! and an independently authenticated identity key for **every** operation.
//! The caller must verify that binding outside this crate, for example through
//! an authenticated directory. Never use a key taken directly from an incoming
//! message or an unauthenticated pre-key server as the trust anchor.
//!
//! The recipient publishes [`Device::issue_bundle`] before going offline.
//! The sender calls [`Device::initiate`] once, then [`Device::encrypt`]. Forward
//! the original [`signal::CiphertextMessage::message_type`] and
//! [`signal::CiphertextMessage::serialize`] output to [`Device::decrypt`].
//! The recipient can answer directly with [`Device::encrypt`].
//!
//! # Storage contract
//!
//! - Isolate stores per local device. Serialize access and use one transaction
//!   across all stores per operation. Discard all changes on error or cancellation.
//! - Persist the advanced session and exact outgoing bytes together. Retry the
//!   saved ciphertext. On receive, persist the session, consumed keys and inbox
//!   change before acknowledging delivery.
//! - Keep trusted pins and private records protected against rollback. Rotate
//!   keys and retire old devices through an authenticated application workflow.
//! - Enforce transport size limits before decoding. The application owns delivery,
//!   authorization, device discovery and duplicate suppression above libsignal.
//!
//! This crate uses libsignal's Kyber1024 and SPQR. It implements no wire format,
//! identity directory, network service or persistent store. This is experimental
//! software and has not been independently audited.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod prekeys;
mod trust;

pub use libsignal_protocol as signal;
pub use prekeys::PreKeyIds;
use signal::{
    CiphertextMessage, CiphertextMessageType, IdentityKey, IdentityKeyStore, KyberPreKeyStore,
    PreKeyBundle, PreKeySignalMessage, PreKeyStore, ProtocolAddress, ServiceId, SessionStore,
    SessionUsabilityRequirements, SignalMessage, SignalProtocolError, SignedPreKeyStore, kem,
};
use std::time::SystemTime;
use trust::Pinned;

/// Failures must abort the application's store transaction.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A noncanonical service ID, the local address as recipient, or a bundle for another device.
    #[error("invalid or mismatched protocol address")]
    Address,
    /// The external pin or a local trust policy rejected this identity.
    #[error("untrusted identity")]
    Untrusted,
    /// An existing local key would be overwritten.
    #[error("pre-key ID already in use")]
    KeyInUse,
    /// The bundle or packet does not satisfy this crate's PQ-only profile.
    #[error("unsupported bundle or ciphertext")]
    Unsupported,
    /// No active PQXDH + SPQR sending chain is available.
    #[error("no usable session")]
    NoSession,
    /// The receiver already used the relevant message key.
    #[error("duplicate message")]
    Duplicate,
    /// The clock cannot be represented as a libsignal timestamp.
    #[error("invalid system time")]
    Clock,
    /// Preserve the underlying failure for recovery decisions. Its details may be sensitive.
    #[error("libsignal or its storage backend rejected the operation")]
    Signal(#[source] SignalProtocolError),
}

impl From<SignalProtocolError> for Error {
    fn from(error: SignalProtocolError) -> Self {
        match error {
            SignalProtocolError::UntrustedIdentity(_) => Self::Untrusted,
            SignalProtocolError::DuplicatedMessage(..) => Self::Duplicate,
            SignalProtocolError::SessionNotFound(_) => Self::NoSession,
            other => Self::Signal(other),
        }
    }
}

/// A binding authenticated by the application, independent of the current exchange.
#[derive(Clone, Copy)]
pub struct Peer<'a> {
    /// Canonical libsignal service ID and device number.
    pub address: &'a ProtocolAddress,
    /// The pinned remote identity public key, never learned on first use.
    pub identity: IdentityKey,
}

/// A short-lived view of one local device's transactional libsignal stores.
/// Construct this directly for application stores or use [`Self::in_memory`] for tests.
pub struct Device<'a> {
    /// The local canonical libsignal service ID and device number.
    pub address: &'a ProtocolAddress,
    /// Session state indexed by remote protocol address.
    pub sessions: &'a mut dyn SessionStore,
    /// Local key pair, registration ID and any additional remote trust policy.
    pub identities: &'a mut dyn IdentityKeyStore,
    /// One-time elliptic curve keys.
    pub one_time: &'a mut dyn PreKeyStore,
    /// Signed elliptic curve keys.
    pub signed: &'a mut dyn SignedPreKeyStore,
    /// Signed one-time Kyber keys. Implement deletion on successful use.
    pub kyber: &'a mut dyn KyberPreKeyStore,
}

fn validate_address(address: &ProtocolAddress) -> Result<(), Error> {
    let service = ServiceId::parse_from_service_id_string(address.name()).ok_or(Error::Address)?;
    if service.service_id_string() != address.name() {
        return Err(Error::Address);
    }
    Ok(())
}

impl<'a> Device<'a> {
    /// Borrow libsignal's volatile test stores. No durability, atomicity or key erasure guarantees.
    pub fn in_memory(
        address: &'a ProtocolAddress,
        stores: &'a mut signal::InMemSignalProtocolStore,
    ) -> Self {
        Self {
            address,
            sessions: &mut stores.session_store,
            identities: &mut stores.identity_store,
            one_time: &mut stores.pre_key_store,
            signed: &mut stores.signed_pre_key_store,
            kyber: &mut stores.kyber_pre_key_store,
        }
    }

    fn validate_pair(&self, peer: Peer<'_>) -> Result<(), Error> {
        validate_address(self.address)?;
        validate_address(peer.address)?;
        if self.address == peer.address {
            return Err(Error::Address);
        }
        Ok(())
    }

    /// Start or deliberately refresh a session using a freshly claimed bundle.
    ///
    /// Verify the directory entry and its freshness before calling. The device ID
    /// and identity must match the pin. libsignal verifies both signed keys.
    /// Calling this for every message unnecessarily replaces the active session.
    pub async fn initiate(&mut self, peer: Peer<'_>, bundle: &PreKeyBundle) -> Result<(), Error> {
        self.validate_pair(peer)?;
        if bundle.device_id()? != peer.address.device_id() {
            return Err(Error::Address);
        }
        if bundle.identity_key()? != &peer.identity {
            return Err(Error::Untrusted);
        }
        if bundle.pre_key_id()?.is_none()
            || bundle.kyber_pre_key_public()?.key_type() != kem::KeyType::Kyber1024
        {
            return Err(Error::Unsupported);
        }
        let mut trust = Pinned::new(self.identities, peer).await?;
        signal::initiate_session(
            peer.address,
            self.address,
            self.sessions,
            &mut trust,
            bundle,
            SystemTime::now(),
            &mut rand::rng(),
        )
        .await?;
        Ok(())
    }

    /// Encrypt to a pinned device with an existing PQXDH and SPQR session.
    ///
    /// A missing or stale session fails closed. Always persist the returned
    /// ciphertext before releasing the corresponding store transaction.
    pub async fn encrypt(
        &mut self,
        peer: Peer<'_>,
        plaintext: &[u8],
    ) -> Result<CiphertextMessage, Error> {
        self.validate_pair(peer)?;
        let mut trust = Pinned::new(self.identities, peer).await?;
        let now = SystemTime::now();
        let record = self
            .sessions
            .load_session(peer.address)
            .await?
            .ok_or(Error::NoSession)?;
        if !record.has_usable_sender_chain(now, SessionUsabilityRequirements::all())? {
            return Err(Error::NoSession);
        }
        let local = trust.get_identity_key_pair().await?;
        if record.local_identity_key_bytes()? != local.identity_key().serialize().as_ref() {
            return Err(Error::Untrusted);
        }
        let message = signal::message_encrypt(
            plaintext,
            peer.address,
            self.address,
            self.sessions,
            &mut trust,
            now,
            &mut rand::rng(),
        )
        .await?;
        check_profile(&message)?;
        Ok(message)
    }

    /// Authenticate and decrypt a serialized libsignal one-to-one message.
    ///
    /// Both new and archived sessions must pass the caller's current identity pin.
    /// A duplicate may be reported as [`Error::Duplicate`] or a protocol failure
    /// if the original session or consumed pre-key is no longer available.
    pub async fn decrypt(
        &mut self,
        peer: Peer<'_>,
        kind: CiphertextMessageType,
        bytes: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.validate_pair(peer)?;
        let message = match kind {
            CiphertextMessageType::PreKey => {
                let initial = PreKeySignalMessage::try_from(bytes)?;
                if initial.identity_key() != &peer.identity {
                    return Err(Error::Untrusted);
                }
                CiphertextMessage::PreKeySignalMessage(initial)
            }
            CiphertextMessageType::Whisper => {
                CiphertextMessage::SignalMessage(SignalMessage::try_from(bytes)?)
            }
            _ => return Err(Error::Unsupported),
        };
        check_profile(&message)?;
        let mut trust = Pinned::new(self.identities, peer).await?;
        Ok(signal::message_decrypt(
            &message,
            peer.address,
            self.address,
            self.sessions,
            &mut trust,
            self.one_time,
            self.signed,
            self.kyber,
            &mut rand::rng(),
        )
        .await?)
    }
}

// Pinned libsignal revision: wire version 4 is PQXDH. A present SPQR field
// is a necessary condition. libsignal performs the actual ratchet validation.
fn check_profile(message: &CiphertextMessage) -> Result<(), Error> {
    let inner = match message {
        CiphertextMessage::PreKeySignalMessage(first) => {
            let kem = first
                .kyber_ciphertext()
                .and_then(|bytes| bytes.first())
                .and_then(|byte| kem::KeyType::try_from(*byte).ok());
            if first.message_version() != 4
                || first.pre_key_id().is_none()
                || kem != Some(kem::KeyType::Kyber1024)
            {
                return Err(Error::Unsupported);
            }
            first.message()
        }
        CiphertextMessage::SignalMessage(message) => message,
        _ => return Err(Error::Unsupported),
    };
    if inner.message_version() != 4 || inner.pq_ratchet().is_empty() {
        return Err(Error::Unsupported);
    }
    Ok(())
}
