use crate::signal::{
    Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore, ProtocolAddress,
    SignalProtocolError,
};
use crate::{Error, Peer};

type Result<T> = std::result::Result<T, SignalProtocolError>;

// Require the external pin in addition to the application's trust policy.
// Checking only pre-key messages would miss regular and archived-session traffic.
pub(super) struct Pinned<'a> {
    inner: &'a mut dyn IdentityKeyStore,
    peer: Peer<'a>,
}

impl<'a> Pinned<'a> {
    pub async fn new(
        inner: &'a mut dyn IdentityKeyStore,
        peer: Peer<'a>,
    ) -> std::result::Result<Self, Error> {
        if inner
            .get_identity(peer.address)
            .await?
            .is_some_and(|key| key != peer.identity)
        {
            return Err(Error::Untrusted);
        }
        Ok(Self { inner, peer })
    }

    fn require_pin(&self, address: &ProtocolAddress, key: &IdentityKey) -> Result<()> {
        if self.peer.address != address || &self.peer.identity != key {
            return Err(SignalProtocolError::UntrustedIdentity(address.clone()));
        }
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl IdentityKeyStore for Pinned<'_> {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        self.inner.get_identity_key_pair().await
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        self.inner.get_local_registration_id().await
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        self.require_pin(address, identity)?;
        self.inner.save_identity(address, identity).await
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool> {
        self.require_pin(address, identity)?;
        self.inner
            .is_trusted_identity(address, identity, direction)
            .await
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        let known = self.inner.get_identity(address).await?;
        if let Some(key) = &known {
            self.require_pin(address, key)?;
        }
        Ok(known)
    }

    async fn record_received_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<()> {
        self.require_pin(address, identity)?;
        self.inner.record_received_identity(address, identity).await
    }
}
