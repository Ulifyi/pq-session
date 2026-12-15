use futures_executor::block_on;
use pq_session::signal::{
    Aci, CiphertextMessage, CiphertextMessageType, DeviceId, IdentityKey, IdentityKeyPair,
    InMemSignalProtocolStore, ProtocolAddress, ServiceId, SessionStore,
    SessionUsabilityRequirements, kem,
};
use pq_session::{Device, Error, Peer, PreKeyIds};
use std::time::SystemTime;

struct Endpoint {
    address: ProtocolAddress,
    pin: IdentityKey,
    stores: InMemSignalProtocolStore,
}

impl Endpoint {
    fn new(index: u8) -> Self {
        let keys = IdentityKeyPair::generate(&mut rand::rng());
        Self {
            address: ServiceId::Aci(Aci::from_uuid_bytes([index; 16]))
                .to_protocol_address(DeviceId::new(1).unwrap()),
            pin: *keys.identity_key(),
            stores: InMemSignalProtocolStore::new(keys, u32::from(index)).unwrap(),
        }
    }

    fn peer(&self) -> Peer<'_> {
        Peer {
            address: &self.address,
            identity: self.pin,
        }
    }

    fn device(&mut self) -> Device<'_> {
        Device::in_memory(&self.address, &mut self.stores)
    }

    async fn receive(&mut self, peer: Peer<'_>, msg: &CiphertextMessage) -> Result<Vec<u8>, Error> {
        self.device()
            .decrypt(peer, msg.message_type(), msg.serialize())
            .await
    }
}

fn slots() -> PreKeyIds {
    PreKeyIds {
        one_time: 41.into(),
        signed: 13.into(),
        kyber: 27.into(),
    }
}

async fn start() -> Result<(Endpoint, Endpoint), Error> {
    let mut sender = Endpoint::new(1);
    let mut target = Endpoint::new(2);
    let bundle = target.device().issue_bundle(slots()).await?;
    assert_eq!(
        bundle.kyber_pre_key_public()?.key_type(),
        kem::KeyType::Kyber1024
    );
    sender.device().initiate(target.peer(), &bundle).await?;
    Ok((sender, target))
}

#[test]
fn offline_first_contact_reply_and_spqr() -> Result<(), Error> {
    block_on(async {
        let (mut a, mut b) = start().await?;
        let msg = a.device().encrypt(b.peer(), b"offline").await?;
        assert_eq!(msg.message_type(), CiphertextMessageType::PreKey);
        assert!(b.stores.load_session(&a.address).await?.is_none());
        assert_eq!(b.receive(a.peer(), &msg).await?, b"offline");
        assert_eq!(b.stores.all_pre_key_ids().count(), 0);
        let reply = b.device().encrypt(a.peer(), b"reply").await?;
        assert_eq!(reply.message_type(), CiphertextMessageType::Whisper);
        assert_eq!(a.receive(b.peer(), &reply).await?, b"reply");
        for (local, remote) in [(&a, &b), (&b, &a)] {
            let session = local.stores.load_session(&remote.address).await?.unwrap();
            assert!(
                session.has_usable_sender_chain(
                    SystemTime::now(),
                    SessionUsabilityRequirements::all()
                )?
            );
            assert!(session.current_pq_state().is_some_and(|s| !s.is_empty()));
        }
        Ok(())
    })
}

#[test]
fn untrusted_prekey_and_sender_do_not_change_state() -> Result<(), Error> {
    block_on(async {
        let mut a = Endpoint::new(1);
        let mut b = Endpoint::new(2);
        let other = Endpoint::new(3);
        let bundle = b.device().issue_bundle(slots()).await?;
        let wrong = Peer {
            address: &b.address,
            identity: other.pin,
        };
        assert!(matches!(
            a.device().initiate(wrong, &bundle).await,
            Err(Error::Untrusted)
        ));
        assert!(a.stores.load_session(&b.address).await?.is_none());
        a.device().initiate(b.peer(), &bundle).await?;
        let initial = a.device().encrypt(b.peer(), b"pinned").await?;
        let wrong = Peer {
            address: &a.address,
            identity: other.pin,
        };
        assert!(matches!(
            b.receive(wrong, &initial).await,
            Err(Error::Untrusted)
        ));
        assert_eq!(b.stores.all_pre_key_ids().count(), 1);
        assert!(b.stores.load_session(&a.address).await?.is_none());
        assert_eq!(b.receive(a.peer(), &initial).await?, b"pinned");
        Ok(())
    })
}

#[test]
fn regular_messages_also_require_the_verified_pin() -> Result<(), Error> {
    block_on(async {
        let (mut a, mut b) = start().await?;
        let msg = a.device().encrypt(b.peer(), b"first").await?;
        b.receive(a.peer(), &msg).await?;
        let wrong = Peer {
            address: &a.address,
            identity: Endpoint::new(3).pin,
        };
        assert!(matches!(
            b.device().encrypt(wrong, b"stop").await,
            Err(Error::Untrusted)
        ));
        let reply = b.device().encrypt(a.peer(), b"ok").await?;
        let wrong = Peer {
            address: &b.address,
            identity: Endpoint::new(4).pin,
        };
        assert!(matches!(
            a.receive(wrong, &reply).await,
            Err(Error::Untrusted)
        ));
        assert_eq!(a.receive(b.peer(), &reply).await?, b"ok");
        Ok(())
    })
}

#[test]
fn rejects_replays_but_accepts_delayed_messages() -> Result<(), Error> {
    block_on(async {
        let (mut a, mut b) = start().await?;
        let early = a.device().encrypt(b.peer(), b"one").await?;
        let late = a.device().encrypt(b.peer(), b"two").await?;
        assert_eq!(b.receive(a.peer(), &late).await?, b"two");
        assert_eq!(b.receive(a.peer(), &early).await?, b"one");
        assert!(matches!(
            b.receive(a.peer(), &late).await,
            Err(Error::Duplicate)
        ));
        let answer = b.device().encrypt(a.peer(), b"three").await?;
        assert_eq!(a.receive(b.peer(), &answer).await?, b"three");
        assert!(matches!(
            a.receive(b.peer(), &answer).await,
            Err(Error::Duplicate)
        ));
        Ok(())
    })
}

#[test]
fn tampering_does_not_spend_keys() -> Result<(), Error> {
    block_on(async {
        let (mut a, mut b) = start().await?;
        let packet = a.device().encrypt(b.peer(), b"payload").await?;
        let mut bad = packet.serialize().to_vec();
        *bad.last_mut().unwrap() ^= 1;
        assert!(
            b.device()
                .decrypt(a.peer(), packet.message_type(), &bad)
                .await
                .is_err()
        );
        assert_eq!(b.stores.all_pre_key_ids().count(), 1);
        assert_eq!(b.receive(a.peer(), &packet).await?, b"payload");
        Ok(())
    })
}

#[test]
fn bundle_checks_are_fail_closed() -> Result<(), Error> {
    block_on(async {
        let mut a = Endpoint::new(1);
        let mut b = Endpoint::new(2);
        let bundle = b.device().issue_bundle(slots()).await?;
        assert!(matches!(
            b.device().issue_bundle(slots()).await,
            Err(Error::KeyInUse)
        ));
        let malformed = bundle
            .clone()
            .modify(|p| p.kyber_pre_key_signature = Some(vec![0; 64]))?;
        assert!(a.device().initiate(b.peer(), &malformed).await.is_err());
        let missing = bundle.clone().modify(|p| {
            p.pre_key_id = None;
            p.pre_key_public = None;
        })?;
        assert!(matches!(
            a.device().initiate(b.peer(), &missing).await,
            Err(Error::Unsupported)
        ));
        let other = bundle.modify(|p| p.device_id = Some(DeviceId::new(2).unwrap()))?;
        assert!(matches!(
            a.device().initiate(b.peer(), &other).await,
            Err(Error::Address)
        ));
        assert!(matches!(
            a.device().encrypt(b.peer(), b"stop").await,
            Err(Error::NoSession)
        ));
        assert!(matches!(
            a.device()
                .decrypt(b.peer(), CiphertextMessageType::Plaintext, b"test")
                .await,
            Err(Error::Unsupported)
        ));
        Ok(())
    })
}
