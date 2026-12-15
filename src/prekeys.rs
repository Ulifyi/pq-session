use crate::signal::{
    GenericSignedPreKey, KeyPair, KyberPreKeyId, KyberPreKeyRecord, PreKeyBundle, PreKeyId,
    PreKeyRecord, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};
use crate::{Device, Error, validate_address};
use std::time::SystemTime;

/// Fresh, never-reused identifiers allocated durably by the caller in separate namespaces.
#[derive(Clone, Copy, Debug)]
pub struct PreKeyIds {
    /// One-time elliptic curve key.
    pub one_time: PreKeyId,
    /// Signed elliptic curve key.
    pub signed: SignedPreKeyId,
    /// Signed one-time Kyber1024 key.
    pub kyber: KyberPreKeyId,
}

impl Device<'_> {
    /// Generate and save the private records for a public pre-key bundle.
    ///
    /// Publish only after committing all three records. The delivery service must
    /// dispense each bundle at most once. Retain private keys for in-flight handshakes
    /// and implement secure deletion of spent one-time keys in the stores. A missing
    /// key must produce the matching libsignal invalid-ID error. Existing slots are
    /// rejected, but the absence of a deleted key does not make its ID reusable.
    pub async fn issue_bundle(&mut self, ids: PreKeyIds) -> Result<PreKeyBundle, Error> {
        validate_address(self.address)?;
        match self.one_time.get_pre_key(ids.one_time).await {
            Err(SignalProtocolError::InvalidPreKeyId) => {}
            Err(other) => return Err(other.into()),
            Ok(_) => return Err(Error::KeyInUse),
        }
        match self.signed.get_signed_pre_key(ids.signed).await {
            Err(SignalProtocolError::InvalidSignedPreKeyId) => {}
            Err(other) => return Err(other.into()),
            Ok(_) => return Err(Error::KeyInUse),
        }
        match self.kyber.get_kyber_pre_key(ids.kyber).await {
            Err(SignalProtocolError::InvalidKyberPreKeyId) => {}
            Err(other) => return Err(other.into()),
            Ok(_) => return Err(Error::KeyInUse),
        }

        let local = self.identities.get_identity_key_pair().await?;
        let registration = self.identities.get_local_registration_id().await?;
        let timestamp = Timestamp::try_from(SystemTime::now()).map_err(|_| Error::Clock)?;
        let mut rng = rand::rng();
        let one_time = KeyPair::generate(&mut rng);
        let signed = KeyPair::generate(&mut rng);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let mut sign = |bytes: &[u8]| {
            local
                .private_key()
                .calculate_signature(bytes, &mut rng)
                .map_err(SignalProtocolError::from)
        };
        let signed_sig = sign(&signed.public_key.serialize())?;
        let kyber_sig = sign(&kyber.public_key.serialize())?;

        let ec_record = SignedPreKeyRecord::new(ids.signed, timestamp, &signed, &signed_sig);
        let pq_record = KyberPreKeyRecord::new(ids.kyber, timestamp, &kyber, &kyber_sig);
        self.signed
            .save_signed_pre_key(ids.signed, &ec_record)
            .await?;
        self.kyber.save_kyber_pre_key(ids.kyber, &pq_record).await?;
        self.one_time
            .save_pre_key(ids.one_time, &PreKeyRecord::new(ids.one_time, &one_time))
            .await?;

        Ok(PreKeyBundle::new(
            registration,
            self.address.device_id(),
            Some((ids.one_time, one_time.public_key)),
            ids.signed,
            signed.public_key,
            signed_sig.into_vec(),
            ids.kyber,
            kyber.public_key,
            kyber_sig.into_vec(),
            *local.identity_key(),
        )?)
    }
}
