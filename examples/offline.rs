//! Run with `cargo run --example offline`. Everything stays in this process.
use pq_session::signal::{Aci, DeviceId, IdentityKeyPair, InMemSignalProtocolStore, ServiceId};
use pq_session::{Device, Error, Peer, PreKeyIds};
use rand::Rng;

fn main() -> Result<(), Error> {
    futures_executor::block_on(exchange())
}

async fn exchange() -> Result<(), Error> {
    let mut rng = rand::rng();
    let first_device = DeviceId::new(1).expect("valid device number");
    let sender_address =
        ServiceId::Aci(Aci::from_uuid_bytes(rng.random())).to_protocol_address(first_device);
    let receiver_address =
        ServiceId::Aci(Aci::from_uuid_bytes(rng.random())).to_protocol_address(first_device);
    let sender_keys = IdentityKeyPair::generate(&mut rng);
    let receiver_keys = IdentityKeyPair::generate(&mut rng);

    // Direct exchange here simulates verifying both public keys out of band.
    let sender = Peer {
        address: &sender_address,
        identity: *sender_keys.identity_key(),
    };
    let receiver = Peer {
        address: &receiver_address,
        identity: *receiver_keys.identity_key(),
    };
    let mut sending_stores =
        InMemSignalProtocolStore::new(sender_keys, rng.random_range(1..=16380))?;
    let mut receiving_stores =
        InMemSignalProtocolStore::new(receiver_keys, rng.random_range(1..=16380))?;

    // Only the public bundle needs to be available while the recipient is offline.
    let published = Device::in_memory(receiver.address, &mut receiving_stores)
        .issue_bundle(PreKeyIds {
            one_time: 101.into(),
            signed: 102.into(),
            kyber: 103.into(),
        })
        .await?;

    let mut outgoing = Device::in_memory(sender.address, &mut sending_stores);
    outgoing.initiate(receiver, &published).await?;
    let packet = outgoing.encrypt(receiver, b"Are you there?").await?;

    // Later the recipient retrieves the message type and unmodified libsignal bytes.
    let mut incoming = Device::in_memory(receiver.address, &mut receiving_stores);
    let text = incoming
        .decrypt(sender, packet.message_type(), packet.serialize())
        .await?;
    assert_eq!(text, b"Are you there?");
    let answer = incoming.encrypt(sender, b"Yes!").await?;
    let text = outgoing
        .decrypt(receiver, answer.message_type(), answer.serialize())
        .await?;
    assert_eq!(text, b"Yes!");
    println!("Offline first contact and reply verified.");
    Ok(())
}
