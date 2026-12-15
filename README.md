# pq-session

An experimental Rust library for **one-to-one encrypted messaging across offline devices**.
It uses libsignal for the initial hybrid post-quantum handshake and subsequent ratcheting.
Applications provide a verified identity for each peer and control their own storage.

**Status** · Unreleased and unaudited. Use synthetic data. This project is independent of
Signal and has no production support or interoperability certification.

## Run a conversation

Install stable Rust, a C/C++ build toolchain and `protoc`. For example, on Ubuntu
install `build-essential` and `protobuf-compiler`. Then run these commands from the
checkout containing this change.

```sh
cargo run --locked --example offline
cargo test --locked
cargo doc --locked --no-deps --open
```

The [example](examples/offline.rs) runs entirely in process after dependencies have
been downloaded. It uses ephemeral stores. The recipient publishes a public bundle
before going offline. The sender can create the first ciphertext while the recipient
is away. On return the recipient opens it and replies using the resulting session.

```mermaid
sequenceDiagram
    participant A as Sender
    participant D as Application directory and mailbox
    participant B as Recipient
    B->>D: Publish signed bundle and one-time keys
    Note over B: Offline
    A->>D: Claim a bundle for one device
    D-->>A: Public keys only
    Note over A: Verify against an independent identity pin
    A->>D: Queue ciphertext
    Note over B: Online
    D-->>B: Deliver ciphertext
    Note over B: Verify sender, decrypt, commit local state
    B->>D: Acknowledge and send encrypted reply
    D-->>A: Deliver reply
```

## Integrate the library

The [public API](src/lib.rs) borrows your libsignal stores. Read the
[pre-key generation code](src/prekeys.rs) and [identity checks](src/trust.rs)
alongside the example.

| Application step | Library operation | Application responsibility |
| --- | --- | --- |
| Register a device | `issue_bundle` | Allocate fresh IDs. Commit the private records before publishing public keys. |
| Start a session | `initiate` | Claim a fresh bundle atomically. Authenticate the address and identity independently. |
| Send | `encrypt` | Commit the new session and exact ciphertext in the same transaction. Retry those bytes. |
| Receive | `decrypt` | Supply the authenticated peer and original message type. Commit the inbox and keys before acknowledging. |

The cryptographic implementation comes from [libsignal](https://github.com/signalapp/libsignal/tree/ed4fb2a9f2d5b531db2bc16ecf047533aad185f1).
See the [PQXDH specification](https://signal.org/docs/specifications/pqxdh/) and
[Triple Ratchet specification](https://signal.org/docs/specifications/doubleratchet/#the-triple-ratchet).
The pinned version uses Kyber1024 and SPQR. This describes the protocol components,
not a claim of post-quantum identity authentication or a security audit.

## Trust boundaries

- Never take a pin from the same unverified bundle or packet being checked. Authenticate
  it through an independent channel. Stop on identity changes until reverified.
- Use one serializable transaction across the affected stores. Roll back on any error or
  cancellation. Protect keys and records from disclosure, rollback and concurrent writers.
- A missing bundle means waiting. Never fall back to plaintext. Bound packet sizes, enforce
  authorization and handle revocation before invoking the library.
- Discovery, key transparency, transport, metadata protection, push, backups, accounts,
  device removal and multi-device fan-out remain application responsibilities.
- The example's volatile stores demonstrate a flow. They cannot provide crash recovery.

## License and participation

Released under [AGPL-3.0-only](LICENSE). The pinned dependency is also
[AGPL-3.0-only](https://github.com/signalapp/libsignal/blob/ed4fb2a9f2d5b531db2bc16ecf047533aad185f1/LICENSE).
Review licensing for your distribution and network use before integrating it into a product.
Upstream [does not support external use](https://github.com/signalapp/libsignal/blob/ed4fb2a9f2d5b531db2bc16ecf047533aad185f1/README.md)
and may change its API. No binaries or mobile SDKs are distributed here.

Read [CONTRIBUTING.md](CONTRIBUTING.md) to submit changes. Use
[SECURITY.md](SECURITY.md) for private vulnerability reports.
