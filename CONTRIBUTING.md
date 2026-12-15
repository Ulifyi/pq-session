# Contributing to pq-session

Changes are welcome through pull requests. Start with a small issue for API changes.
For security reports, use [private disclosure](SECURITY.md).

## Local checks

Use stable Rust, a C/C++ toolchain and the Protocol Buffers compiler.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo run --locked --example offline
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
```

Include a failing test or a concrete use case, explain the trust boundary and
describe failure and cancellation behavior. Use only generated identities and
synthetic messages. Keep application secrets, customer data, crash dumps and
real ciphertext out of tests and issues.

Small contributions with high impact include transactional store examples,
additional negative tests, documentation and reproducible platform builds.
Changes to the pinned libsignal revision need a review of its release notes,
license, migration behavior and session compatibility. Keep protocol operations
in libsignal.

By contributing you agree to license your contributions under AGPL-3.0-only.
