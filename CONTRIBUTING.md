# Contributing to NexLink

Thank you for your interest in contributing to NexLink!

## Code Quality Standards

Before submitting a pull request, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Engineering Guidelines

1. Keep crates focused and adhere to the workspace crate boundaries.
2. Never add `unwrap()` or `expect()` on production code paths; use `thiserror` / typed errors.
3. Never introduce custom cryptography or disable TLS/DTLS certificate validation.
4. Keep networking and GUI strictly decoupled via `nexlink-core`.
5. Bind local tunnel listeners to `127.0.0.1` by default and enforce port allowlists.
6. Use bounded Tokio channels and validate all remotely supplied frame lengths.
7. Update documentation and ADRs in `docs/decisions/` for architectural changes.

## License

By contributing to NexLink, you agree that your contributions will be licensed under the Apache-2.0 License.
