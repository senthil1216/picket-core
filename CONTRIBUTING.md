# Contributing to Picket Core

Thanks for your interest in contributing to Picket Core!

## Development Setup

- Install Rust **1.88+** (`rust-toolchain.toml` pins the MSRV toolchain).
- See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for workspace layout and design rationale.

## Before Opening a Pull Request

Run the full local CI suite from the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo check --locked -p picket-sandbox --features linux-containment
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps -p picket-core -p picket
```

If your change affects published crates (`crates/picket-core` or `crates/picket`), also verify packaging:

```sh
cargo +stable package --locked -p picket-core -p picket
sh scripts/check-packages.sh
```

## Pull Request Rules

The `main` branch enforces:
- **Signed commits** (SSH or GPG signing required — see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#commit-signing)).
- **Linear history** (PRs are squash- or rebase-merged; no merge commits).
- **Green CI** (`Rust` and `packages` checks must pass).
- **Resolved review threads** before merge.

## Security Issues

For security bugs, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue or PR.

## License

By contributing, you agree that your contributions will be licensed under the [Apache-2.0 License](LICENSE).
