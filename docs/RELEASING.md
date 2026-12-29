# Verifying Picket 0.2.0

Use Rust 1.88 for the minimum compiler check and current stable Cargo to package
both workspace dependencies together. Start at the repository root. A clean
checkout ensures the archives reflect the reviewed source.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps -p picket-core -p picket
cargo +stable package --locked -p picket-core -p picket
sh scripts/check-packages.sh
cargo +stable publish --dry-run --locked -p picket-core -p picket
```

The last command performs a rehearsal without uploading. The package and dry
run checks may require registry index access. The script unpacks both archives
into a temporary directory, copies the example into a fresh Rust 2024 project
and runs it with only `picket` as a direct dependency. The local registry patch
points at the unpacked `picket-core`. No existing checkout paths or workspace
lockfile are used by the consumer.

Before a release, inspect the archive lists, repository URL, README, license,
versions and registry ownership. Confirm the historical Picket binaries have
`publish = false`. Publish `picket-core` first and then `picket` after the core
version resolves. Only publish with explicit release approval. After publication,
repeat the example in a fresh project with a registry dependency on `picket`
and no local patch.

The 0.2 release covers local authorization only and introduces a breaking audit
format (`AUDIT_FORMAT_VERSION = 2` with `task_id`, `target`, and `nonce`) and
`#[non_exhaustive]` public enums. Exclude external token import, execution,
sandboxing, model clients and remote identity from release claims. No other
Picket packages are required.
