# Picket Core

[![crates.io](https://img.shields.io/crates/v/picket.svg)](https://crates.io/crates/picket)
[![docs.rs](https://docs.rs/picket/badge.svg)](https://docs.rs/picket)
[![CI](https://github.com/senthil1216/picket-core/actions/workflows/ci.yml/badge.svg)](https://github.com/senthil1216/picket-core/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/crates/msrv/picket.svg)](https://crates.io/crates/picket)
[![dependencies](https://deps.rs/repo/github/senthil1216/picket-core/status.svg)](https://deps.rs/repo/github/senthil1216/picket-core)
[![license](https://img.shields.io/crates/l/picket.svg)](LICENSE)

**Version 0.2.0 · Rust 1.88+ · Apache-2.0**

Give a tool caller a smaller set of permissions for a limited time. Picket
checks proposed file reads, file writes, executable names and network requests.
Your application makes the final dispatch and handles the side effects.

## Try it

```sh
cargo run --locked -p picket --example review
```

The host delegates 30 seconds of read access to `/project/docs`. The example
needs no files under that path, credentials or running services.

```text
ALLOW  read guide
DENY   read source (read path is outside capability scope)
DENY   edit guide (write path is outside capability scope)
DENY   run build (binary is outside capability exec allowlist)
DENY   send data (network policy denies all egress)
```

## Use it from another Rust project

Add `picket` from [crates.io](https://crates.io/crates/picket) (or run `cargo add picket`):

```toml
[dependencies]
picket = "0.2"
```

```rust
use picket::{AttenuationRequest, Decision, RootCapability, TaskManifest, ToolRequest, Utc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = Utc::now();
    let task = TaskManifest::read_only("/project", 60);
    let root = RootCapability::mint(&task, now)?;
    let reviewer = root.attenuate(
        AttenuationRequest::read_only("/project/docs", 30), now,
    )?;
    let read = ToolRequest::Read { path: "/project/docs/guide.md".into() };
    match reviewer.authorize_with_key(root.root_public_key(), &read, Utc::now(), None)? {
        Decision::Allow => println!("The host may perform the read"),
        Decision::Deny { reason } => println!("Denied because {reason}"),
    }
    Ok(())
}
```

Use Rust 2024 edition or Cargo resolver 3 for new consumers on Rust 1.88.
Older resolvers can select newer dependencies requiring a newer compiler.

| Package | Use it for |
|---|---|
| [picket](crates/picket/README.md) | The common API for minting, delegating and authorizing |
| [picket-core](crates/picket-core/README.md) | The same API plus audit chains, policy linting and lower-level verification |

## Where the checks apply

Only dispatch on `Ok(Decision::Allow)`. The host controls the task manifest,
clock, capabilities, nonce lifecycle and choice of grant for each request.
The caller can propose a request. It cannot supply a serialized capability.

Picket checks paths and executable identifiers. Write content, command arguments
and subprocess behavior require separate controls. File checks cannot prevent
changes to the filesystem after authorization. Picket does not run tools,
isolate processes, prevent replay or verify identities across services.
Read the [trust boundary](crates/picket-core/README.md#trust-boundary-for-02)
before integrating.

## Develop and verify

```sh
cargo test --locked
cargo test --locked --workspace
cargo doc --locked --no-deps -p picket-core -p picket --open
```

The default workspace members are the two libraries. The unpublished
[Picket reference application](REFERENCE.md) uses Picket Core and retains the
existing `make demo-*` commands. Its agent, network client, demo tools and
unimplemented sandbox are excluded from both packages.

[Architecture](docs/ARCHITECTURE.md) · [Development](docs/DEVELOPMENT.md) ·
[Release checks](docs/RELEASING.md) · [Contributing](CONTRIBUTING.md) ·
[Security](SECURITY.md) · [License](LICENSE)
