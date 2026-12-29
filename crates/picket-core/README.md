# Picket Core

A Rust library for checking proposed tool calls against a task's authority.
The host builds a trusted manifest, mints a signed root capability and delegates
a smaller or equal scope to a child. The host keeps both objects in memory and
passes only the proposed operation through the authorization check.

## Bind one grant to a specific read

```rust
use picket_core::{
    request_binding_for, AttenuationRequest, Decision, RootCapability, TaskManifest,
    ToolRequest, Utc, Uuid, VerificationError,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = Utc::now();
    let root = RootCapability::mint(&TaskManifest::read_only("/project", 60), now)?;
    let proposal = ToolRequest::Read { path: "/project/docs/guide.md".into() };
    let nonce = Uuid::new_v4();
    let mut scope = AttenuationRequest::read_only("/project/docs", 30);
    scope.request_binding = Some(request_binding_for(&proposal, nonce)?);
    let child = root.attenuate(scope, now)?;

    assert_eq!(child.authorize(&proposal, Utc::now(), Some(nonce))?, Decision::Allow);
    let different = ToolRequest::Read { path: "/project/docs/draft.md".into() };
    assert_eq!(
        child.authorize(&different, Utc::now(), Some(nonce)),
        Err(VerificationError::RequestBindingMismatch)
    );
    Ok(())
}
```

A binding narrows the set of usable requests even within the authorized
directory. A later delegation inherits the binding. Its deadline must fit the
parent's remaining time, measured from the time of delegation.

## Record a decision

The audit functions are optional. The application supplies a previous hash,
persists each record, and stores a trusted checkpoint separately.

```rust
use picket_core::{audit::{chain_entry, verify_chain, AuditEvent}, Utc, Uuid};

let task_id = Uuid::new_v4();
let first = chain_entry([0; 32], Utc::now(), AuditEvent::RootMinted { task_id })?;
let next = chain_entry(first.entry_hash, Utc::now(), AuditEvent::ToolAllowed {
    task_id,
    tool_name: "fs_read".into(),
    target: Some("/project/docs/guide.md".into()),
    nonce: None,
})?;
verify_chain(&[first, next])?;
# Ok::<(), picket_core::audit::AuditError>(())
```

## Choose an API

- `manifest` defines the task ID, lifetime in seconds, readable and writable
  roots, allowed executables and network policy. The repository root must be
  readable. Additional roots explicitly grant access outside it.
- `capability` implements minting and attenuation using Biscuit tokens.
  Keep the root, child objects and raw token bytes private to trusted code.
- Use `ChildCapability::authorize` at the dispatch boundary. It calls
  `pep::verify` for expiry, binding and signed state, then `pdp::decide` on
  the verified permissions. Only `Ok(Decision::Allow)` permits dispatch.
- `pdp::linter::lint` can flag an overly broad filesystem root. The host
  decides whether lint findings should prevent minting.
- `audit::verify_chain` checks record integrity and adjacent links. Detecting
  replacement of the entire log or truncation requires an external checkpoint.

## Trust boundary for 0.2

Note: `0.2.0` introduces `AUDIT_FORMAT_VERSION = 2` (`format_version`, `task_id`,
`target`, and `nonce` on `AuditEntry`/`AuditEvent`) and is not wire-compatible
with persisted `0.1.0` audit logs. Prefer `authorize_with_key` / `verify_with_key`
with the host-retained root public key at dispatch boundaries.

The only untrusted input is the proposed tool request. Use a trusted clock
and operator-authored policy. The host selects the correct grant for each task.
There is no external token import, revocation service or replay cache. Enforce
one-time use in the host if required. The test-only serialization regression
does not expose a production capability deserializer.

File checks use absolute UTF-8 paths. Picket resolves the nearest existing
ancestor for a new path. Concurrent filesystem changes can invalidate a check.
The application must securely resolve and open the file. A write checks its path,
not its body. An exec checks an exact binary identifier. The host must validate
arguments, environment and executable resolution. Direct network requests are
denied. A permitted subprocess still needs independent OS containment.

Targets Linux and macOS with Rust 1.88 or later. Licensed under Apache-2.0.
