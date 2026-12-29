# Picket

Check whether a proposed tool call fits a task's delegated permissions. Picket
runs in your Rust process. It makes a decision without executing the tool.

This crate exposes the common types from `picket-core`. Use `picket-core`
directly for the audit chain, linter or separate verification and policy steps.

## Give a reviewer read access to one directory

A trusted host starts a task with one minute of read access to a project. It
delegates 30 seconds of access to the documentation directory. The reviewer
can read the guide, even though a write to the same file is refused.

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
    let write = ToolRequest::Write { path: "/project/docs/guide.md".into() };
    assert_eq!(
        reviewer.authorize_with_key(root.root_public_key(), &read, Utc::now(), None)?,
        Decision::Allow
    );
    assert!(matches!(
        reviewer.authorize_with_key(root.root_public_key(), &write, Utc::now(), None)?,
        Decision::Deny { .. }
    ));
    Ok(())
}
```

Run `cargo run -p picket --example review` from the repository to see five
decisions. The example needs no model, API key, container or fixture files.

## Before dispatch

Only `Ok(Decision::Allow)` permits execution. On a denial or verification
error, stop. Keep the manifest, capabilities and clock in trusted host code.
Accept only requests from the model. Check the same request you will execute.

| Request | Fields Picket checks |
|---|---|
| Read or write | Absolute UTF-8 path under the corresponding roots |
| Exec | Exact executable identifier, excluding arguments and environment |
| Network | Always denied in 0.2 |

For request binding, use `request_binding_for` with a fresh host nonce and pass
that nonce to `authorize`. The host must separately prevent nonce reuse.
Bindings cover only the fields in the table. The host owns payload validation,
safe file opening, subprocess isolation and audit storage.

Picket 0.2 targets Linux and macOS with Rust 1.88 or later. It provides
in-process decisions only. It cannot confine a running program or stop a
filesystem change between checking a path and opening it.

Licensed under Apache-2.0.
