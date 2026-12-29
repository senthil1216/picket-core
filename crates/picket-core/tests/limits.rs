use picket_core::{
    audit::{chain_entry, verify_chain, AuditEvent},
    AttenuationRequest, CapabilityError, Decision, RootCapability, TaskManifest, ToolRequest, Utc,
};

#[test]
fn child_lifetime_must_fit_the_remaining_parent_lifetime() {
    let now = Utc::now();
    let root = RootCapability::mint(&TaskManifest::read_only("/repo", 60), now).unwrap();
    for (seconds, err) in [
        (0, CapabilityError::EmptyTtl),
        (60, CapabilityError::TtlWidened),
        (i64::MAX as u64, CapabilityError::TtlOverflow),
    ] {
        let later = now + std::time::Duration::from_secs(1);
        assert_eq!(
            root.attenuate(AttenuationRequest::read_only("/repo", seconds), later),
            Err(err)
        );
    }
}

#[test]
fn explicitly_delegated_writes_and_exec_work_without_running_any_tool() {
    let now = Utc::now();
    let mut manifest = TaskManifest::read_only("/repo", 60);
    manifest.filesystem.writable_roots.push("/repo/src".into());
    manifest.exec.allowed_binaries.push("cargo".into());
    let root = RootCapability::mint(&manifest, now).unwrap();
    let mut request = AttenuationRequest::read_only("/repo/src", 10);
    request.writable_roots.insert("/repo/src".into());
    request.exec_binaries.insert("cargo".into());
    let child = root.attenuate(request, now).unwrap();
    for call in [
        ToolRequest::Write {
            path: "/repo/src".into(),
        },
        ToolRequest::Write {
            path: "/repo/src/new.rs".into(),
        },
        ToolRequest::Exec {
            binary: "cargo".into(),
        },
    ] {
        assert_eq!(child.authorize(&call, now, None), Ok(Decision::Allow));
    }
}

#[cfg(unix)]
#[test]
fn dangling_symlink_is_denied_even_for_new_output_paths() {
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("latest");
    std::os::unix::fs::symlink(dir.path().join("missing"), &link).unwrap();
    let mut manifest = TaskManifest::read_only(dir.path(), 60);
    manifest
        .filesystem
        .writable_roots
        .push(dir.path().to_owned());
    let root = RootCapability::mint(&manifest, Utc::now()).unwrap();
    assert!(!root.permissions().allows_write(&link));
    assert!(!root.permissions().allows_read(link.join("file")));
    assert!(root
        .permissions()
        .allows_write(dir.path().join("new/output.txt")));
}

#[test]
fn audit_detects_mutated_decision() {
    let task_id = picket_core::Uuid::new_v4();
    let mut entry = chain_entry(
        [0; 32],
        Utc::now(),
        AuditEvent::ToolAllowed {
            task_id,
            tool_name: "read".into(),
            target: Some("/repo/a.rs".into()),
            nonce: None,
        },
    )
    .unwrap();
    entry.event = AuditEvent::ToolAllowed {
        task_id,
        tool_name: "write".into(),
        target: Some("/repo/a.rs".into()),
        nonce: None,
    };
    assert!(verify_chain(&[entry]).is_err());
}

#[test]
fn a_misspelled_policy_field_is_an_error() {
    let mut doc = serde_json::to_value(TaskManifest::read_only("/repo", 60)).unwrap();
    doc["filesystem"]["write_roots"] = serde_json::json!(["/repo"]);
    assert!(serde_json::from_value::<TaskManifest>(doc).is_err());
}
