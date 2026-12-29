//! This integration test depends only on the public picket entry point.
use picket::{
    request_binding_for, AttenuationRequest, CapabilityError, DateTime, Decision, PermissionSet,
    RootCapability, TaskManifest, ToolRequest, Utc, Uuid, VerificationError,
};

fn check_at(
    child: &picket::ChildCapability,
    trusted_key: &[u8],
    request: &ToolRequest,
    now: DateTime<Utc>,
) -> Result<Decision, VerificationError> {
    child.authorize_with_key(trusted_key, request, now, None)
}

#[test]
fn authorization_checks_the_requested_operation() {
    let now = Utc::now();
    let root = RootCapability::mint(&TaskManifest::read_only("/project", 60), now).unwrap();
    let child = root
        .attenuate(AttenuationRequest::read_only("/project/src", 30), now)
        .unwrap();
    let read = ToolRequest::Read {
        path: "/project/src/lib.rs".into(),
    };
    assert_eq!(child.authorize(&read, now, None), Ok(Decision::Allow));
    assert_eq!(
        child.authorize(&read, child.expires_at(), None),
        Err(VerificationError::Expired)
    );
    for request in [
        ToolRequest::Read {
            path: "/project/src-other/lib.rs".into(),
        },
        ToolRequest::Read {
            path: "../src/lib.rs".into(),
        },
        ToolRequest::Write {
            path: "/project/src/lib.rs".into(),
        },
        ToolRequest::Exec {
            binary: "cargo".into(),
        },
        ToolRequest::Network,
    ] {
        assert!(matches!(
            child.authorize(&request, now, None),
            Ok(Decision::Deny { .. })
        ));
    }
}

#[test]
fn nested_delegation_preserves_request_and_nonce() {
    let now = Utc::now();
    let root = RootCapability::mint(&TaskManifest::read_only("/project", 60), now).unwrap();
    let nonce = Uuid::new_v4();
    let read = ToolRequest::Read {
        path: "/project/src/lib.rs".into(),
    };
    let other = ToolRequest::Read {
        path: "/project/src/main.rs".into(),
    };
    let mut scope = AttenuationRequest::read_only("/project", 30);
    scope.request_binding = Some(request_binding_for(&read, nonce).unwrap());
    let bound = root.attenuate(scope, now).unwrap();
    let mut narrower = AttenuationRequest::read_only("/project/src", 15);
    let child = bound.attenuate(narrower.clone(), now).unwrap();
    assert_eq!(
        child.authorize(&read, now, Some(nonce)),
        Ok(Decision::Allow)
    );
    for (request, actual) in [
        (&other, Some(nonce)),
        (&read, None),
        (&read, Some(Uuid::new_v4())),
    ] {
        assert_eq!(
            child.authorize(request, now, actual),
            Err(VerificationError::RequestBindingMismatch)
        );
    }
    narrower.request_binding = Some(request_binding_for(&other, nonce).unwrap());
    assert_eq!(
        bound.attenuate(narrower, now),
        Err(CapabilityError::BindingChanged)
    );
}

#[test]
fn authorize_with_key_rejects_foreign_root_key_and_subset_check_works() {
    let now = Utc::now();
    let parent_manifest = TaskManifest::read_only("/project", 60);
    let root = RootCapability::mint(&parent_manifest, now).unwrap();
    let other_root = RootCapability::mint(&parent_manifest, now).unwrap();

    let child = root
        .attenuate(AttenuationRequest::read_only("/project/docs", 30), now)
        .unwrap();
    let read = ToolRequest::Read {
        path: "/project/docs/guide.md".into(),
    };

    assert_eq!(
        check_at(&child, root.root_public_key(), &read, now),
        Ok(Decision::Allow)
    );
    assert!(matches!(
        check_at(&child, other_root.root_public_key(), &read, now),
        Err(VerificationError::SignatureChain(_))
    ));

    let parent_perms = PermissionSet::from_manifest(&parent_manifest).unwrap();
    assert!(child.permissions().is_subset_of(&parent_perms));
    assert!(!parent_perms.is_subset_of(child.permissions()));
}
