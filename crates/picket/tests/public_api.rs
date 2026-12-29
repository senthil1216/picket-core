//! This integration test depends only on the public picket entry point.
use picket::{
    request_binding_for, AttenuationRequest, CapabilityError, Decision, RootCapability,
    TaskManifest, ToolRequest, Utc, Uuid, VerificationError,
};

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
