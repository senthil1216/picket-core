//! Demonstrate request binding, host-key verification, and hash-chained audit logging.
use picket_core::audit::{chain_entry, verify_chain, AuditEvent};
use picket_core::{
    request_binding_for, AttenuationRequest, Decision, RootCapability, TaskManifest, ToolRequest,
    Utc, Uuid,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = Utc::now();
    let manifest = TaskManifest::read_only("/project", 60);
    let root = RootCapability::mint(&manifest, now)?;
    let trusted_key = root.root_public_key().to_vec();

    let mut log = vec![chain_entry(
        [0; 32],
        now,
        AuditEvent::RootMinted {
            task_id: manifest.task_id,
        },
    )?];

    let proposal = ToolRequest::Read {
        path: "/project/docs/guide.md".into(),
    };
    let nonce = Uuid::new_v4();
    let mut scope = AttenuationRequest::read_only("/project/docs", 30);
    scope.request_binding = Some(request_binding_for(&proposal, nonce)?);
    let child = root.attenuate(scope, now)?;

    let prev = log.last().unwrap().entry_hash;
    log.push(chain_entry(
        prev,
        Utc::now(),
        AuditEvent::CapabilityAttenuated {
            task_id: manifest.task_id,
            nonce: Some(nonce),
        },
    )?);

    let decision = child.authorize_with_key(&trusted_key, &proposal, Utc::now(), Some(nonce))?;
    let prev = log.last().unwrap().entry_hash;
    match decision {
        Decision::Allow => log.push(chain_entry(
            prev,
            Utc::now(),
            AuditEvent::ToolAllowed {
                task_id: manifest.task_id,
                tool_name: "fs_read".into(),
                target: Some("/project/docs/guide.md".into()),
                nonce: Some(nonce),
            },
        )?),
        Decision::Deny { reason } => log.push(chain_entry(
            prev,
            Utc::now(),
            AuditEvent::ToolDenied {
                task_id: manifest.task_id,
                tool_name: "fs_read".into(),
                target: Some("/project/docs/guide.md".into()),
                nonce: Some(nonce),
                reason,
            },
        )?),
    }

    verify_chain(&log)?;
    for entry in &log {
        println!("{}", entry.event);
    }
    Ok(())
}
