//! Authorize a documentation review without opening files or executing tools.
use picket::{AttenuationRequest, Decision, RootCapability, TaskManifest, ToolRequest, Utc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = Utc::now();
    let task = TaskManifest::read_only("/project", 60);
    let root = RootCapability::mint(&task, now)?;
    let reviewer = root.attenuate(AttenuationRequest::read_only("/project/docs", 30), now)?;

    let proposals = [
        (
            "read guide",
            ToolRequest::Read {
                path: "/project/docs/guide.md".into(),
            },
        ),
        (
            "read source",
            ToolRequest::Read {
                path: "/project/src/lib.rs".into(),
            },
        ),
        (
            "edit guide",
            ToolRequest::Write {
                path: "/project/docs/guide.md".into(),
            },
        ),
        (
            "run build",
            ToolRequest::Exec {
                binary: "cargo".into(),
            },
        ),
        ("send data", ToolRequest::Network),
    ];

    for (label, request) in proposals {
        match reviewer.authorize_with_key(root.root_public_key(), &request, Utc::now(), None)? {
            Decision::Allow => println!("ALLOW  {label}"),
            Decision::Deny { reason } => println!("DENY   {label} ({reason})"),
        }
    }
    Ok(())
}
