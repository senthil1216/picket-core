use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

/// Trusted configuration of one task. Paths are absolute and the repository
/// root must appear in the read list. Other roots are explicit grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskManifest {
    /// Identifier assigned to the originating task.
    pub task_id: Uuid,
    /// Absolute project directory. Must be present in the readable roots.
    pub repo_root: PathBuf,
    /// Lifetime from issuance, in whole seconds. Must be positive.
    pub ttl_seconds: u64,
    /// Filesystem grants, including any explicitly allowed additional roots.
    pub filesystem: FilesystemPolicy,
    /// Permitted executable identifiers.
    pub exec: ExecPolicy,
    /// Policy for direct network requests.
    pub network: NetworkPolicy,
}

/// Independent read and write permissions. Granting one never implies the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemPolicy {
    /// Absolute roots under which reads are allowed.
    pub readable_roots: Vec<PathBuf>,
    /// Absolute roots under which writes are allowed.
    pub writable_roots: Vec<PathBuf>,
}

/// Exact executable identifiers that the host is prepared to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecPolicy {
    /// Identifiers compared exactly as supplied by the host.
    pub allowed_binaries: Vec<String>,
}

/// Policy for explicit network calls. Subprocess networking needs OS enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum NetworkPolicy {
    DenyAll,
}

/// A structural error in the trusted task description.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManifestError {
    #[error("task manifest must have a non-zero TTL")]
    EmptyTtl,
    #[error("manifest path must be absolute and must not contain . or .. components: {0}")]
    UnsafePath(PathBuf),
    #[error("repo root must be present in readable roots")]
    RepoRootNotReadable,
}

impl TaskManifest {
    /// Create a task with a fresh ID, one read root and no other permissions.
    /// [Minting](crate::RootCapability::mint) validates the path and lifetime.
    pub fn read_only(root: impl Into<PathBuf>, ttl_seconds: u64) -> Self {
        let repo_root = root.into();
        Self {
            task_id: Uuid::new_v4(),
            filesystem: FilesystemPolicy {
                readable_roots: vec![repo_root.clone()],
                writable_roots: vec![],
            },
            repo_root,
            ttl_seconds,
            exec: ExecPolicy {
                allowed_binaries: vec![],
            },
            network: NetworkPolicy::DenyAll,
        }
    }

    /// Check the lifetime, absolute paths and read access to the repository.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.ttl_seconds == 0 {
            return Err(ManifestError::EmptyTtl);
        }

        validate_safe_absolute_path(&self.repo_root)?;
        for root in &self.filesystem.readable_roots {
            validate_safe_absolute_path(root)?;
        }
        for root in &self.filesystem.writable_roots {
            validate_safe_absolute_path(root)?;
        }

        if !self
            .filesystem
            .readable_roots
            .iter()
            .any(|root| root == &self.repo_root)
        {
            return Err(ManifestError::RepoRootNotReadable);
        }

        Ok(())
    }
}

fn validate_safe_absolute_path(path: &Path) -> Result<(), ManifestError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(ManifestError::UnsafePath(path.to_path_buf()));
    }

    Ok(())
}
