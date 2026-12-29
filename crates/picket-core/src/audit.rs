use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Format version written into [`AuditEntry::format_version`] and mixed into
/// the digest domain tags. Bumped in 0.2.0 when `task_id`, `target`, and
/// `nonce` were added to [`AuditEvent`].
pub const AUDIT_FORMAT_VERSION: u8 = 2;

/// A record linked to its predecessor. Persist the entries in insertion order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Serialization and hash-format version (see [`AUDIT_FORMAT_VERSION`]).
    pub format_version: u8,
    /// Unique identifier of the audit record.
    pub id: Uuid,
    /// UTC time supplied by the host.
    pub timestamp: DateTime<Utc>,
    /// Policy event recorded at this position.
    pub event: AuditEvent,
    /// Digest of the preceding record or the initial chain seed.
    pub previous_hash: [u8; 32],
    /// Digest over this entry and its link to the preceding record.
    pub entry_hash: [u8; 32],
}

/// Lifecycle events the host can record without storing raw tool payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AuditEvent {
    RootMinted {
        task_id: Uuid,
    },
    CapabilityAttenuated {
        task_id: Uuid,
        nonce: Option<Uuid>,
    },
    ToolAllowed {
        task_id: Uuid,
        tool_name: String,
        target: Option<String>,
        nonce: Option<Uuid>,
    },
    ToolDenied {
        task_id: Uuid,
        tool_name: String,
        target: Option<String>,
        nonce: Option<Uuid>,
        reason: String,
    },
}

/// Escape control characters (including newlines and ANSI escapes) so untrusted
/// model-supplied strings cannot forge or obscure rendered audit log lines.
struct Sanitized<'a>(&'a str);

impl std::fmt::Display for Sanitized<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for ch in self.0.chars() {
            if ch.is_control() {
                for escaped in ch.escape_default() {
                    std::fmt::Write::write_char(f, escaped)?;
                }
            } else {
                std::fmt::Write::write_char(f, ch)?;
            }
        }
        Ok(())
    }
}

impl std::fmt::Display for AuditEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditEvent::RootMinted { task_id } => {
                write!(f, "ROOT MINTED   task={task_id}")
            }
            AuditEvent::CapabilityAttenuated { task_id, nonce } => match nonce {
                Some(n) => write!(f, "ATTENUATED    task={task_id} nonce={n}"),
                None => write!(f, "ATTENUATED    task={task_id}"),
            },
            AuditEvent::ToolAllowed {
                tool_name, target, ..
            } => match target {
                Some(t) => write!(
                    f,
                    "ALLOWED       {} ({})",
                    Sanitized(tool_name),
                    Sanitized(t)
                ),
                None => write!(f, "ALLOWED       {}", Sanitized(tool_name)),
            },
            AuditEvent::ToolDenied {
                tool_name,
                target,
                reason,
                ..
            } => match target {
                Some(t) => write!(
                    f,
                    "DENIED        {} ({})  — {}",
                    Sanitized(tool_name),
                    Sanitized(t),
                    Sanitized(reason)
                ),
                None => write!(
                    f,
                    "DENIED        {}  — {}",
                    Sanitized(tool_name),
                    Sanitized(reason)
                ),
            },
        }
    }
}

/// Location of the first invalid link or record in a supplied sequence.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuditError {
    #[error("audit chain is broken at entry {index}")]
    BrokenChain { index: usize },
    #[error("audit entry hash mismatch at entry {index}")]
    HashMismatch { index: usize },
    #[error("unsupported audit format version {version} at entry {index}")]
    UnsupportedFormatVersion { index: usize, version: u8 },
}

/// Create an entry with a fresh ID. Use an all-zero previous hash for the first entry.
pub fn chain_entry(
    previous_hash: [u8; 32],
    timestamp: DateTime<Utc>,
    event: AuditEvent,
) -> Result<AuditEntry, AuditError> {
    let id = Uuid::new_v4();
    let format_version = AUDIT_FORMAT_VERSION;
    let entry_hash = hash_entry_fields(format_version, id, timestamp, &event, previous_hash);

    Ok(AuditEntry {
        format_version,
        id,
        timestamp,
        event,
        previous_hash,
        entry_hash,
    })
}

/// Check format version, hashes, and adjacent links. Compare against a trusted
/// checkpoint separately.
pub fn verify_chain(entries: &[AuditEntry]) -> Result<(), AuditError> {
    for (index, entry) in entries.iter().enumerate() {
        if entry.format_version != AUDIT_FORMAT_VERSION {
            return Err(AuditError::UnsupportedFormatVersion {
                index,
                version: entry.format_version,
            });
        }

        let expected_hash = hash_entry_fields(
            entry.format_version,
            entry.id,
            entry.timestamp,
            &entry.event,
            entry.previous_hash,
        );
        if entry.entry_hash != expected_hash {
            return Err(AuditError::HashMismatch { index });
        }

        if let Some(previous) = index.checked_sub(1).and_then(|i| entries.get(i)) {
            if entry.previous_hash != previous.entry_hash {
                return Err(AuditError::BrokenChain { index });
            }
        }
    }

    Ok(())
}

fn hash_entry_fields(
    format_version: u8,
    id: Uuid,
    timestamp: DateTime<Utc>,
    event: &AuditEvent,
    previous_hash: [u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"picket.audit.entry.v2");
    hasher.update(&[format_version]);
    hasher.update(id.as_bytes());
    hasher.update(&timestamp.timestamp().to_be_bytes());
    hasher.update(&timestamp.timestamp_subsec_nanos().to_be_bytes());
    hash_event(&mut hasher, event);
    hasher.update(&previous_hash);
    *hasher.finalize().as_bytes()
}

fn hash_event(hasher: &mut blake3::Hasher, event: &AuditEvent) {
    match event {
        AuditEvent::RootMinted { task_id } => {
            hasher.update(b"picket.audit.v2.root_minted");
            hasher.update(task_id.as_bytes());
        }
        AuditEvent::CapabilityAttenuated { task_id, nonce } => {
            hasher.update(b"picket.audit.v2.capability_attenuated");
            hasher.update(task_id.as_bytes());
            hash_opt_uuid(hasher, *nonce);
        }
        AuditEvent::ToolAllowed {
            task_id,
            tool_name,
            target,
            nonce,
        } => {
            hasher.update(b"picket.audit.v2.tool_allowed");
            hasher.update(task_id.as_bytes());
            hash_str(hasher, tool_name);
            hash_opt_str(hasher, target.as_deref());
            hash_opt_uuid(hasher, *nonce);
        }
        AuditEvent::ToolDenied {
            task_id,
            tool_name,
            target,
            nonce,
            reason,
        } => {
            hasher.update(b"picket.audit.v2.tool_denied");
            hasher.update(task_id.as_bytes());
            hash_str(hasher, tool_name);
            hash_opt_str(hasher, target.as_deref());
            hash_opt_uuid(hasher, *nonce);
            hash_str(hasher, reason);
        }
    }
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hash_str(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_uuid(hasher: &mut blake3::Hasher, value: Option<Uuid>) {
    match value {
        Some(u) => {
            hasher.update(&[1]);
            hasher.update(u.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_chain_continuity() {
        let task_id = Uuid::nil();
        let first = chain_entry([0; 32], Utc::now(), AuditEvent::RootMinted { task_id }).unwrap();
        let second = chain_entry(
            first.entry_hash,
            Utc::now(),
            AuditEvent::ToolAllowed {
                task_id,
                tool_name: "fs_read".to_string(),
                target: Some("/repo/README.md".to_string()),
                nonce: Some(Uuid::nil()),
            },
        )
        .unwrap();

        assert!(verify_chain(&[first, second]).is_ok());
    }

    #[test]
    fn rejects_broken_chain_continuity() {
        let task_id = Uuid::nil();
        let first = chain_entry([0; 32], Utc::now(), AuditEvent::RootMinted { task_id }).unwrap();
        let second = chain_entry(
            [1; 32],
            Utc::now(),
            AuditEvent::ToolAllowed {
                task_id,
                tool_name: "fs_read".to_string(),
                target: None,
                nonce: None,
            },
        )
        .unwrap();

        assert!(matches!(
            verify_chain(&[first, second]),
            Err(AuditError::BrokenChain { index: 1 })
        ));
    }

    #[test]
    fn detects_mutated_target_or_nonce() {
        let task_id = Uuid::nil();
        let mut entry = chain_entry(
            [0; 32],
            Utc::now(),
            AuditEvent::ToolAllowed {
                task_id,
                tool_name: "fs_read".to_string(),
                target: Some("/repo/a.rs".to_string()),
                nonce: Some(Uuid::nil()),
            },
        )
        .unwrap();

        if let AuditEvent::ToolAllowed { target, .. } = &mut entry.event {
            *target = Some("/repo/b.rs".to_string());
        }

        assert!(matches!(
            verify_chain(&[entry]),
            Err(AuditError::HashMismatch { index: 0 })
        ));
    }

    #[test]
    fn rejects_unsupported_format_version() {
        let mut entry = chain_entry(
            [0; 32],
            Utc::now(),
            AuditEvent::RootMinted {
                task_id: Uuid::nil(),
            },
        )
        .unwrap();
        entry.format_version = 1;

        assert!(matches!(
            verify_chain(&[entry]),
            Err(AuditError::UnsupportedFormatVersion {
                index: 0,
                version: 1
            })
        ));
    }

    #[test]
    fn display_escapes_newlines_and_ansi_control_sequences() {
        let event = AuditEvent::ToolDenied {
            task_id: Uuid::nil(),
            tool_name: "fs_read".to_string(),
            target: Some("/etc/x)\nALLOWED       fs_read (/repo/README.md\x1b[2J".to_string()),
            nonce: None,
            reason: "read path is outside capability scope".to_string(),
        };
        let rendered = event.to_string();

        assert!(!rendered.contains('\n'), "newline leaked into audit output");
        assert!(
            !rendered.contains('\x1b'),
            "ANSI escape leaked into audit output"
        );
        assert!(rendered.contains("\\n"));
        assert!(rendered.contains("\\u{1b}"));
    }
}
