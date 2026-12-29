use crate::manifest::{ManifestError, TaskManifest};
use biscuit_auth::KeyPair;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

pub use crate::manifest::NetworkPolicy;

mod biscuit_codec;

/// A narrowed set of permissions carried by a root or child capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionSet {
    readable_roots: BTreeSet<PathBuf>,
    writable_roots: BTreeSet<PathBuf>,
    exec_binaries: BTreeSet<String>,
    network: NetworkPolicy,
}

/// A request to append a child caveat. Every field must be equal to or narrower than the parent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttenuationRequest {
    /// Absolute roots under which reads are allowed.
    pub readable_roots: BTreeSet<PathBuf>,
    /// Absolute roots under which writes are allowed.
    pub writable_roots: BTreeSet<PathBuf>,
    /// Executable identifiers granted by this scope.
    pub exec_binaries: BTreeSet<String>,
    /// Policy for direct network requests.
    pub network: NetworkPolicy,
    /// Lifetime from issuance, in whole seconds. Must be positive.
    pub ttl_seconds: u64,
    /// Optional constraint on the operation and host nonce.
    pub request_binding: Option<RequestBinding>,
}

impl AttenuationRequest {
    /// Request one read root and drop all write and executable permissions.
    pub fn read_only(root: impl Into<PathBuf>, ttl_seconds: u64) -> Self {
        Self {
            readable_roots: BTreeSet::from([root.into()]),
            writable_roots: BTreeSet::new(),
            exec_binaries: BTreeSet::new(),
            network: NetworkPolicy::DenyAll,
            ttl_seconds,
            request_binding: None,
        }
    }
}

/// Binds a child to a tool request's policy fields and a host-supplied nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestBinding {
    /// Name used to distinguish tool families.
    pub tool_name: String,
    /// Digest of the tool identifier, serialized policy fields and nonce.
    pub argument_hash: [u8; 32],
    /// Host-generated value used to distinguish requests.
    pub nonce: Uuid,
}

/// The authority minted from the trusted task manifest.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Serialize, Deserialize))]
pub struct RootCapability {
    task_id: Uuid,
    permissions: PermissionSet,
    expires_at: DateTime<Utc>,
    token: Vec<u8>,
    root_public_key: Vec<u8>,
}

/// A child capability created only by appending caveats that narrow its parent.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Serialize, Deserialize))]
pub struct ChildCapability {
    task_id: Uuid,
    permissions: PermissionSet,
    expires_at: DateTime<Utc>,
    caveats: Vec<Caveat>,
    token: Vec<u8>,
    root_public_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Caveat {
    permissions: PermissionSet,
    expires_at: DateTime<Utc>,
    request_binding: Option<RequestBinding>,
}

// Avoid including bearer material in logs or panic reports.
impl std::fmt::Debug for RootCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootCapability")
            .field("task_id", &self.task_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ChildCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildCapability")
            .field("task_id", &self.task_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The authoritative capability state recovered from the cryptographically
/// verified biscuit token — NOT from the in-memory struct fields.
///
/// This is the only state the PEP/PDP must trust. The plaintext `permissions`
/// field on a `ChildCapability` is a convenience mirror; it is not covered by
/// the signature on its own and must never be the basis of an authorization
/// decision. Enforcement code consumes a `VerifiedState`, which is derived from
/// the signed token blocks via [`ChildCapability::verify_and_decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedState {
    task_id: Uuid,
    permissions: PermissionSet,
    expires_at: DateTime<Utc>,
    request_binding: Option<RequestBinding>,
}

impl VerifiedState {
    /// Identifier assigned to the originating task.
    pub fn task_id(&self) -> Uuid {
        self.task_id
    }

    /// The scope of this grant. Use authorization to also check expiry and binding.
    pub fn permissions(&self) -> &PermissionSet {
        &self.permissions
    }

    /// The exclusive UTC deadline for this grant.
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Optional constraint on the operation and host nonce.
    pub fn request_binding(&self) -> Option<&RequestBinding> {
        self.request_binding.as_ref()
    }
}

/// Reason a manifest, grant or delegation request was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CapabilityError {
    #[error("invalid task manifest: {0}")]
    InvalidManifest(#[from] ManifestError),
    #[error("path must be absolute and must not contain . or .. components: {0}")]
    UnsafePath(PathBuf),
    #[error("requested filesystem read authority widens parent capability")]
    ReadScopeWidened,
    #[error("requested filesystem write authority widens parent capability")]
    WriteScopeWidened,
    #[error("requested exec authority widens parent capability")]
    ExecScopeWidened,
    #[error("requested network authority widens parent capability")]
    NetworkScopeWidened,
    #[error("a bound grant cannot be rebound to a different request")]
    BindingChanged,
    #[error("child TTL must be positive")]
    EmptyTtl,
    #[error("requested TTL widens parent capability")]
    TtlWidened,
    #[error("requested TTL cannot be represented safely")]
    TtlOverflow,
    #[error("failed to build or parse biscuit token: {0}")]
    Biscuit(String),
    #[error("capability struct state disagrees with its signed token")]
    TokenStateMismatch,
}

impl From<biscuit_codec::CodecError> for CapabilityError {
    fn from(value: biscuit_codec::CodecError) -> Self {
        CapabilityError::Biscuit(value.to_string())
    }
}

impl PermissionSet {
    /// Resolve the configured roots without minting a token or checking expiry.
    pub fn from_manifest(manifest: &TaskManifest) -> Result<Self, CapabilityError> {
        manifest.validate()?;
        Ok(Self {
            readable_roots: checked_paths(&manifest.filesystem.readable_roots)?,
            writable_roots: checked_paths(&manifest.filesystem.writable_roots)?,
            exec_binaries: manifest.exec.allowed_binaries.iter().cloned().collect(),
            network: manifest.network,
        })
    }

    /// Check read scope on the current filesystem, including existing symlinks.
    pub fn allows_read<P: AsRef<Path>>(&self, path: P) -> bool {
        checked_path(path.as_ref())
            .map(|path| is_under_any_root(&path, &self.readable_roots))
            .unwrap_or(false)
    }

    /// Check write scope, resolving existing ancestors of prospective new files.
    pub fn allows_write<P: AsRef<Path>>(&self, path: P) -> bool {
        checked_path(path.as_ref())
            .map(|path| is_under_any_root(&path, &self.writable_roots))
            .unwrap_or(false)
    }

    /// Match the supplied identifier exactly. No PATH lookup is performed.
    pub fn allows_exec(&self, binary: &str) -> bool {
        self.exec_binaries.contains(binary)
    }

    /// Policy for direct network requests.
    pub fn network(&self) -> NetworkPolicy {
        self.network
    }

    /// Absolute roots under which reads are allowed.
    pub fn readable_roots(&self) -> &BTreeSet<PathBuf> {
        &self.readable_roots
    }

    /// Absolute roots under which writes are allowed.
    pub fn writable_roots(&self) -> &BTreeSet<PathBuf> {
        &self.writable_roots
    }

    /// Executable identifiers granted by this scope.
    pub fn exec_binaries(&self) -> &BTreeSet<String> {
        &self.exec_binaries
    }

    /// Return `true` when every permission in `self` is contained within `parent`.
    ///
    /// Returns `false` if any root in `self` or `parent` is relative, contains
    /// `.` or `..` components, or fails canonicalization (for example, a
    /// `PermissionSet` deserialized from untrusted input).
    pub fn is_subset_of(&self, parent: &PermissionSet) -> bool {
        let Ok(child_read) = checked_paths(&self.readable_roots) else {
            return false;
        };
        let Ok(parent_read) = checked_paths(&parent.readable_roots) else {
            return false;
        };
        let Ok(child_write) = checked_paths(&self.writable_roots) else {
            return false;
        };
        let Ok(parent_write) = checked_paths(&parent.writable_roots) else {
            return false;
        };

        child_read
            .iter()
            .all(|p| is_under_any_root(p, &parent_read))
            && child_write
                .iter()
                .all(|p| is_under_any_root(p, &parent_write))
            && self.exec_binaries.is_subset(&parent.exec_binaries)
            && network_is_narrower(parent.network, self.network)
    }

    pub(crate) fn from_codec(
        readable_roots: BTreeSet<PathBuf>,
        writable_roots: BTreeSet<PathBuf>,
        exec_binaries: BTreeSet<String>,
        network: NetworkPolicy,
    ) -> Self {
        Self {
            readable_roots,
            writable_roots,
            exec_binaries,
            network,
        }
    }

    pub(crate) fn readable_roots_iter(&self) -> impl Iterator<Item = &PathBuf> {
        self.readable_roots.iter()
    }

    pub(crate) fn writable_roots_iter(&self) -> impl Iterator<Item = &PathBuf> {
        self.writable_roots.iter()
    }

    pub(crate) fn exec_binaries_iter(&self) -> impl Iterator<Item = &str> {
        self.exec_binaries.iter().map(|s| s.as_str())
    }
}

impl RootCapability {
    /// Validate an operator-supplied manifest and mint a fresh task root.
    /// Use a trusted clock for this and all subsequent checks.
    pub fn mint(manifest: &TaskManifest, now: DateTime<Utc>) -> Result<Self, CapabilityError> {
        let permissions = PermissionSet::from_manifest(manifest)?;
        let expires_at = checked_expires_at(now, manifest.ttl_seconds)?;

        let keypair = KeyPair::new();
        let root_public_key = keypair.public().to_bytes().to_vec();
        let token =
            biscuit_codec::build_root_token(manifest.task_id, &permissions, expires_at, &keypair)?;

        Ok(Self {
            task_id: manifest.task_id,
            permissions,
            expires_at,
            token,
            root_public_key,
        })
    }

    /// The scope of this grant. Use authorization to also check expiry and binding.
    pub fn permissions(&self) -> &PermissionSet {
        &self.permissions
    }

    /// Raw bearer material. Never log or pass this to an untrusted caller.
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// Public verification key for the originating task.
    pub fn root_public_key(&self) -> &[u8] {
        &self.root_public_key
    }

    /// Delegate a subset of the current scope. The child must expire no later
    /// than its parent. An existing binding is inherited and cannot be changed.
    pub fn attenuate(
        &self,
        request: AttenuationRequest,
        now: DateTime<Utc>,
    ) -> Result<ChildCapability, CapabilityError> {
        let (permissions, expires_at) =
            validate_attenuation(&self.permissions, self.expires_at, &request, now)?;

        let root_public_key = parse_public_key(&self.root_public_key)?;
        let token = biscuit_codec::append_block(
            &self.token,
            root_public_key,
            1,
            &permissions,
            expires_at,
            request.request_binding.as_ref(),
        )?;

        Ok(ChildCapability {
            task_id: self.task_id,
            caveats: vec![Caveat {
                permissions: permissions.clone(),
                expires_at,
                request_binding: request.request_binding,
            }],
            permissions,
            expires_at,
            token,
            root_public_key: self.root_public_key.clone(),
        })
    }
}

impl ChildCapability {
    /// Delegate a subset of the current scope. The child must expire no later
    /// than its parent. An existing binding is inherited and cannot be changed.
    pub fn attenuate(
        &self,
        request: AttenuationRequest,
        now: DateTime<Utc>,
    ) -> Result<Self, CapabilityError> {
        let (permissions, expires_at) =
            validate_attenuation(&self.permissions, self.expires_at, &request, now)?;

        let mut request = request;
        if let Some(bound) = self.request_binding() {
            if request.request_binding.as_ref().is_some_and(|b| b != bound) {
                return Err(CapabilityError::BindingChanged);
            }
            request.request_binding = Some(bound.clone());
        }
        let next_block_id = (self.caveats.len() as i64) + 1;
        let root_public_key = parse_public_key(&self.root_public_key)?;
        let token = biscuit_codec::append_block(
            &self.token,
            root_public_key,
            next_block_id,
            &permissions,
            expires_at,
            request.request_binding.as_ref(),
        )?;

        let mut caveats = self.caveats.clone();
        caveats.push(Caveat {
            permissions: permissions.clone(),
            expires_at,
            request_binding: request.request_binding,
        });

        Ok(Self {
            task_id: self.task_id,
            permissions,
            expires_at,
            caveats,
            token,
            root_public_key: self.root_public_key.clone(),
        })
    }

    /// The scope of this grant. Use authorization to also check expiry and binding.
    pub fn permissions(&self) -> &PermissionSet {
        &self.permissions
    }

    /// The exclusive UTC deadline for this grant.
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Optional constraint on the operation and host nonce.
    pub fn request_binding(&self) -> Option<&RequestBinding> {
        self.caveats
            .iter()
            .rev()
            .find_map(|caveat| caveat.request_binding.as_ref())
    }

    /// Raw bearer material. Never log or pass this to an untrusted caller.
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// Public verification key for the originating task.
    pub fn root_public_key(&self) -> &[u8] {
        &self.root_public_key
    }

    /// Check the token signature only. Use [Self::authorize] for policy decisions.
    pub fn verify_signature(&self) -> Result<(), CapabilityError> {
        let public_key = parse_public_key(&self.root_public_key)?;
        biscuit_codec::verify_signature(&self.token, public_key)?;
        Ok(())
    }

    /// Verify the biscuit signature chain and recover the authoritative
    /// capability state **from the signed token**, not from the plaintext
    /// struct fields.
    ///
    /// This verifies against the root public key carried on this in-process
    /// capability. When verifying a capability across a trust boundary, prefer
    /// [`Self::verify_and_decode_with_key`] with a host-trusted root public key.
    pub fn verify_and_decode(&self) -> Result<VerifiedState, CapabilityError> {
        self.verify_and_decode_with_key(&self.root_public_key)
    }

    /// Verify the biscuit signature chain using an explicit host-trusted root
    /// public key and recover the authoritative capability state from the signed
    /// token.
    ///
    /// Rejects any capability whose token was signed under a different root key,
    /// whose appended blocks attempt to widen authority, or whose in-memory
    /// fields disagree with the signed token. See [`VerifiedState`].
    pub fn verify_and_decode_with_key(
        &self,
        trusted_root_public_key: &[u8],
    ) -> Result<VerifiedState, CapabilityError> {
        if self.root_public_key.as_slice() != trusted_root_public_key {
            return Err(CapabilityError::Biscuit(
                "capability root public key does not match trusted host key".to_string(),
            ));
        }
        let public_key = parse_public_key(trusted_root_public_key)?;
        let decoded = biscuit_codec::decode_state(&self.token, public_key)?;

        // Defense in depth: the plaintext mirror must not diverge from the
        // signed token. Honestly-constructed capabilities build both from the
        // same `permissions` object, so this only ever fires on tampering.
        if decoded.task_id != self.task_id
            || decoded.block_id != self.caveats.len() as i64
            || decoded.permissions != self.permissions
            || decoded.expires_at != self.expires_at
            || decoded.request_binding.as_ref() != self.request_binding()
        {
            return Err(CapabilityError::TokenStateMismatch);
        }

        Ok(VerifiedState {
            task_id: decoded.task_id,
            permissions: decoded.permissions,
            expires_at: decoded.expires_at,
            request_binding: decoded.request_binding,
        })
    }
}

fn parse_public_key(bytes: &[u8]) -> Result<biscuit_auth::PublicKey, CapabilityError> {
    biscuit_auth::PublicKey::from_bytes(bytes)
        .map_err(|e| CapabilityError::Biscuit(format!("invalid root public key: {e}")))
}

/// Compute a binding digest. Prefer [crate::request_binding_for] for built-in operations.
pub fn hash_tool_arguments(tool_name: &str, canonical_arguments: &[u8], nonce: Uuid) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tool_name.as_bytes());
    hasher.update(&[0]);
    hasher.update(canonical_arguments);
    hasher.update(&[0]);
    hasher.update(nonce.as_bytes());
    *hasher.finalize().as_bytes()
}

fn validate_attenuation(
    parent: &PermissionSet,
    parent_expires_at: DateTime<Utc>,
    request: &AttenuationRequest,
    now: DateTime<Utc>,
) -> Result<(PermissionSet, DateTime<Utc>), CapabilityError> {
    // Resolve each requested root once and sign exactly the paths we checked.
    let narrow = |paths: &BTreeSet<PathBuf>, allowed: &BTreeSet<PathBuf>| {
        let resolved = checked_paths(paths).ok()?;
        resolved
            .iter()
            .all(|p| is_under_any_root(p, allowed))
            .then_some(resolved)
    };
    let readable_roots = narrow(&request.readable_roots, &parent.readable_roots)
        .ok_or(CapabilityError::ReadScopeWidened)?;
    let writable_roots = narrow(&request.writable_roots, &parent.writable_roots)
        .ok_or(CapabilityError::WriteScopeWidened)?;
    if !request.exec_binaries.is_subset(&parent.exec_binaries) {
        return Err(CapabilityError::ExecScopeWidened);
    }
    if !network_is_narrower(parent.network, request.network) {
        return Err(CapabilityError::NetworkScopeWidened);
    }
    if request.ttl_seconds == 0 {
        return Err(CapabilityError::EmptyTtl);
    }
    let expires_at = checked_expires_at(now, request.ttl_seconds)?;
    if expires_at > parent_expires_at {
        return Err(CapabilityError::TtlWidened);
    }
    Ok((
        PermissionSet {
            readable_roots,
            writable_roots,
            exec_binaries: request.exec_binaries.clone(),
            network: request.network,
        },
        expires_at,
    ))
}

fn checked_expires_at(
    now: DateTime<Utc>,
    ttl_seconds: u64,
) -> Result<DateTime<Utc>, CapabilityError> {
    let ttl_seconds = i64::try_from(ttl_seconds).map_err(|_| CapabilityError::TtlOverflow)?;
    now.checked_add_signed(Duration::try_seconds(ttl_seconds).ok_or(CapabilityError::TtlOverflow)?)
        .ok_or(CapabilityError::TtlOverflow)
}

fn checked_paths<I, P>(paths: I) -> Result<BTreeSet<PathBuf>, CapabilityError>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    paths
        .into_iter()
        .map(|path| checked_path(path.as_ref()))
        .collect()
}

pub(crate) fn checked_path(path: &Path) -> Result<PathBuf, CapabilityError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(CapabilityError::UnsafePath(path.to_path_buf()));
    }

    resolve_existing_ancestor(path)
        .filter(|p| p.to_str().is_some())
        .ok_or_else(|| CapabilityError::UnsafePath(path.to_path_buf()))
}

fn resolve_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cursor = path;
    let mut suffix = Vec::<OsString>::new();
    loop {
        match cursor.symlink_metadata() {
            Ok(_) => {
                // A dangling link or a resolution failure cannot be authorized.
                let mut resolved = cursor.canonicalize().ok()?;
                for part in suffix.iter().rev() {
                    resolved.push(part);
                }
                return Some(resolved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                suffix.push(cursor.file_name()?.to_owned());
                cursor = cursor.parent()?;
            }
            Err(_) => return None,
        }
    }
}

pub(crate) fn is_under_any_root(path: &Path, roots: &BTreeSet<PathBuf>) -> bool {
    path.ancestors().any(|ancestor| roots.contains(ancestor))
}

pub(crate) fn network_is_narrower(parent: NetworkPolicy, requested: NetworkPolicy) -> bool {
    match (parent, requested) {
        (NetworkPolicy::DenyAll, NetworkPolicy::DenyAll) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ExecPolicy, FilesystemPolicy};
    use chrono::TimeZone;
    use proptest::prelude::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn root_manifest() -> TaskManifest {
        TaskManifest {
            task_id: Uuid::nil(),
            repo_root: PathBuf::from("/repo"),
            ttl_seconds: 60,
            filesystem: FilesystemPolicy {
                readable_roots: vec![PathBuf::from("/repo")],
                writable_roots: vec![PathBuf::from("/repo/src")],
            },
            exec: ExecPolicy {
                allowed_binaries: vec!["python".to_string(), "pytest".to_string()],
            },
            network: NetworkPolicy::DenyAll,
        }
    }

    fn attenuation_request(
        readable_roots: &[&str],
        writable_roots: &[&str],
        exec_binaries: &[&str],
        ttl_seconds: u64,
    ) -> AttenuationRequest {
        AttenuationRequest {
            readable_roots: readable_roots.iter().map(PathBuf::from).collect(),
            writable_roots: writable_roots.iter().map(PathBuf::from).collect(),
            exec_binaries: exec_binaries
                .iter()
                .map(|binary| binary.to_string())
                .collect(),
            network: NetworkPolicy::DenyAll,
            ttl_seconds,
            request_binding: None,
        }
    }

    #[test]
    fn mint_validates_manifest() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let mut manifest = root_manifest();
        manifest.ttl_seconds = 0;

        assert!(matches!(
            RootCapability::mint(&manifest, now),
            Err(CapabilityError::InvalidManifest(ManifestError::EmptyTtl))
        ));
    }

    #[test]
    fn rejects_paths_with_parent_components() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();

        assert!(!root.permissions().allows_read("/repo/../secret"));
        assert_eq!(
            root.attenuate(attenuation_request(&["/repo/../secret"], &[], &[], 1), now)
                .unwrap_err(),
            CapabilityError::ReadScopeWidened
        );
    }

    #[test]
    fn accepts_trailing_slash_root_variants() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();

        assert!(root
            .attenuate(attenuation_request(&["/repo/"], &[], &[], 1), now)
            .is_ok());
    }

    #[test]
    fn rejects_write_scope_widening() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();

        assert_eq!(
            root.attenuate(attenuation_request(&[], &["/repo"], &[], 1), now)
                .unwrap_err(),
            CapabilityError::WriteScopeWidened
        );
    }

    #[test]
    fn accepts_write_scope_narrowing() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();

        assert!(root
            .attenuate(attenuation_request(&[], &["/repo/src/module"], &[], 1), now)
            .is_ok());
    }

    #[test]
    fn rejects_exec_scope_widening() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();

        assert_eq!(
            root.attenuate(attenuation_request(&[], &[], &["curl"], 1), now)
                .unwrap_err(),
            CapabilityError::ExecScopeWidened
        );
    }

    #[test]
    fn rejects_ttl_widening_and_overflow() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();

        assert_eq!(
            root.attenuate(attenuation_request(&[], &[], &[], 61), now)
                .unwrap_err(),
            CapabilityError::TtlWidened
        );
        assert_eq!(
            root.attenuate(attenuation_request(&[], &[], &[], u64::MAX), now)
                .unwrap_err(),
            CapabilityError::TtlOverflow
        );
    }

    #[test]
    fn chained_child_attenuation_remains_monotonic() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();
        let child = root
            .attenuate(attenuation_request(&["/repo/pkg"], &[], &[], 30), now)
            .unwrap();

        assert!(child
            .attenuate(attenuation_request(&["/repo/pkg/src"], &[], &[], 10), now)
            .is_ok());
        assert_eq!(
            child
                .attenuate(attenuation_request(&["/repo"], &[], &[], 10), now)
                .unwrap_err(),
            CapabilityError::ReadScopeWidened
        );
    }

    #[test]
    fn hash_tool_arguments_is_deterministic_and_nonce_bound() {
        let nonce = Uuid::nil();
        let first = hash_tool_arguments("fs_read", br#"{"path":"/repo/src/lib.rs"}"#, nonce);
        let second = hash_tool_arguments("fs_read", br#"{"path":"/repo/src/lib.rs"}"#, nonce);
        let different_nonce =
            hash_tool_arguments("fs_read", br#"{"path":"/repo/src/lib.rs"}"#, Uuid::new_v4());

        assert_eq!(first, second);
        assert_ne!(first, different_nonce);
    }

    #[test]
    fn rejects_symlink_escape_under_allowed_root() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let outside = temp.path().join("outside");
        let link = repo.join("link");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, &link).unwrap();

        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let manifest = TaskManifest {
            task_id: Uuid::nil(),
            repo_root: repo.clone(),
            ttl_seconds: 60,
            filesystem: FilesystemPolicy {
                readable_roots: vec![repo.clone()],
                writable_roots: vec![repo],
            },
            exec: ExecPolicy {
                allowed_binaries: vec![],
            },
            network: NetworkPolicy::DenyAll,
        };
        let root = RootCapability::mint(&manifest, now).unwrap();

        assert!(!root.permissions().allows_read(link.join("secret.txt")));
        assert!(!root.permissions().allows_write(link.join("secret.txt")));
    }

    #[test]
    fn root_token_decodes_to_minted_state() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let manifest = root_manifest();
        let root = RootCapability::mint(&manifest, now).unwrap();

        let public_key = parse_public_key(root.root_public_key()).unwrap();
        let decoded = biscuit_codec::decode_state(root.token(), public_key).unwrap();

        assert_eq!(decoded.task_id, manifest.task_id);
        assert_eq!(decoded.block_id, 0);
        assert_eq!(&decoded.permissions, root.permissions());
        assert_eq!(decoded.expires_at, now + Duration::seconds(60));
        assert!(decoded.request_binding.is_none());
    }

    #[test]
    fn attenuated_token_decodes_to_latest_block_state() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();
        let nonce = Uuid::nil();
        let argument_hash = hash_tool_arguments("fs_read", b"args", nonce);
        let request = AttenuationRequest {
            readable_roots: ["/repo/pkg".into()].into_iter().collect(),
            writable_roots: BTreeSet::new(),
            exec_binaries: ["python".to_string()].into_iter().collect(),
            network: NetworkPolicy::DenyAll,
            ttl_seconds: 30,
            request_binding: Some(RequestBinding {
                tool_name: "fs_read".to_string(),
                argument_hash,
                nonce,
            }),
        };
        let child = root.attenuate(request, now).unwrap();

        let public_key = parse_public_key(child.root_public_key()).unwrap();
        let decoded = biscuit_codec::decode_state(child.token(), public_key).unwrap();

        assert_eq!(decoded.block_id, 1);
        assert_eq!(&decoded.permissions, child.permissions());
        assert_eq!(decoded.expires_at, now + Duration::seconds(30));
        let binding = decoded.request_binding.expect("binding present");
        assert_eq!(binding.tool_name, "fs_read");
        assert_eq!(binding.argument_hash, argument_hash);
        assert_eq!(binding.nonce, nonce);
    }

    #[test]
    fn token_rejects_wrong_root_public_key() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();
        let other_keypair = biscuit_auth::KeyPair::new();

        assert!(biscuit_codec::verify_signature(root.token(), other_keypair.public()).is_err());
    }

    #[test]
    fn appended_widening_biscuit_block_is_rejected() {
        use biscuit_auth::builder::{fact, int, string, BlockBuilder};
        use biscuit_auth::Biscuit;

        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();
        let child = root
            .attenuate(attenuation_request(&["/repo/pkg"], &[], &[], 30), now)
            .unwrap();

        let public_key = parse_public_key(child.root_public_key()).unwrap();
        let biscuit = Biscuit::from(child.token(), public_key).unwrap();

        // Adversarial holder appends block 2 claiming /, bash, and expiry 2099.
        let mut widened = BlockBuilder::new();
        widened
            .add_fact(fact(
                "expires_at",
                &[int(2), string("2099-01-01T00:00:00Z")],
            ))
            .unwrap();
        widened
            .add_fact(fact("read_root", &[int(2), string("/")]))
            .unwrap();
        widened
            .add_fact(fact("write_root", &[int(2), string("/")]))
            .unwrap();
        widened
            .add_fact(fact("exec_binary", &[int(2), string("bash")]))
            .unwrap();
        widened
            .add_fact(fact("network", &[int(2), string("deny_all")]))
            .unwrap();
        let tampered_bytes = biscuit.append(widened).unwrap().to_vec().unwrap();

        // Signature chain is cryptographically valid (Biscuit allows anyone to append),
        // but decode_state MUST reject the widened block via earlier blocks' checks.
        assert!(biscuit_codec::verify_signature(&tampered_bytes, public_key).is_ok());
        assert!(biscuit_codec::decode_state(&tampered_bytes, public_key).is_err());
    }

    #[test]
    fn appended_block_widening_back_to_root_or_dropping_binding_is_rejected() {
        use biscuit_auth::builder::{fact, int, string, BlockBuilder};
        use biscuit_auth::Biscuit;

        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();
        let nonce = Uuid::new_v4();
        let mut req = attenuation_request(&["/repo/pkg"], &[], &[], 30);
        req.request_binding = Some(RequestBinding {
            tool_name: "fs_read".into(),
            argument_hash: hash_tool_arguments("fs_read", b"a", nonce),
            nonce,
        });
        let child = root.attenuate(req, now).unwrap();
        let public_key = parse_public_key(child.root_public_key()).unwrap();
        let biscuit = Biscuit::from(child.token(), public_key).unwrap();

        // Case 1: try to widen read scope from /repo/pkg back to /repo (valid in root,
        // wider than child 1) while keeping valid expiry.
        let mut widen_to_root = BlockBuilder::new();
        widen_to_root
            .add_fact(fact(
                "expires_at",
                &[int(2), string(&(now + Duration::seconds(20)).to_rfc3339())],
            ))
            .unwrap();
        widen_to_root
            .add_fact(fact("read_root", &[int(2), string("/repo")]))
            .unwrap();
        widen_to_root
            .add_fact(fact("network", &[int(2), string("deny_all")]))
            .unwrap();
        let bytes = biscuit.append(widen_to_root).unwrap().to_vec().unwrap();
        assert!(biscuit_codec::decode_state(&bytes, public_key).is_err());

        // Case 2: keep narrow /repo/pkg and valid expiry, but drop the binding.
        let mut drop_binding = BlockBuilder::new();
        drop_binding
            .add_fact(fact(
                "expires_at",
                &[int(2), string(&(now + Duration::seconds(20)).to_rfc3339())],
            ))
            .unwrap();
        drop_binding
            .add_fact(fact("read_root", &[int(2), string("/repo/pkg")]))
            .unwrap();
        drop_binding
            .add_fact(fact("network", &[int(2), string("deny_all")]))
            .unwrap();
        let bytes = biscuit.append(drop_binding).unwrap().to_vec().unwrap();
        assert!(biscuit_codec::decode_state(&bytes, public_key).is_err());
    }

    #[test]
    fn special_characters_in_paths_and_binaries_roundtrip_without_datalog_errors() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let tricky_path = PathBuf::from("/repo/dir\"with\nnewline\\slash");
        let tricky_bin = "tool\"with\nnewline".to_string();
        let manifest = TaskManifest {
            task_id: Uuid::new_v4(),
            repo_root: tricky_path.clone(),
            ttl_seconds: 60,
            filesystem: FilesystemPolicy {
                readable_roots: vec![tricky_path.clone()],
                writable_roots: vec![tricky_path.clone()],
            },
            exec: ExecPolicy {
                allowed_binaries: vec![tricky_bin.clone()],
            },
            network: NetworkPolicy::DenyAll,
        };
        let root = RootCapability::mint(&manifest, now).unwrap();
        let child = root
            .attenuate(
                AttenuationRequest {
                    readable_roots: BTreeSet::from([tricky_path.clone()]),
                    writable_roots: BTreeSet::from([tricky_path.clone()]),
                    exec_binaries: BTreeSet::from([tricky_bin.clone()]),
                    network: NetworkPolicy::DenyAll,
                    ttl_seconds: 30,
                    request_binding: None,
                },
                now,
            )
            .unwrap();

        let verified = child.verify_and_decode().unwrap();
        assert!(verified.permissions().allows_read(&tricky_path));
        assert!(verified.permissions().allows_exec(&tricky_bin));
    }

    #[test]
    fn verify_and_decode_with_key_rejects_mismatched_host_key() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();
        let attacker_root = RootCapability::mint(&root_manifest(), now).unwrap();
        let attacker_child = attacker_root
            .attenuate(attenuation_request(&["/repo/pkg"], &[], &[], 30), now)
            .unwrap();

        assert!(attacker_child
            .verify_and_decode_with_key(root.root_public_key())
            .is_err());
        assert!(attacker_child
            .verify_and_decode_with_key(attacker_root.root_public_key())
            .is_ok());
    }

    #[test]
    fn permission_set_is_subset_of_checks_all_dimensions() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();
        let narrow = root
            .attenuate(
                attenuation_request(&["/repo/pkg"], &["/repo/src/mod"], &["python"], 30),
                now,
            )
            .unwrap();

        assert!(narrow.permissions().is_subset_of(root.permissions()));
        assert!(root.permissions().is_subset_of(root.permissions()));
        assert!(!root.permissions().is_subset_of(narrow.permissions()));
    }

    #[test]
    fn is_subset_of_rejects_deserialized_non_canonical_paths() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();

        let crafted: PermissionSet = serde_json::from_str(
            r#"{"readable_roots":["/repo/../etc"],"writable_roots":[],"exec_binaries":[],"network":"DenyAll"}"#,
        )
        .unwrap();
        assert!(!crafted.is_subset_of(root.permissions()));
        assert!(!root.permissions().is_subset_of(&crafted));
    }

    #[test]
    fn appended_block_poisoning_earlier_block_id_is_rejected() {
        use biscuit_auth::builder::{fact, int, string, BlockBuilder};
        use biscuit_auth::Biscuit;

        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let root = RootCapability::mint(&root_manifest(), now).unwrap();
        let child = root
            .attenuate(attenuation_request(&["/repo/pkg"], &[], &[], 30), now)
            .unwrap();

        let public_key = parse_public_key(child.root_public_key()).unwrap();
        let biscuit = Biscuit::from(child.token(), public_key).unwrap();

        // Attacker appends block 2 that tries to poison block 1 with `/` so
        // block 2's own `/` would appear to narrow block 1.
        let mut poison = BlockBuilder::new();
        poison
            .add_fact(fact("read_root", &[int(1), string("/")]))
            .unwrap();
        poison
            .add_fact(fact(
                "expires_at",
                &[int(2), string(&(now + Duration::seconds(20)).to_rfc3339())],
            ))
            .unwrap();
        poison
            .add_fact(fact("read_root", &[int(2), string("/")]))
            .unwrap();
        poison
            .add_fact(fact("network", &[int(2), string("deny_all")]))
            .unwrap();
        let tampered_bytes = biscuit.append(poison).unwrap().to_vec().unwrap();

        assert!(biscuit_codec::verify_signature(&tampered_bytes, public_key).is_ok());
        assert!(biscuit_codec::decode_state(&tampered_bytes, public_key).is_err());
    }

    #[test]
    fn many_roots_verify_quickly_with_compact_token() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let mut roots: Vec<PathBuf> = (0..200)
            .map(|i| PathBuf::from(format!("/repo/pkg_{i:03}")))
            .collect();
        roots.insert(0, PathBuf::from("/repo"));

        let manifest = TaskManifest {
            task_id: Uuid::nil(),
            repo_root: PathBuf::from("/repo"),
            ttl_seconds: 60,
            filesystem: FilesystemPolicy {
                readable_roots: roots.clone(),
                writable_roots: vec![],
            },
            exec: ExecPolicy {
                allowed_binaries: vec!["python".to_string()],
            },
            network: NetworkPolicy::DenyAll,
        };
        let root = RootCapability::mint(&manifest, now).unwrap();
        let child_roots: BTreeSet<PathBuf> = roots.into_iter().skip(1).collect();
        let child = root
            .attenuate(
                AttenuationRequest {
                    readable_roots: child_roots,
                    writable_roots: BTreeSet::new(),
                    exec_binaries: BTreeSet::from(["python".to_string()]),
                    network: NetworkPolicy::DenyAll,
                    ttl_seconds: 30,
                    request_binding: None,
                },
                now,
            )
            .unwrap();

        // Compact token (no per-root Datalog check duplication).
        assert!(
            child.token().len() < 20_000,
            "token too large: {} bytes",
            child.token().len()
        );

        let start = std::time::Instant::now();
        let verified = child
            .verify_and_decode_with_key(root.root_public_key())
            .unwrap();
        let elapsed = start.elapsed();

        assert_eq!(verified.permissions().readable_roots().len(), 200);
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "verification too slow at N=200: {elapsed:?}"
        );
    }

    proptest! {
        #[test]
        fn attenuation_rejects_read_scope_widening(path_suffix in "[a-z]{1,12}") {
            let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
            let root = RootCapability::mint(&root_manifest(), now).unwrap();
            let mut readable_roots = BTreeSet::new();
            readable_roots.insert(PathBuf::from(format!("/outside/{path_suffix}")));

            let request = AttenuationRequest {
                readable_roots,
                writable_roots: BTreeSet::new(),
                exec_binaries: BTreeSet::new(),
                network: NetworkPolicy::DenyAll,
                ttl_seconds: 1,
                request_binding: None,
            };

            prop_assert_eq!(
                root.attenuate(request, now).unwrap_err(),
                CapabilityError::ReadScopeWidened
            );
        }

        #[test]
        fn attenuation_accepts_read_scope_narrowing(path_suffix in "[a-z]{1,12}") {
            let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
            let root = RootCapability::mint(&root_manifest(), now).unwrap();
            let mut readable_roots = BTreeSet::new();
            readable_roots.insert(PathBuf::from(format!("/repo/{path_suffix}")));

            let request = AttenuationRequest {
                readable_roots,
                writable_roots: BTreeSet::new(),
                exec_binaries: BTreeSet::new(),
                network: NetworkPolicy::DenyAll,
                ttl_seconds: 1,
                request_binding: None,
            };

            prop_assert!(root.attenuate(request, now).is_ok());
        }
    }
}
