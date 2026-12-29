#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

/// Build and verify hash-linked records of policy events.
pub mod audit;
/// Mint a task root and delegate a narrower set of permissions.
pub mod capability;
/// Define a task's authority in trusted host code.
pub mod manifest;
/// Evaluate a request against a permission set.
pub mod pdp;
/// Verify delegated authority before evaluating policy.
pub mod pep;

pub use capability::{
    AttenuationRequest, CapabilityError, ChildCapability, PermissionSet, RequestBinding,
    RootCapability,
};
pub use chrono::{DateTime, Utc};
pub use manifest::{ExecPolicy, FilesystemPolicy, NetworkPolicy, TaskManifest};
pub use pdp::{Decision, ToolRequest};
pub use pep::VerificationError;
pub use uuid::Uuid;

/// Bind the policy fields in a request to a host-generated nonce. Store
/// the result in [AttenuationRequest::request_binding]. A nonce is not a replay cache.
pub fn request_binding_for(
    request: &ToolRequest,
    nonce: Uuid,
) -> Result<RequestBinding, serde_json::Error> {
    let tool_name = tool_name(request).to_string();
    let canonical_arguments = serde_json::to_vec(request)?;
    let argument_hash = capability::hash_tool_arguments(&tool_name, &canonical_arguments, nonce);

    Ok(RequestBinding {
        tool_name,
        argument_hash,
        nonce,
    })
}

fn tool_name(request: &ToolRequest) -> &'static str {
    match request {
        ToolRequest::Read { .. } => "fs_read",
        ToolRequest::Write { .. } => "fs_write",
        ToolRequest::Exec { .. } => "exec",
        ToolRequest::Network => "network",
    }
}

impl ChildCapability {
    /// Verify the signed scope, expiry and optional request binding, then check
    /// policy without executing the tool. Supply a trusted clock and the same
    /// nonce used at delegation. For an unbound child, pass `None`.
    ///
    /// This convenience method verifies against the root public key carried on
    /// `self` and is only safe when the caller exclusively holds capabilities
    /// minted in-process from its own trusted root. Prefer
    /// [`Self::authorize_with_key`] with the host-retained root public key at
    /// dispatch boundaries.
    ///
    /// Dispatch only on `Ok(Decision::Allow)`. A verification error or a policy
    /// denial must stop the call. The caller owns replay prevention.
    pub fn authorize(
        &self,
        request: &ToolRequest,
        now: DateTime<Utc>,
        nonce: Option<Uuid>,
    ) -> Result<Decision, VerificationError> {
        self.authorize_with_key(self.root_public_key(), request, now, nonce)
    }

    /// Verify using an explicit host-trusted root public key, clock, and
    /// optional nonce, then evaluate policy without executing the tool.
    ///
    /// Prefer this over [`Self::authorize`] at dispatch boundaries so a
    /// self-minted capability signed under a different key is rejected.
    pub fn authorize_with_key(
        &self,
        trusted_root_public_key: &[u8],
        request: &ToolRequest,
        now: DateTime<Utc>,
        nonce: Option<Uuid>,
    ) -> Result<Decision, VerificationError> {
        let actual = nonce
            .map(|n| request_binding_for(request, n))
            .transpose()
            .map_err(|_| VerificationError::RequestBindingMismatch)?;
        let verified = pep::verify_with_key(self, trusted_root_public_key, now, actual.as_ref())?;
        Ok(pdp::decide(verified.permissions(), request))
    }
}

// The old wire-format demonstration runs only in tests. The public API
// deliberately offers no deserialization path for a capability.
#[cfg(test)]
mod serde_boundary;
