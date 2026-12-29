use biscuit_auth::builder::{self, fact, int, string, BlockBuilder, Check, CheckKind, Term};
use biscuit_auth::{Authorizer, AuthorizerLimits, Biscuit, KeyPair, PublicKey};
use chrono::{DateTime, Utc};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

use super::{checked_path, NetworkPolicy, PermissionSet, RequestBinding};

#[derive(Debug, thiserror::Error)]
pub(crate) enum CodecError {
    #[error("biscuit error: {0}")]
    Biscuit(String),
    #[error("biscuit token is missing required fact: {0}")]
    MissingFact(&'static str),
    #[error("biscuit fact has unparseable value: {0}")]
    InvalidValue(&'static str),
    #[error("biscuit token block widens authority or violates monotonic attenuation")]
    AttenuationViolated,
}

impl From<biscuit_auth::error::Token> for CodecError {
    fn from(value: biscuit_auth::error::Token) -> Self {
        CodecError::Biscuit(value.to_string())
    }
}

pub(crate) fn build_root_token(
    task_id: Uuid,
    permissions: &PermissionSet,
    expires_at: DateTime<Utc>,
    keypair: &KeyPair,
) -> Result<Vec<u8>, CodecError> {
    let mut builder = Biscuit::builder();
    builder.add_fact(fact("task_id", &[string(&task_id.to_string())]))?;
    let mut block = BlockBuilder::new();
    populate_block(&mut block, 0, permissions, expires_at, None)?;
    builder.merge(block);
    let biscuit = builder.build(keypair)?;
    Ok(biscuit.to_vec()?)
}

pub(crate) fn append_block(
    token_bytes: &[u8],
    root_public_key: PublicKey,
    block_id: i64,
    permissions: &PermissionSet,
    expires_at: DateTime<Utc>,
    binding: Option<&RequestBinding>,
) -> Result<Vec<u8>, CodecError> {
    let biscuit = Biscuit::from(token_bytes, root_public_key)?;
    let mut block = BlockBuilder::new();
    populate_block(&mut block, block_id, permissions, expires_at, binding)?;
    let appended = biscuit.append(block)?;
    Ok(appended.to_vec()?)
}

pub(crate) fn verify_signature(
    token_bytes: &[u8],
    root_public_key: PublicKey,
) -> Result<(), CodecError> {
    Biscuit::from(token_bytes, root_public_key)?;
    Ok(())
}

#[derive(Debug)]
pub(crate) struct DecodedState {
    pub task_id: Uuid,
    pub permissions: PermissionSet,
    pub expires_at: DateTime<Utc>,
    pub request_binding: Option<RequestBinding>,
    pub block_id: i64,
}

pub(crate) fn decode_state(
    token_bytes: &[u8],
    root_public_key: PublicKey,
) -> Result<DecodedState, CodecError> {
    let biscuit = Biscuit::from(token_bytes, root_public_key)?;
    let block_count = biscuit.block_count();
    let expected_block_id = i64::try_from(block_count.saturating_sub(1))
        .map_err(|_| CodecError::InvalidValue("block_id"))?;

    let mut authorizer = new_authorizer(&biscuit)?;

    // `query` (not `query_all`) trusts ONLY authority block 0, so an appended
    // block cannot spoof the task identifier.
    let task_id_rows: Vec<(String,)> = authorizer.query("data($id) <- task_id($id)")?;
    if task_id_rows.len() != 1 {
        return Err(CodecError::MissingFact("task_id"));
    }
    let task_id =
        Uuid::parse_str(&task_id_rows[0].0).map_err(|_| CodecError::InvalidValue("task_id"))?;

    let expires_rows: Vec<(i64, String)> =
        authorizer.query_all("data($id, $val) <- expires_at($id, $val)")?;
    if expires_rows
        .iter()
        .any(|(id, _)| *id < 0 || *id > expected_block_id)
    {
        return Err(CodecError::AttenuationViolated);
    }
    let latest_expires: Vec<String> = expires_rows
        .into_iter()
        .filter(|(id, _)| *id == expected_block_id)
        .map(|(_, v)| v)
        .collect();
    if latest_expires.len() != 1 {
        return Err(CodecError::MissingFact("expires_at"));
    }
    let expires_at = DateTime::parse_from_rfc3339(&latest_expires[0])
        .map_err(|_| CodecError::InvalidValue("expires_at"))?
        .with_timezone(&Utc);

    let read_rows: Vec<(i64, String)> =
        authorizer.query_all("data($id, $val) <- read_root($id, $val)")?;
    let mut readable_roots = BTreeSet::new();
    for (_, raw) in read_rows
        .into_iter()
        .filter(|(id, _)| *id == expected_block_id)
    {
        let p = PathBuf::from(&raw);
        checked_path(&p).map_err(|_| CodecError::InvalidValue("read_root"))?;
        readable_roots.insert(p);
    }

    let write_rows: Vec<(i64, String)> =
        authorizer.query_all("data($id, $val) <- write_root($id, $val)")?;
    let mut writable_roots = BTreeSet::new();
    for (_, raw) in write_rows
        .into_iter()
        .filter(|(id, _)| *id == expected_block_id)
    {
        let p = PathBuf::from(&raw);
        checked_path(&p).map_err(|_| CodecError::InvalidValue("write_root"))?;
        writable_roots.insert(p);
    }

    let exec_rows: Vec<(i64, String)> =
        authorizer.query_all("data($id, $val) <- exec_binary($id, $val)")?;
    let exec_binaries: BTreeSet<String> = exec_rows
        .into_iter()
        .filter(|(id, _)| *id == expected_block_id)
        .map(|(_, v)| v)
        .collect();

    let network_rows: Vec<(i64, String)> =
        authorizer.query_all("data($id, $val) <- network($id, $val)")?;
    let latest_network: Vec<String> = network_rows
        .into_iter()
        .filter(|(id, _)| *id == expected_block_id)
        .map(|(_, v)| v)
        .collect();
    if latest_network.len() != 1 {
        return Err(CodecError::MissingFact("network"));
    }
    let network = parse_network(&latest_network[0])?;

    let binding_tool_rows: Vec<(i64, String)> =
        authorizer.query_all("data($id, $val) <- binding_tool($id, $val)")?;
    let latest_binding_tools: Vec<String> = binding_tool_rows
        .into_iter()
        .filter(|(id, _)| *id == expected_block_id)
        .map(|(_, v)| v)
        .collect();
    if latest_binding_tools.len() > 1 {
        return Err(CodecError::AttenuationViolated);
    }

    let request_binding = if let Some(tool_name) = latest_binding_tools.into_iter().next() {
        let hash_rows: Vec<(i64, String)> =
            authorizer.query_all("data($id, $val) <- binding_arg_hash($id, $val)")?;
        let latest_hashes: Vec<String> = hash_rows
            .into_iter()
            .filter(|(id, _)| *id == expected_block_id)
            .map(|(_, v)| v)
            .collect();
        if latest_hashes.len() != 1 {
            return Err(CodecError::MissingFact("binding_arg_hash"));
        }
        let argument_hash =
            decode_hex32(&latest_hashes[0]).ok_or(CodecError::InvalidValue("binding_arg_hash"))?;

        let nonce_rows: Vec<(i64, String)> =
            authorizer.query_all("data($id, $val) <- binding_nonce($id, $val)")?;
        let latest_nonces: Vec<String> = nonce_rows
            .into_iter()
            .filter(|(id, _)| *id == expected_block_id)
            .map(|(_, v)| v)
            .collect();
        if latest_nonces.len() != 1 {
            return Err(CodecError::MissingFact("binding_nonce"));
        }
        let nonce = Uuid::parse_str(&latest_nonces[0])
            .map_err(|_| CodecError::InvalidValue("binding_nonce"))?;
        Some(RequestBinding {
            tool_name,
            argument_hash,
            nonce,
        })
    } else {
        None
    };

    // Cryptographically enforce monotonic attenuation using every block's
    // embedded Biscuit `check if` rules. Any appended block attempting to
    // widen expiry, paths, executables, network, or alter/drop a binding fails
    // an earlier block's Datalog check here.
    verify_block_checks(
        &biscuit,
        expires_at,
        request_binding.as_ref(),
        &readable_roots,
        &writable_roots,
        &exec_binaries,
        network,
    )?;

    let permissions =
        PermissionSet::from_codec(readable_roots, writable_roots, exec_binaries, network);

    Ok(DecodedState {
        task_id,
        permissions,
        expires_at,
        request_binding,
        block_id: expected_block_id,
    })
}

fn new_authorizer(biscuit: &Biscuit) -> Result<Authorizer, CodecError> {
    let mut authorizer = biscuit.authorizer()?;
    // The Datalog authorizer's default wall-clock budget is 1ms, and it is
    // consumed cumulatively across queries. Under load (CI runners, or
    // `verify_and_decode`) sequential queries can exceed it and fail spuriously.
    // Relax only the timer; keep fact/iteration caps at their defaults.
    authorizer.set_limits(AuthorizerLimits {
        max_time: Duration::from_secs(5),
        ..Default::default()
    });
    Ok(authorizer)
}

fn verify_block_checks(
    biscuit: &Biscuit,
    expires_at: DateTime<Utc>,
    binding: Option<&RequestBinding>,
    readable_roots: &BTreeSet<PathBuf>,
    writable_roots: &BTreeSet<PathBuf>,
    exec_binaries: &BTreeSet<String>,
    network: NetworkPolicy,
) -> Result<(), CodecError> {
    // Always verify expiry and binding immutability across all blocks even when
    // all permission sets are empty.
    authorize_probe(biscuit, expires_at, binding, "meta", "")?;

    for path in readable_roots {
        let s = path.to_str().ok_or(CodecError::InvalidValue("read_root"))?;
        authorize_probe(biscuit, expires_at, binding, "read", s)?;
    }

    for path in writable_roots {
        let s = path
            .to_str()
            .ok_or(CodecError::InvalidValue("write_root"))?;
        authorize_probe(biscuit, expires_at, binding, "write", s)?;
    }

    for binary in exec_binaries {
        authorize_probe(biscuit, expires_at, binding, "exec", binary)?;
    }

    match network {
        NetworkPolicy::DenyAll => {}
    }

    Ok(())
}

fn authorize_probe(
    biscuit: &Biscuit,
    expires_at: DateTime<Utc>,
    binding: Option<&RequestBinding>,
    op: &str,
    target: &str,
) -> Result<(), CodecError> {
    let mut authorizer = new_authorizer(biscuit)?;
    authorizer.add_fact(fact(
        "picket_proposed_expiry",
        &[
            int(expires_at.timestamp()),
            int(i64::from(expires_at.timestamp_subsec_nanos())),
        ],
    ))?;
    authorizer.add_fact(fact("picket_check_op", &[string(op)]))?;
    authorizer.add_fact(fact("picket_check_target", &[string(target)]))?;
    if let Some(b) = binding {
        authorizer.add_fact(fact(
            "picket_check_binding",
            &[
                string(&b.tool_name),
                string(&encode_hex(&b.argument_hash)),
                string(&b.nonce.to_string()),
            ],
        ))?;
    }
    authorizer.allow()?;
    authorizer
        .authorize()
        .map(|_| ())
        .map_err(|_| CodecError::AttenuationViolated)
}

fn populate_block(
    block: &mut BlockBuilder,
    block_id: i64,
    permissions: &PermissionSet,
    expires_at: DateTime<Utc>,
    binding: Option<&RequestBinding>,
) -> Result<(), CodecError> {
    // 1. Typed facts describing this block's declared scope.
    block.add_fact(fact(
        "expires_at",
        &[int(block_id), string(&expires_at.to_rfc3339())],
    ))?;
    for path in permissions.readable_roots_iter() {
        let s = path.to_str().ok_or(CodecError::InvalidValue("read_root"))?;
        block.add_fact(fact("read_root", &[int(block_id), string(s)]))?;
    }
    for path in permissions.writable_roots_iter() {
        let s = path
            .to_str()
            .ok_or(CodecError::InvalidValue("write_root"))?;
        block.add_fact(fact("write_root", &[int(block_id), string(s)]))?;
    }
    for binary in permissions.exec_binaries_iter() {
        block.add_fact(fact("exec_binary", &[int(block_id), string(binary)]))?;
    }
    block.add_fact(fact(
        "network",
        &[int(block_id), string(network_to_str(permissions.network()))],
    ))?;
    if let Some(b) = binding {
        block.add_fact(fact("binding_tool", &[int(block_id), string(&b.tool_name)]))?;
        block.add_fact(fact(
            "binding_arg_hash",
            &[int(block_id), string(&encode_hex(&b.argument_hash))],
        ))?;
        block.add_fact(fact(
            "binding_nonce",
            &[int(block_id), string(&b.nonce.to_string())],
        ))?;
    }

    // 2. Cryptographic Biscuit `check if` rules enforced on every subsequent
    //    block and at authorization time. Because Biscuit evaluates checks from
    //    every block independently, an appended block can only narrow authority.
    add_expiry_check(block, expires_at)?;
    add_path_check(block, "read", permissions.readable_roots_iter())?;
    add_path_check(block, "write", permissions.writable_roots_iter())?;
    add_exec_check(block, permissions.exec_binaries_iter())?;
    add_network_check(block, permissions.network())?;
    if let Some(b) = binding {
        add_binding_check(block, b)?;
    }

    Ok(())
}

fn add_expiry_check(block: &mut BlockBuilder, expires_at: DateTime<Utc>) -> Result<(), CodecError> {
    let mut check: Check =
        "check if picket_proposed_expiry($s, $ns), $s < {max_s} or picket_proposed_expiry($s, $ns), $s == {max_s}, $ns <= {max_ns}"
            .try_into()?;
    check.set("max_s", expires_at.timestamp())?;
    check.set("max_ns", i64::from(expires_at.timestamp_subsec_nanos()))?;
    block.add_check(check)?;
    Ok(())
}

fn add_path_check<'a>(
    block: &mut BlockBuilder,
    op: &'static str,
    roots: impl Iterator<Item = &'a PathBuf>,
) -> Result<(), CodecError> {
    let mut skip: Check = "check if picket_check_op($o), $o != {op}".try_into()?;
    skip.set("op", op)?;
    let mut queries = skip.queries;

    for root in roots {
        let root_str = root.to_str().ok_or(CodecError::InvalidValue("path"))?;
        if root_str == "/" {
            let mut any_abs: Check =
                "check if picket_check_op({op}), picket_check_target($p), $p.starts_with(\"/\")"
                    .try_into()?;
            any_abs.set("op", op)?;
            queries.extend(any_abs.queries);
        } else {
            let normalized = root_str.trim_end_matches('/');
            let mut exact: Check =
                "check if picket_check_op({op}), picket_check_target($p), $p == {root}"
                    .try_into()?;
            exact.set("op", op)?;
            exact.set("root", normalized)?;
            queries.extend(exact.queries);

            let prefix_str = format!("{normalized}/");
            let mut prefix: Check =
                "check if picket_check_op({op}), picket_check_target($p), $p.starts_with({prefix})"
                    .try_into()?;
            prefix.set("op", op)?;
            prefix.set("prefix", prefix_str.as_str())?;
            queries.extend(prefix.queries);
        }
    }

    block.add_check(Check {
        queries,
        kind: CheckKind::One,
    })?;
    Ok(())
}

fn add_exec_check<'a>(
    block: &mut BlockBuilder,
    binaries: impl Iterator<Item = &'a str>,
) -> Result<(), CodecError> {
    let allowed: BTreeSet<Term> = binaries.map(string).collect();
    if allowed.is_empty() {
        block.add_check("check if picket_check_op($o), $o != \"exec\"")?;
    } else {
        let mut check: Check =
            "check if picket_check_op($o), $o != \"exec\" or picket_check_op(\"exec\"), picket_check_target($b), {allowed}.contains($b)"
                .try_into()?;
        check.set("allowed", builder::set(allowed))?;
        block.add_check(check)?;
    }
    Ok(())
}

fn add_network_check(block: &mut BlockBuilder, policy: NetworkPolicy) -> Result<(), CodecError> {
    match policy {
        NetworkPolicy::DenyAll => {
            block.add_check("check if picket_check_op($o), $o != \"network\"")?;
        }
    }
    Ok(())
}

fn add_binding_check(block: &mut BlockBuilder, binding: &RequestBinding) -> Result<(), CodecError> {
    let mut check: Check =
        "check if picket_check_binding($t, $h, $n), $t == {tool}, $h == {hash}, $n == {nonce}"
            .try_into()?;
    check.set("tool", binding.tool_name.as_str())?;
    check.set("hash", encode_hex(&binding.argument_hash).as_str())?;
    check.set("nonce", binding.nonce.to_string().as_str())?;
    block.add_check(check)?;
    Ok(())
}

fn network_to_str(policy: NetworkPolicy) -> &'static str {
    match policy {
        NetworkPolicy::DenyAll => "deny_all",
    }
}

fn parse_network(s: &str) -> Result<NetworkPolicy, CodecError> {
    match s {
        "deny_all" => Ok(NetworkPolicy::DenyAll),
        _ => Err(CodecError::InvalidValue("network")),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        *byte = ((hi << 4) | lo) as u8;
    }
    Some(out)
}
