use biscuit_auth::builder::{fact, int, string, BlockBuilder, Check};
use biscuit_auth::{Authorizer, AuthorizerLimits, Biscuit, KeyPair, PublicKey};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

use super::{
    checked_path, is_under_any_root, network_is_narrower, NetworkPolicy, PermissionSet,
    RequestBinding,
};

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

#[derive(Debug)]
struct BlockSnapshot {
    readable_roots: BTreeSet<PathBuf>,
    writable_roots: BTreeSet<PathBuf>,
    exec_binaries: BTreeSet<String>,
    network: NetworkPolicy,
    expires_at: DateTime<Utc>,
    request_binding: Option<RequestBinding>,
}

pub(crate) fn decode_state(
    token_bytes: &[u8],
    root_public_key: PublicKey,
) -> Result<DecodedState, CodecError> {
    let biscuit = Biscuit::from(token_bytes, root_public_key)?;
    let block_count = biscuit.block_count();
    let max_block_id = i64::try_from(block_count.saturating_sub(1))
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

    // Collect all block-tagged facts in one authorizer pass and verify every
    // block_id lies within `0..block_count`.
    let expires_map = collect_unique_per_block(
        authorizer.query_all("data($id, $val) <- expires_at($id, $val)")?,
        max_block_id,
        "expires_at",
    )?;
    let network_map = collect_unique_per_block(
        authorizer.query_all("data($id, $val) <- network($id, $val)")?,
        max_block_id,
        "network",
    )?;
    let read_map = collect_set_per_block(
        authorizer.query_all("data($id, $val) <- read_root($id, $val)")?,
        max_block_id,
    )?;
    let write_map = collect_set_per_block(
        authorizer.query_all("data($id, $val) <- write_root($id, $val)")?,
        max_block_id,
    )?;
    let exec_map = collect_set_per_block(
        authorizer.query_all("data($id, $val) <- exec_binary($id, $val)")?,
        max_block_id,
    )?;
    let binding_tool_map = collect_unique_per_block(
        authorizer.query_all("data($id, $val) <- binding_tool($id, $val)")?,
        max_block_id,
        "binding_tool",
    )?;
    let binding_hash_map = collect_unique_per_block(
        authorizer.query_all("data($id, $val) <- binding_arg_hash($id, $val)")?,
        max_block_id,
        "binding_arg_hash",
    )?;
    let binding_nonce_map = collect_unique_per_block(
        authorizer.query_all("data($id, $val) <- binding_nonce($id, $val)")?,
        max_block_id,
        "binding_nonce",
    )?;

    // Reconstruct every block 0..=max_block_id and validate its paths.
    let mut blocks = Vec::with_capacity(block_count);
    for id in 0..=max_block_id {
        let expires_str = expires_map
            .get(&id)
            .ok_or(CodecError::MissingFact("expires_at"))?;
        let expires_at = DateTime::parse_from_rfc3339(expires_str)
            .map_err(|_| CodecError::InvalidValue("expires_at"))?
            .with_timezone(&Utc);

        let network_str = network_map
            .get(&id)
            .ok_or(CodecError::MissingFact("network"))?;
        let network = parse_network(network_str)?;

        let mut readable_roots = BTreeSet::new();
        if let Some(raws) = read_map.get(&id) {
            for raw in raws {
                let p = PathBuf::from(raw);
                checked_path(&p).map_err(|_| CodecError::InvalidValue("read_root"))?;
                readable_roots.insert(p);
            }
        }

        let mut writable_roots = BTreeSet::new();
        if let Some(raws) = write_map.get(&id) {
            for raw in raws {
                let p = PathBuf::from(raw);
                checked_path(&p).map_err(|_| CodecError::InvalidValue("write_root"))?;
                writable_roots.insert(p);
            }
        }

        let exec_binaries = exec_map.get(&id).cloned().unwrap_or_default();

        let request_binding = match binding_tool_map.get(&id) {
            Some(tool_name) => {
                let hash_hex = binding_hash_map
                    .get(&id)
                    .ok_or(CodecError::MissingFact("binding_arg_hash"))?;
                let argument_hash =
                    decode_hex32(hash_hex).ok_or(CodecError::InvalidValue("binding_arg_hash"))?;
                let nonce_str = binding_nonce_map
                    .get(&id)
                    .ok_or(CodecError::MissingFact("binding_nonce"))?;
                let nonce = Uuid::parse_str(nonce_str)
                    .map_err(|_| CodecError::InvalidValue("binding_nonce"))?;
                Some(RequestBinding {
                    tool_name: tool_name.clone(),
                    argument_hash,
                    nonce,
                })
            }
            None => {
                if binding_hash_map.contains_key(&id) || binding_nonce_map.contains_key(&id) {
                    return Err(CodecError::AttenuationViolated);
                }
                None
            }
        };

        blocks.push(BlockSnapshot {
            readable_roots,
            writable_roots,
            exec_binaries,
            network,
            expires_at,
            request_binding,
        });
    }

    // Single O(1) Biscuit authorizer run:
    // Every block `k` embeds an O(1) Biscuit `check if` committing to the blake3
    // digest of block `k`'s exact facts, plus expiry/network/binding checks.
    // Because Biscuit isolates each block's checks from later blocks' facts, a
    // later block cannot spoof facts tagged with an earlier block's id without
    // failing that earlier block's digest check here.
    let latest = blocks.last().ok_or(CodecError::MissingFact("expires_at"))?;
    verify_token_checks_once(&biscuit, &blocks, latest)?;

    // Now that every block 0..=max_block_id is cryptographically authenticated,
    // verify strict monotonic narrowing across every consecutive block transition
    // in O(N * depth * log M) Rust time.
    for window in blocks.windows(2) {
        let prev = &window[0];
        let next = &window[1];
        if !block_narrows(prev, next) {
            return Err(CodecError::AttenuationViolated);
        }
    }

    let final_block = blocks.pop().ok_or(CodecError::MissingFact("expires_at"))?;
    let permissions = PermissionSet::from_codec(
        final_block.readable_roots,
        final_block.writable_roots,
        final_block.exec_binaries,
        final_block.network,
    );

    Ok(DecodedState {
        task_id,
        permissions,
        expires_at: final_block.expires_at,
        request_binding: final_block.request_binding,
        block_id: max_block_id,
    })
}

fn new_authorizer(biscuit: &Biscuit) -> Result<Authorizer, CodecError> {
    let mut authorizer = biscuit.authorizer()?;
    // Bounded total verification budget (single authorizer run per decode,
    // avoiding both Biscuit's 1ms CI flake and unbounded per-root probing).
    authorizer.set_limits(AuthorizerLimits {
        max_time: Duration::from_millis(500),
        ..Default::default()
    });
    Ok(authorizer)
}

fn verify_token_checks_once(
    biscuit: &Biscuit,
    blocks: &[BlockSnapshot],
    latest: &BlockSnapshot,
) -> Result<(), CodecError> {
    let mut authorizer = new_authorizer(biscuit)?;

    for (idx, block) in blocks.iter().enumerate() {
        let block_id = i64::try_from(idx).map_err(|_| CodecError::InvalidValue("block_id"))?;
        let digest = compute_block_digest(
            block_id,
            &block.readable_roots,
            &block.writable_roots,
            &block.exec_binaries,
            block.network,
            block.expires_at,
            block.request_binding.as_ref(),
        )?;
        authorizer.add_fact(fact(
            "picket_block_digest",
            &[int(block_id), string(&digest)],
        ))?;
    }

    authorizer.add_fact(fact(
        "picket_proposed_expiry",
        &[
            int(latest.expires_at.timestamp()),
            int(i64::from(latest.expires_at.timestamp_subsec_nanos())),
        ],
    ))?;
    authorizer.add_fact(fact(
        "picket_proposed_network",
        &[string(network_to_str(latest.network))],
    ))?;
    if let Some(b) = &latest.request_binding {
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

fn block_narrows(prev: &BlockSnapshot, next: &BlockSnapshot) -> bool {
    if next.expires_at > prev.expires_at {
        return false;
    }
    if !next
        .readable_roots
        .iter()
        .all(|p| is_under_any_root(p, &prev.readable_roots))
    {
        return false;
    }
    if !next
        .writable_roots
        .iter()
        .all(|p| is_under_any_root(p, &prev.writable_roots))
    {
        return false;
    }
    if !next.exec_binaries.is_subset(&prev.exec_binaries) {
        return false;
    }
    if !network_is_narrower(prev.network, next.network) {
        return false;
    }
    if let Some(prev_binding) = &prev.request_binding {
        if next.request_binding.as_ref() != Some(prev_binding) {
            return false;
        }
    }
    true
}

fn collect_unique_per_block(
    rows: Vec<(i64, String)>,
    max_block_id: i64,
    field: &'static str,
) -> Result<BTreeMap<i64, String>, CodecError> {
    let mut map = BTreeMap::new();
    for (id, val) in rows {
        if id < 0 || id > max_block_id {
            return Err(CodecError::AttenuationViolated);
        }
        if map.insert(id, val).is_some() {
            return Err(CodecError::InvalidValue(field));
        }
    }
    Ok(map)
}

fn collect_set_per_block(
    rows: Vec<(i64, String)>,
    max_block_id: i64,
) -> Result<BTreeMap<i64, BTreeSet<String>>, CodecError> {
    let mut map: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
    for (id, val) in rows {
        if id < 0 || id > max_block_id {
            return Err(CodecError::AttenuationViolated);
        }
        map.entry(id).or_default().insert(val);
    }
    Ok(map)
}

fn populate_block(
    block: &mut BlockBuilder,
    block_id: i64,
    permissions: &PermissionSet,
    expires_at: DateTime<Utc>,
    binding: Option<&RequestBinding>,
) -> Result<(), CodecError> {
    // 1. Typed facts describing this block's declared scope (no string formatting).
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

    // 2. Constant-size O(1) Biscuit `check if` rules per block:
    //    - Commit to this block's exact fact digest (prevents later blocks from
    //      injecting facts tagged with this block's id).
    //    - Enforce expiry, network, and immutable binding inside Biscuit itself.
    let digest = compute_block_digest(
        block_id,
        permissions.readable_roots(),
        permissions.writable_roots(),
        permissions.exec_binaries(),
        permissions.network(),
        expires_at,
        binding,
    )?;
    let mut digest_check: Check =
        "check if picket_block_digest({id}, $d), $d == {digest}".try_into()?;
    digest_check.set("id", block_id)?;
    digest_check.set("digest", digest.as_str())?;
    block.add_check(digest_check)?;

    add_expiry_check(block, expires_at)?;
    add_network_check(block, permissions.network())?;
    if let Some(b) = binding {
        add_binding_check(block, b)?;
    }

    Ok(())
}

fn compute_block_digest(
    block_id: i64,
    readable_roots: &BTreeSet<PathBuf>,
    writable_roots: &BTreeSet<PathBuf>,
    exec_binaries: &BTreeSet<String>,
    network: NetworkPolicy,
    expires_at: DateTime<Utc>,
    binding: Option<&RequestBinding>,
) -> Result<String, CodecError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"picket.biscuit.block.v2");
    hasher.update(&block_id.to_be_bytes());
    hasher.update(&expires_at.timestamp().to_be_bytes());
    hasher.update(&expires_at.timestamp_subsec_nanos().to_be_bytes());

    hash_len(&mut hasher, readable_roots.len());
    for p in readable_roots {
        let s = p.to_str().ok_or(CodecError::InvalidValue("read_root"))?;
        hash_str(&mut hasher, s);
    }
    hash_len(&mut hasher, writable_roots.len());
    for p in writable_roots {
        let s = p.to_str().ok_or(CodecError::InvalidValue("write_root"))?;
        hash_str(&mut hasher, s);
    }
    hash_len(&mut hasher, exec_binaries.len());
    for b in exec_binaries {
        hash_str(&mut hasher, b);
    }
    hash_str(&mut hasher, network_to_str(network));
    match binding {
        Some(b) => {
            hasher.update(&[1]);
            hash_str(&mut hasher, &b.tool_name);
            hasher.update(&b.argument_hash);
            hasher.update(b.nonce.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }

    Ok(encode_hex(hasher.finalize().as_bytes()))
}

fn hash_len(hasher: &mut blake3::Hasher, len: usize) {
    hasher.update(&(len as u64).to_be_bytes());
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hash_len(hasher, s.len());
    hasher.update(s.as_bytes());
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

fn add_network_check(block: &mut BlockBuilder, policy: NetworkPolicy) -> Result<(), CodecError> {
    match policy {
        NetworkPolicy::DenyAll => {
            block.add_check("check if picket_proposed_network(\"deny_all\")")?;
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
