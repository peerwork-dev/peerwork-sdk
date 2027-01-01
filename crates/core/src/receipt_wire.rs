//! Exact-byte kernel receipt verification with lossless JavaScript strings.

use crate::{
    canonical::Path,
    crypto::{decode_base64url, sha256_hex, verifying_key},
    human_author::AuthorProofContext,
    prepared_command::{verify_structure_author_intent_with_proofs, VerifiedPreparedCommand, VerifiedStructureAuthorIntent},
    wire_json::{canonical_wire_value, parse_wire_json_bounded, WireValue},
};
use ed25519_dalek::{Signature, Verifier};
use thiserror::Error;

const RECEIPT_TYPE: &str = "peerwork.kernel-receipt.v1+jws";
const SIGNED_AUTHOR_CONTENT: &str = "SIGNED_AUTHOR_CONTENT_V1";

#[derive(Debug, Clone)]
pub struct WireReceiptExpectation<'a> {
    pub audience_utf16: &'a [u16],
    pub receipt_key_id: &'a str,
    pub actor_id: &'a str,
    pub command_id: &'a str,
    pub intent_digest: &'a str,
    pub workspace_id: Option<&'a str>,
    pub protocol_digest: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct VerifiedCommandResponse {
    command_id: String,
    actor_id: String,
    intent_digest: String,
    receipt_key_id: String,
    audience_utf16: Vec<u16>,
    workspace_id: Option<String>,
    protocol_digest: Option<String>,
    result_digest: String,
    result_canonical_json: String,
    expanded_record_page_json: Option<String>,
    event_sequence: Option<u64>,
    instance_revision: Option<u64>,
    accepted_at: u64,
    author_proofs: Option<AuthorProofContext>,
}

impl VerifiedCommandResponse {
    pub fn accepted_at(&self) -> u64 { self.accepted_at }
    pub fn author_proofs(&self)->Option<&AuthorProofContext>{self.author_proofs.as_ref()}
    pub fn command_id(&self) -> &str {
        &self.command_id
    }
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }
    pub fn intent_digest(&self) -> &str {
        &self.intent_digest
    }
    pub fn receipt_key_id(&self) -> &str {
        &self.receipt_key_id
    }
    pub fn audience_utf16(&self) -> &[u16] {
        &self.audience_utf16
    }
    pub fn workspace_id(&self) -> Option<&str> {
        self.workspace_id.as_deref()
    }
    pub fn protocol_digest(&self) -> Option<&str> {
        self.protocol_digest.as_deref()
    }
    pub fn result_digest(&self) -> &str {
        &self.result_digest
    }
    /// Lossless, kernel-canonical JSON for the digest-bound result. This may
    /// contain escaped lone UTF-16 surrogates; consumers must keep it as wire
    /// JSON until mapping an audited response DTO.
    pub fn result_canonical_json(&self) -> &str {
        &self.result_canonical_json
    }
    /// Verified read view with author-sourced bodies restored for the caller.
    /// The result digest always describes the original wire representation.
    pub fn read_result_canonical_json(&self) -> &str {
        self.expanded_record_page_json.as_deref().unwrap_or(&self.result_canonical_json)
    }
    pub fn event_sequence(&self) -> Option<u64> {
        self.event_sequence
    }
    pub fn instance_revision(&self) -> Option<u64> {
        self.instance_revision
    }
}

#[derive(Debug, Error)]
pub enum VerifyWireReceiptError {
    #[error("receipt or result wire format invalid")]
    Invalid,
    #[error("receipt does not bind the expected command and result")]
    Mismatch,
}

pub fn verify_command_response_wire(
    jws: &str,
    result_wire: &[u8],
    expected: &WireReceiptExpectation<'_>,
) -> Result<VerifiedCommandResponse, VerifyWireReceiptError> {
    verify_command_response_with_path(jws, result_wire, expected, Path::KERNEL)
}

fn verify_command_response_with_path(
    jws: &str,
    result_wire: &[u8],
    expected: &WireReceiptExpectation<'_>,
    result_path: Path,
) -> Result<VerifiedCommandResponse, VerifyWireReceiptError> {
    if jws.len() > 250_000 {
        return Err(VerifyWireReceiptError::Invalid);
    }
    let parts: Vec<&str> = jws.split('.').collect();
    if parts.len() != 3 {
        return Err(VerifyWireReceiptError::Invalid);
    }
    let header = decode_part(parts[0], 256)?;
    if header.object_len() != Some(3)
        || ascii_field(&header, "alg") != Some("EdDSA".into())
        || ascii_field(&header, "typ") != Some(RECEIPT_TYPE.into())
        || ascii_field(&header, "kid") != Some(expected.receipt_key_id.into())
    {
        return Err(VerifyWireReceiptError::Invalid);
    }
    let sig: [u8; 64] = decode_base64url(parts[2])
        .map_err(|_| VerifyWireReceiptError::Invalid)?
        .try_into()
        .map_err(|_| VerifyWireReceiptError::Invalid)?;
    let key =
        verifying_key(expected.receipt_key_id).map_err(|_| VerifyWireReceiptError::Invalid)?;
    key.verify(
        format!("{}.{}", parts[0], parts[1]).as_bytes(),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| VerifyWireReceiptError::Invalid)?;
    let receipt = decode_part(parts[1], 180_000)?;
    if receipt.object_len() != Some(11)
        || ![
            "v",
            "audience",
            "actor_id",
            "workspace_id",
            "command_id",
            "intent_digest",
            "result_digest",
            "protocol_digest",
            "event_sequence",
            "instance_revision",
            "accepted_at",
        ]
        .iter()
        .all(|field| receipt.get(field).is_some())
        || number(&receipt, "v") != Some(1)
        || !receipt
            .get("audience")
            .and_then(WireValue::as_utf16)
            .is_some_and(|value| value == expected.audience_utf16)
    {
        return Err(VerifyWireReceiptError::Invalid);
    }
    if ascii_field(&receipt, "actor_id").as_deref() != Some(expected.actor_id)
        || ascii_field(&receipt, "command_id").as_deref() != Some(expected.command_id)
        || ascii_field(&receipt, "intent_digest").as_deref() != Some(expected.intent_digest)
        || !optional_field_equals(&receipt, "workspace_id", expected.workspace_id)
        || !optional_field_equals(&receipt, "protocol_digest", expected.protocol_digest)
    {
        return Err(VerifyWireReceiptError::Mismatch);
    }
    let digest = ascii_field(&receipt, "result_digest").ok_or(VerifyWireReceiptError::Invalid)?;
    let Some(accepted_at) = number(&receipt, "accepted_at") else {
        return Err(VerifyWireReceiptError::Invalid);
    };
    if !valid_token(expected.actor_id)
        || !valid_token(expected.command_id)
        || !valid_token(expected.receipt_key_id)
        || !valid_digest(expected.intent_digest)
        || !valid_digest(&digest)
        || !expected.workspace_id.is_none_or(valid_token)
        || !expected.protocol_digest.is_none_or(valid_digest)
    {
        return Err(VerifyWireReceiptError::Invalid);
    }
    let sequence = optional_number(&receipt, "event_sequence")?;
    let revision = optional_number(&receipt, "instance_revision")?;
    let result = parse_wire_json_bounded(result_wire, result_path.kernel_bounds().unwrap().0, 32 * 1024 * 1024)
        .map_err(|_| VerifyWireReceiptError::Invalid)?;
    if result.object_len().is_none() {
        return Err(VerifyWireReceiptError::Invalid);
    }
    let canonical =
        canonical_wire_value(&result, result_path).map_err(|_| VerifyWireReceiptError::Invalid)?;
    if sha256_hex(canonical.as_bytes()) != digest
        || optional_number(&result, "event_sequence")? != sequence
        || optional_number(&result, "revision")? != revision
    {
        return Err(VerifyWireReceiptError::Mismatch);
    }
    Ok(VerifiedCommandResponse {
        command_id: expected.command_id.into(),
        actor_id: expected.actor_id.into(),
        intent_digest: expected.intent_digest.into(),
        receipt_key_id: expected.receipt_key_id.into(),
        audience_utf16: expected.audience_utf16.into(),
        workspace_id: expected.workspace_id.map(str::to_owned),
        protocol_digest: expected.protocol_digest.map(str::to_owned),
        result_digest: digest,
        result_canonical_json: canonical,
        expanded_record_page_json: None,
        event_sequence: sequence,
        instance_revision: revision,
        accepted_at,
        author_proofs:if ascii_field(&result,"profile").as_deref()==Some(crate::structure_execution::PROFILE){AuthorProofContext::from_container(&result).map_err(|_|VerifyWireReceiptError::Invalid)?}else{None},
    })
}

/// Verify a complete HTTP response body without converting its result through
/// Rust `String`/`serde_json::Value`. A runtime may mark a kernel intent accepted
/// only after this returns successfully for its stored command expectation.
pub fn verify_http_response_wire(
    response_wire: &[u8],
    expected: &WireReceiptExpectation<'_>,
) -> Result<VerifiedCommandResponse, VerifyWireReceiptError> {
    verify_http_response_with_path(response_wire, expected, Path::KERNEL)
}

pub(crate) fn verify_http_response_with_path(
    response_wire: &[u8],
    expected: &WireReceiptExpectation<'_>,
    result_path: Path,
) -> Result<VerifiedCommandResponse, VerifyWireReceiptError> {
    let response = parse_wire_json_bounded(response_wire, result_path.kernel_bounds().unwrap().0 + 1, 32 * 1024 * 1024)
        .map_err(|_| VerifyWireReceiptError::Invalid)?;
    let result = response.get("result").ok_or(VerifyWireReceiptError::Invalid)?;
    verify_parsed_http_response(&response, result, expected, result_path)
}

fn verify_parsed_http_response(
    response: &WireValue,
    result: &WireValue,
    expected: &WireReceiptExpectation<'_>,
    result_path: Path,
) -> Result<VerifiedCommandResponse, VerifyWireReceiptError> {
    if response.object_len() != Some(3)
        || !["command_id", "receipt", "result"]
            .iter()
            .all(|field| response.get(field).is_some())
        || ascii_field(response, "command_id").as_deref() != Some(expected.command_id)
    {
        return Err(VerifyWireReceiptError::Invalid);
    }
    let jws = ascii_field(response, "receipt").ok_or(VerifyWireReceiptError::Invalid)?;
    let result_wire =
        canonical_wire_value(result, result_path).map_err(|_| VerifyWireReceiptError::Invalid)?;
    verify_command_response_with_path(&jws, result_wire.as_bytes(), expected, result_path)
}

/// Bind a response to a locally authenticated exact signed command. The
/// receipt authority key must come from the caller's pinned discovery.
pub fn verify_http_response_for_prepared(
    response_wire: &[u8],
    prepared: &VerifiedPreparedCommand,
    receipt_key_id: &str,
) -> Result<VerifiedCommandResponse, VerifyWireReceiptError> {
    verify_http_response_with_record_page(response_wire, prepared, receipt_key_id, None)
}

/// Verify a freshly signed record response, with its exact cached result bytes
/// when the service omits a result already held by this client.
pub fn verify_http_response_with_record_page(
    response_wire: &[u8],
    prepared: &VerifiedPreparedCommand,
    receipt_key_id: &str,
    cached_page: Option<&str>,
) -> Result<VerifiedCommandResponse, VerifyWireReceiptError> {
    verify_http_response_with_record_objects(response_wire, prepared, receipt_key_id, cached_page, &[])
}

pub fn verify_http_response_with_record_objects(
    response_wire: &[u8],
    prepared: &VerifiedPreparedCommand,
    receipt_key_id: &str,
    cached_page: Option<&str>,
    known_authors: &[(String, std::sync::Arc<str>)],
) -> Result<VerifiedCommandResponse, VerifyWireReceiptError> {
    let command = parse_wire_json_bounded(prepared.command_canonical_json().as_bytes(), 40, 180_000)
        .map_err(|_| VerifyWireReceiptError::Invalid)?;
    let structured = command.get("action_id").and_then(WireValue::as_string)
        .is_some_and(|action| crate::structure_execution::is_structure_action(&action))
        && command.get("body").and_then(|body| body.get("profile")).and_then(WireValue::as_string).as_deref()
            == Some(crate::structure_execution::PROFILE);
    let result_path = if structured { Path::STRUCTURED } else { Path::KERNEL };
    let response = parse_wire_json_bounded(response_wire, result_path.kernel_bounds().unwrap().0 + 1, 32 * 1024 * 1024)
        .map_err(|_| VerifyWireReceiptError::Invalid)?;
    let result = response
        .get("result")
        .ok_or(VerifyWireReceiptError::Invalid)?;
    let restored;
    let result = if matches!(result, WireValue::Null)
        && (crate::structure_execution::is_record_page_read(prepared.action_id())
            || crate::structure_execution::is_conditional_result_read(prepared.action_id()))
    {
        let page = cached_page.ok_or(VerifyWireReceiptError::Invalid)?;
        if page.len() > 1024 * 1024 {
            return Err(VerifyWireReceiptError::Invalid);
        }
        restored = parse_wire_json_bounded(page.as_bytes(), result_path.kernel_bounds().unwrap().0, 32 * 1024 * 1024)
            .map_err(|_| VerifyWireReceiptError::Invalid)?;
        &restored
    } else if prepared.action_id() == "structure.conversation.messages.read"
        && matches!(result.get("messages"), Some(WireValue::Array(items))
            if items.iter().any(|item| matches!(item, WireValue::Number(_)))) {
        restored = restore_history(result, cached_page.ok_or(VerifyWireReceiptError::Invalid)?)?;
        &restored
    } else if !known_authors.is_empty() && crate::structure_execution::is_record_page_read(prepared.action_id())
        && matches!(result.get("sources"), Some(WireValue::Object(sources))
            if sources.iter().any(|(_,source)| matches!(source.get("author_intent"),Some(WireValue::Null)))) {
        restored=restore_record_authors(result, known_authors)?;
        &restored
    } else {
        result
    };
    if structured && (result.get("profile").and_then(WireValue::as_string).as_deref() != Some(crate::structure_execution::PROFILE)
        || result.get("assurance").and_then(WireValue::as_string).as_deref() != Some("BACKEND_CURRENT_STATE")) {
        return Err(VerifyWireReceiptError::Mismatch);
    }
    let proof_context=if structured{AuthorProofContext::from_container(result).map_err(|_|VerifyWireReceiptError::Invalid)?}else{None};
    let proofs=proof_context.as_ref();
    let workspace = result_string_or_fallback(result, "workspace_id", prepared.workspace_id())?;
    let protocol =
        result_string_or_fallback(result, "protocol_digest", prepared.protocol_digest())?;
    if structured && (prepared.workspace_id().is_some_and(|expected| workspace.as_deref() != Some(expected))
        || prepared.protocol_digest().is_some_and(|expected| protocol.as_deref() != Some(expected))) {
        return Err(VerifyWireReceiptError::Mismatch);
    }
    // A renewed authorization can recover the original immutable outcome. The
    // service receipt still binds the exact original signed bytes; independently
    // verify those bytes and require the same business intent before accepting.
    // Record reads carry another actor's author_intent and must never enter this
    // mutation-only path. Legacy receipts remain strictly byte-bound.
    let original = if structured && crate::structure_execution::is_structure_mutation(prepared.action_id()) {
        result.get("author_intent").map(|value| {
            let jws = value.as_string().ok_or(VerifyWireReceiptError::Invalid)?;
            verify_original_structure_intent(&jws, prepared,proofs)
        }).transpose()?
    } else { None };
    let receipt_intent_digest = original.as_ref().map(|author|author.intent_digest()).unwrap_or_else(||prepared.intent_digest());
    let mut verified = verify_parsed_http_response(
        &response,
        result,
        &WireReceiptExpectation {
            audience_utf16: prepared.audience_utf16(),
            receipt_key_id,
            actor_id: prepared.actor_id(),
            command_id: prepared.command_id(),
            intent_digest: receipt_intent_digest,
            workspace_id: workspace.as_deref(),
            protocol_digest: protocol.as_deref(),
        },
        result_path,
    )?;
    let terminal=structured&&verify_structure_terminal(result,&command,prepared)?;
    if structured && !terminal && command.get("action_id").and_then(WireValue::as_string).as_deref() == Some("structure.operation.get") {
        verify_structure_lookup(result, &command, prepared, receipt_key_id,proofs)?;
    }
    if structured && !terminal {
        let mut record_bodies = Vec::new();
        verify_structure_read_authors(result, &command, prepared, receipt_key_id, proofs, &mut record_bodies)?;
        crate::communication::verify_read_with_proofs(result,&command,prepared,receipt_key_id,proofs).map_err(|_| VerifyWireReceiptError::Mismatch)?;
        if !record_bodies.is_empty() {
            let mut expanded = result.clone();
            let WireValue::Object(fields) = &mut expanded else { return Err(VerifyWireReceiptError::Invalid); };
            let Some((_, WireValue::Array(records))) = fields.iter_mut().find(|(name, _)| name.iter().copied().eq("records".encode_utf16())) else {
                return Err(VerifyWireReceiptError::Invalid);
            };
            for (index, body) in record_bodies {
                let Some(WireValue::Object(fields)) = records.get_mut(index) else { return Err(VerifyWireReceiptError::Invalid); };
                let (_, sealed) = fields.iter_mut().find(|(name, _)| name.iter().copied().eq("sealed_content".encode_utf16())).ok_or(VerifyWireReceiptError::Invalid)?;
                *sealed = body;
            }
            verified.expanded_record_page_json = Some(canonical_wire_value(&expanded, result_path).map_err(|_| VerifyWireReceiptError::Invalid)?);
        }
    }
    Ok(verified)
}

// Slots select previously verified objects, never authorization or ordering.
// Move each object at most once and verify the reconstructed result normally.
fn restore_history(result: &WireValue, cached: &str) -> Result<WireValue, VerifyWireReceiptError> {
    fn messages(value: &mut WireValue) -> Option<&mut Vec<WireValue>> {
        let WireValue::Object(fields) = value else { return None; };
        let (_, WireValue::Array(items)) = fields.iter_mut()
            .find(|(name, _)| name.iter().copied().eq("messages".encode_utf16()))? else { return None; };
        (items.len() <= 32).then_some(items)
    }
    let invalid = VerifyWireReceiptError::Invalid;
    if cached.len() > 1024 * 1024 { return Err(invalid); }
    let mut prior = parse_wire_json_bounded(cached.as_bytes(), 32, 1024 * 1024)
        .map_err(|_| VerifyWireReceiptError::Invalid)?;
    let slots = messages(&mut prior).ok_or(VerifyWireReceiptError::Invalid)?;
    let mut full = result.clone();
    for item in messages(&mut full).ok_or(VerifyWireReceiptError::Invalid)? {
        let WireValue::Number(index) = item else { continue; };
        if !(*index >= 0.0 && index.fract() == 0.0) { return Err(invalid); }
        let slot = slots.get_mut(*index as usize).ok_or(VerifyWireReceiptError::Invalid)?;
        if slot.get("state").and_then(WireValue::as_string).as_deref() != Some("ACTIVE") {
            return Err(invalid);
        }
        *item = std::mem::replace(slot, WireValue::Null);
    }
    Ok(full)
}

#[test]
fn history_slots_are_bounded_and_single_use() {
    let cached = r#"{"messages":[{"state":"ACTIVE","id":"a"},{"state":"WITHDRAWN"}]}"#;
    let parse = |s: &str| parse_wire_json_bounded(s.as_bytes(), 32, 1024).unwrap();
    let full = restore_history(&parse(r#"{"messages":[0,{"state":"WITHDRAWN"}]}"#), cached).unwrap();
    assert_eq!(full, parse(cached));
    for invalid in ["0,0","1","2","-1","0.5"] {
        assert!(restore_history(&parse(&format!(r#"{{"messages":[{invalid}]}}"#)), cached).is_err());
    }
    assert!(restore_history(&parse(r#"{"messages":[0]}"#), "{}").is_err());
}

fn restore_record_authors(
    result: &WireValue, known_authors: &[(String, std::sync::Arc<str>)],
) -> Result<WireValue, VerifyWireReceiptError> {
    let mut result = result.clone();
    let WireValue::Object(fields) = &mut result else { return Ok(result); };
    if let Some((_, WireValue::Object(sources))) =
        fields.iter_mut().find(|(key, _)| key.iter().copied().eq("sources".encode_utf16()))
    {
        for (_, source) in sources {
            let Some(digest) = source.get("intent_digest").and_then(WireValue::as_string) else { continue; };
            let WireValue::Object(fields) = source else { continue; };
            if let Some((_, author)) = fields.iter_mut()
                .find(|(key, _)| key.iter().copied().eq("author_intent".encode_utf16()))
            {
                if matches!(author, WireValue::Null) {
                    let (_, wire) = known_authors.iter().find(|(key, _)| key == &digest)
                        .ok_or(VerifyWireReceiptError::Invalid)?;
                    *author = WireValue::String(wire.encode_utf16().collect());
                }
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
#[test]
fn record_author_references_require_retained_objects() {
    let omitted = parse_wire_json_bounded(
        br#"{"sources":{"source":{"intent_digest":"digest","author_intent":null}}}"#, 8, 1024,
    ).unwrap();
    assert!(restore_record_authors(&omitted, &[]).is_err());
    let restored = restore_record_authors(&omitted, &[("digest".into(),"signed-wire".into())]).unwrap();
    assert_eq!(restored.get("sources").unwrap().get("source").unwrap().get("author_intent")
        .and_then(WireValue::as_string).as_deref(), Some("signed-wire"));
}

// Older services attached signed storage telemetry even to terminal refusals.
// Validate the closed pair after signature verification. Never remove fields
// from the signed result or use capacity to infer a business effect.
fn verify_refusal_quota(result: &WireValue) -> Result<(), VerifyWireReceiptError> {
    let invalid = VerifyWireReceiptError::Mismatch;
    let (Some(cap), Some(WireValue::Array(items))) =
        (result.get("capacity"), result.get("warnings"))
    else {
        return Err(invalid);
    };
    let [warning] = items.as_slice() else {
        return Err(invalid);
    };
    let n = |field| number(cap, field).ok_or(VerifyWireReceiptError::Mismatch);
    let bytes = n("used_bytes")?;
    let objects = n("used_objects")?;
    let byte_limit = n("write_limit_bytes")?;
    let object_limit = n("write_limit_objects")?;
    if byte_limit == 0 || object_limit == 0 {
        return Err(invalid);
    }
    let b = bytes as f64 / byte_limit as f64;
    let o = objects as f64 / object_limit as f64;
    let percent = b.max(o) * 100.0;
    let severity = if percent >= 95.0 {
        "CRITICAL"
    } else if percent >= 80.0 {
        "WARNING"
    } else {
        return Err(invalid);
    };
    let dimension = if b == o {
        "BOTH"
    } else if b > o {
        "BYTES"
    } else {
        "OBJECTS"
    };
    let shared = [
        "used_bytes",
        "write_limit_bytes",
        "remaining_write_bytes",
        "percent_used",
        "used_objects",
        "write_limit_objects",
        "remaining_write_objects",
        "limiting_dimension",
        "percent_bytes",
        "percent_objects",
        "usage_basis",
    ];
    if warning.object_len() != Some(shared.len() + 3)
        || shared.iter().any(|key| cap.get(key) != warning.get(key))
        || ascii_field(warning, "code").as_deref() != Some("WORKSPACE_STORAGE_NEAR_LIMIT")
        || ascii_field(warning, "severity").as_deref() != Some(severity)
        || result
            .get("workspace_id")
            .and_then(WireValue::as_string)
            .is_none()
        || warning.get("workspace_id") != result.get("workspace_id")
        || ascii_field(cap, "status").as_deref() != Some(severity)
        || ascii_field(cap, "limiting_dimension").as_deref() != Some(dimension)
        || ascii_field(cap, "usage_basis").as_deref() != Some("COMMITTED_LOGICAL_ROWS")
        || ascii_field(cap, "history_retention").as_deref() != Some("CANONICAL_HISTORY_RETAINED")
        || ascii_field(cap, "consumption_reclaims").as_deref() != Some("PENDING_BACKLOG_ONLY")
        || cap.get("physical_disk_bytes") != Some(&WireValue::Bool(false))
        || n("percent_bytes")? != (b * 100.0) as u64
        || n("percent_objects")? != (o * 100.0) as u64
        || n("percent_used")? != percent as u64
        || n("warning_percent")? != 80
        || n("critical_percent")? != 95
        || n("remaining_write_bytes")? != byte_limit.saturating_sub(bytes)
        || n("remaining_write_objects")? != object_limit.saturating_sub(objects)
        || n("security_headroom_bytes")? != 1048576
        || n("security_headroom_objects")? != 1000
        || n("limit_bytes")? != byte_limit + 1048576
        || n("limit_objects")? != object_limit + 1000
        || cap.object_len()
            != Some(shared.len() + 10 + usize::from(cap.get("object_counts").is_some()))
    {
        return Err(invalid);
    }
    if let Some(counts) = cap.get("object_counts") {
        let WireValue::Object(entries) = counts else {
            return Err(invalid);
        };
        for (key, _) in entries {
            let name = String::from_utf16(key).map_err(|_| VerifyWireReceiptError::Mismatch)?;
            if name.is_empty()
                || name.len() > 128
                || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                || number(counts, &name).is_none()
            {
                return Err(invalid);
            }
        }
    }
    Ok(())
}

/// Terminal observations have a deliberately small schema. They cannot carry
/// records/state while bypassing the normal selected-author checks.
fn verify_structure_terminal(result:&WireValue,command:&WireValue,prepared:&VerifiedPreparedCommand)->Result<bool,VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    // A lookup can wrap the original operation's rejection; verify that full
    // nested receipt instead of treating the observation as a direct refusal.
    if prepared.action_id()=="structure.operation.get"&&result.get("response").is_some(){return Ok(false);}
    let status=ascii_field(result,"status");let committed=status.as_deref()==Some("COMMITTED_RESULT_UNAVAILABLE");
    if !committed&&status.as_deref()!=Some("REJECTED_NO_EFFECT"){return Ok(false);}
    if result.get("capacity").is_some()||result.get("warnings").is_some(){
        if committed{return Err(invalid());}
        verify_refusal_quota(result)?;
    }
    let allowed=["profile","assurance","workspace_id","instance_id","protocol_digest","status","effect_certainty","error","author_intent","capacity","warnings"];
    let WireValue::Object(fields)=result else{return Err(invalid());};
    if fields.iter().any(|(key,_)|!allowed.iter().any(|name|key.iter().copied().eq(name.encode_utf16()))){return Err(invalid());}
    if committed&&(!crate::structure_execution::is_structure_mutation(prepared.action_id())||ascii_field(result,"effect_certainty").as_deref()!=Some("COMMITTED"))
        ||!committed&&result.get("effect_certainty").is_some_and(|v|v.as_string().as_deref()!=Some("NOT_APPLIED")){return Err(invalid());}
    let error=result.get("error").ok_or_else(invalid)?;let WireValue::Object(error_fields)=error else{return Err(invalid());};
    if error_fields.iter().any(|(key,_)|!["phase","code","http_status","retryable","recovery","details"].iter().any(|name|key.iter().copied().eq(name.encode_utf16())))
        ||error.get("retryable")!=Some(&WireValue::Bool(false)){return Err(invalid());}
    let phase=ascii_field(error,"phase").ok_or_else(invalid)?;
    if !["AUTHORIZATION","VALIDATION","EXECUTION","RESULT_ACCESS"].contains(&phase.as_str()){return Err(invalid());}
    for key in ["code","recovery"]{let value=ascii_field(error,key).ok_or_else(invalid)?;if value.is_empty()||value.len()>100||!value.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit()||b==b'_'){return Err(invalid());}}
    if error.get("http_status").is_some()&&number(error,"http_status").is_none_or(|v|!(400..=599).contains(&v)){return Err(invalid());}
    if let Some(details)=error.get("details") {
        if !committed && phase=="EXECUTION" && ascii_field(error,"code").as_deref()==Some("RECORD_REVISION_NOT_FOUND") {
            let body=command.get("body").ok_or_else(invalid)?;
            let actual=number(details,"actual_revision").ok_or_else(invalid)?;
            if prepared.action_id()!="structure.record.get" || body.get("revision_details")!=Some(&WireValue::Bool(true))
                || number(error,"http_status")!=Some(404) || details.object_len()!=Some(1)
                || !(1..=9_007_199_254_740_991).contains(&actual)
                || number(body,"revision").is_none_or(|requested|requested==actual || requested==0) {
                return Err(invalid());
            }
            return Ok(true);
        }
        if !committed&&phase=="EXECUTION"&&ascii_field(error,"code").as_deref()==Some("STALE_REVISION") {
            verify_action_conflict(details,command)?;
            return Ok(true);
        }
        if !committed && phase=="EXECUTION" && prepared.action_id()=="structure.protocol.upgrade"
            && ascii_field(error,"code").as_deref()==Some("PROTOCOL_UPGRADE_AUTHORITY_INCOMPATIBLE")
            && details.object_len()==Some(2)
            && matches!(ascii_field(details,"field").as_deref(),Some("manifest.role_conflicts"|"manifest.historical_role_conflicts"))
            && ascii_field(details,"constraint").as_deref()==Some("UNCHANGED_CROSS_GENERATION_CONFLICTS") {
            return Ok(true);
        }
        if phase!="AUTHORIZATION"||committed{return Err(invalid());}
        let WireValue::Object(fields)=details else{return Err(invalid());};
        for(key,value)in fields {
            let key=String::from_utf16(key).map_err(|_|invalid())?;
            match key.as_str(){
                "source" if value.as_string().as_deref()==Some("SERVICE")=>(),
                "actor_id" if value.as_string().as_deref()==Some(prepared.actor_id())=>(),
                "action_id" if value.as_string().as_deref()==Some(prepared.action_id())=>(),
                "execution_context_id"=>{
                    let text=value.as_string().ok_or_else(invalid)?;
                    if text.len()!=43||!text.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')){return Err(invalid());}
                },
                "reason"|"next_actor"|"next_action"|"business_action"|"required_capability"=>{
                    let text=value.as_string().ok_or_else(invalid)?;
                    if text.is_empty()||text.len()>120||!text.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'|b':'|b'/')){return Err(invalid());}
                },
                "grant_revision"|"communication_revision" if number(details,&key).is_some_and(|n|n<=9_007_199_254_740_991)=>(),
                _=>return Err(invalid()),
            }
        }
        for field in ["source","actor_id","action_id","reason","next_actor","next_action"]{if details.get(field).is_none(){return Err(invalid());}}
    }
    if committed&&(phase!="RESULT_ACCESS"||ascii_field(error,"code").as_deref()!=Some("OUTCOME_RECORDED_ACCESS_DENIED")||ascii_field(error,"recovery").as_deref()!=Some("REQUEST_ACCESS_AND_READ_ORIGINAL_OUTCOME")){return Err(invalid());}
    Ok(true)
}

fn verify_action_conflict(details:&WireValue,command:&WireValue)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    let body=command.get("body").ok_or_else(invalid)?;
    if ascii_field(command,"action_id").as_deref()!=Some("structure.action")
        ||body.get("revision_conflict_details")!=Some(&WireValue::Bool(true))
        ||!matches!(details.object_len(),Some(4|7)){return Err(invalid());}
    let context=ascii_field(body,"execution_context_id").or_else(||ascii_field(command,"instance_id"));
    if context.is_none()||ascii_field(details,"execution_context_id")!=context{return Err(invalid());}
    let revision=|field| match details.get(field) {
        Some(WireValue::Null)=>Ok(None),
        _=>number(details,field).filter(|value|*value<=9_007_199_254_740_991).map(Some).ok_or_else(invalid),
    };
    let expected=revision("expected_revision")?;
    let actual=revision("actual_revision")?;
    if details.object_len()==Some(7) {
        let field = |name| match details.get(name) {
            Some(WireValue::Null) => Ok(None),
            Some(_) => ascii_field(details,name).filter(|id| valid_token(id)).map(Some).ok_or_else(invalid),
            None => Err(invalid()),
        };
        let entity=field("entity_id")?;
        let expected_id=field("expected_record_id")?;
        let actual_id=field("actual_record_id")?;
        if ascii_field(details,"conflict_scope").as_deref()!=Some("RECORD_HEAD")
            || entity.is_none() || expected.is_some()!=expected_id.is_some() || actual.is_some()!=actual_id.is_some()
            || (expected==actual&&expected_id==actual_id)
        {
            return Err(invalid());
        }
        if let (Some(id), Some(revision)) = (expected_id,expected) {
            let Some(WireValue::Array(inputs))=command.get("exact_input_refs") else { return Err(invalid()); };
            if !inputs.iter().any(|input|ascii_field(input,"record_id").as_deref()==Some(id.as_str())&&number(input,"revision")==Some(revision)) {
                return Err(invalid());
            }
        }
    }
    let valid=match ascii_field(details,"conflict_scope").as_deref(){
        Some("INSTANCE_CONTROL")=>expected.is_some()&&actual.is_some()&&expected!=actual&&expected==number(command,"expected_instance_revision"),
        Some("EXECUTION_BINDING")=>actual.is_some()&&expected==number(body,"expected_binding_revision"),
        Some("GRANT")=>expected.is_some()&&actual.is_some()&&expected!=actual,
        Some("RECORD_HEAD")=>expected.is_some()||actual.is_some(),
        Some("WORKFLOW_STATE"|"WORKFLOW_ASSIGNEES")=>expected.is_none()&&actual.is_none(),
        _=>false,
    };
    if valid {Ok(())} else {Err(invalid())}
}

fn source_matches(source:&WireValue,author:&VerifiedStructureAuthorIntent)->bool {
    ascii_field(source,"actor_id").as_deref()==Some(author.actor_id())
        && ascii_field(source,"command_id").as_deref()==Some(author.command_id())
        && ascii_field(source,"intent_digest").as_deref()==Some(author.intent_digest())
}
fn source_author(source:&WireValue,prepared:&VerifiedPreparedCommand,proofs:Option<&AuthorProofContext>)->Result<VerifiedStructureAuthorIntent,VerifyWireReceiptError>{
    let jws=ascii_field(source,"author_intent").ok_or(VerifyWireReceiptError::Mismatch)?;
    let author=verify_structure_author_intent_with_proofs(&jws,prepared.audience_utf16(),proofs).map_err(|_|VerifyWireReceiptError::Invalid)?;
    if !source_matches(source,&author)
        || author.workspace_id().is_some_and(|ws|Some(ws)!=prepared.workspace_id())
        || author.workspace_id().is_none()&&author.action_id()!="structure.workspace.create" {return Err(VerifyWireReceiptError::Mismatch);}
    Ok(author)
}
fn record_author(record:&WireValue,author:&VerifiedStructureAuthorIntent,command:&WireValue,prepared:&VerifiedPreparedCommand)->Result<Option<WireValue>,VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    let source=record.get("source").ok_or_else(invalid)?;
    let query=command.get("body").ok_or_else(invalid)?;
    let union=prepared.action_id()=="structure.instance.records.read";
    let instance=if union{query.get("instance_id")}else{command.get("instance_id")}.ok_or_else(invalid)?;
    let protocol=if union{ascii_field(record,"protocol_digest")}else{prepared.protocol_digest().map(str::to_owned)};
    if !source_matches(source,author)||!matches!(author.action_id(),"structure.action"|"structure.checkpoint.records")||author.workspace_id()!=prepared.workspace_id()
        ||author.protocol_digest()!=protocol.as_deref()||author.command().get("instance_id")!=Some(instance)
        ||record.get("protocol_digest").is_some_and(|p|p.as_string().as_deref()!=protocol.as_deref()) {return Err(invalid());}
    let context=execution_context(record.get("execution_context_id"),instance)?;
    let authored_context=execution_context(author.command().get("body").and_then(|b|b.get("execution_context_id")),instance)?;
    if context!=authored_context||!union&&context!=execution_context(query.get("execution_context_id"),instance)? {return Err(invalid());}
    if matches!(prepared.action_id(),"structure.record.get"|"structure.publication.prepare.get") && (record.get("record_id")!=query.get("record_id")||record.get("revision")!=query.get("revision")){return Err(invalid());}
    if let Some(entity) = query.get("entity_id") {
        if record.get("entity_id") != Some(entity) {
            return Err(invalid());
        }
    }
    if query.get("schema").is_some_and(|schema|matches!(schema,WireValue::String(_))&&record.get("schema")!=Some(schema)){return Err(invalid());}
    let index=number(source,"record_index").filter(|i|*i<8).ok_or_else(invalid)?;
    let body=author.command().get("body").ok_or_else(invalid)?;
    let original_time=if author.action_id()=="structure.action"{crate::document_time::for_command(author.command(),index).map_err(|_|invalid())?}else{None};
    if !crate::document_time::matches_claim(source.get("document_time"),original_time.as_ref()){return Err(invalid());}
    if author.action_id()=="structure.checkpoint.records" {
        let Some(WireValue::Array(records))=body.get("records")else{return Err(invalid());};
        let selected=records.get(index as usize).ok_or_else(invalid)?;
        if records.len()>8||ascii_field(body,"action_id").as_deref()!=Some("checkpoint.import")
            ||ascii_field(source,"assurance").as_deref()!=Some("OWNER_ATTESTED_CONVERSION")
            ||["record_id","entity_id","revision","schema","structure"].iter().any(|field|!same_checkpoint_value(record.get(field),selected.get(field)))
            ||!same_checkpoint_value(source.get("legacy_source"),selected.get("legacy_source")) {return Err(invalid());}
    }
    let mut public_statement=None;
    if let Some(publication)=body.get("publication"){
        if author.action_id()!="structure.action"||ascii_field(publication,"disclosure").as_deref()!=Some("PUBLISH_ACTION_AND_SELECTED_RECORDS"){return Err(invalid());}
        let Some(WireValue::Array(entries))=publication.get("entries")else{return Err(invalid());};if entries.is_empty()||entries.len()>8{return Err(invalid());}
        let mut seen=std::collections::BTreeSet::new();for entry in entries{let at=number(entry,"record_index").filter(|i|*i<8).ok_or_else(invalid)?;if !seen.insert(at){return Err(invalid());}if at==index{let statement=entry.get("statement").ok_or_else(invalid)?;crate::public_output::for_command(statement,author.command(),index).map_err(|_|invalid())?;public_statement=Some(statement);}}
        if body.get("contents").is_some_and(|v|!matches!(v,WireValue::Array(items) if items.is_empty())){return Err(invalid());}
    }
    if record.get("public_statement").unwrap_or(&WireValue::Null)!=public_statement.unwrap_or(&WireValue::Null){return Err(invalid());}
    let mut expected=None;let mut indices=std::collections::BTreeSet::new();
    if let Some(contents)=body.get("contents"){
        let WireValue::Array(contents)=contents else{return Err(invalid());};if contents.len()>8{return Err(invalid());}
        for item in contents{
            let at=number(item,"record_index").filter(|i|*i<8).ok_or_else(invalid)?;
            if !indices.insert(at){return Err(invalid());}
            if at==index{expected=Some(item.get("body").ok_or_else(invalid)?);}
        }
    }
    let actual=record.get("sealed_content").ok_or_else(invalid)?;
    if actual.as_utf16().is_some_and(|value| value.iter().copied().eq(SIGNED_AUTHOR_CONTENT.encode_utf16())) {
        if !matches!(prepared.action_id(), "structure.instance.records.read" | "structure.records.read") {
            return Err(invalid());
        }
        let body = expected.filter(|value| matches!(value, WireValue::Object(_))).ok_or_else(invalid)?;
        return Ok(Some(body.clone()));
    }
    if let Some(expected)=expected {
        if canonical_wire_value(expected,Path::KERNEL).map_err(|_|invalid())?!=canonical_wire_value(actual,Path::KERNEL).map_err(|_|invalid())? {return Err(invalid());}
    }else if !matches!(actual,WireValue::Null){return Err(invalid());}
    Ok(None)
}
fn execution_context(value:Option<&WireValue>,instance:&WireValue)->Result<String,VerifyWireReceiptError>{
    let selected=value.unwrap_or(instance).as_string().filter(|s|valid_token(s)).ok_or(VerifyWireReceiptError::Mismatch)?;Ok(selected)
}
fn same_checkpoint_value(left:Option<&WireValue>,right:Option<&WireValue>)->bool{
    match(left,right){(Some(left),Some(right))=>match(canonical_wire_value(left,Path::KERNEL),canonical_wire_value(right,Path::KERNEL)){
        (Ok(left),Ok(right))=>left==right,_=>false,
    },_=>false}
}
fn verify_workspace_deletion(job:&WireValue,result:&WireValue,command:&WireValue,prepared:&VerifiedPreparedCommand,listing:bool,proofs:Option<&AuthorProofContext>)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    let workspace=ascii_field(job,"workspace_id").filter(|v|valid_token(v)).ok_or_else(invalid)?;
    let owner=ascii_field(job,"owner_id").ok_or_else(invalid)?;
    let id=ascii_field(job,"command_id").filter(|v|valid_token(v)).ok_or_else(invalid)?;
    let status=ascii_field(job,"status").ok_or_else(invalid)?;
    let created=number(job,"created_at").ok_or_else(invalid)?;
    if owner!=prepared.actor_id()||!listing&&Some(workspace.as_str())!=prepared.workspace_id()
        ||ascii_field(job,"kind").as_deref()!=Some("WORKSPACE_DELETE")||ascii_field(job,"job_id").as_deref()!=Some(id.as_str())
        ||!matches!(status.as_str(),"ORDERED"|"APPLIED"|"VERIFICATION_BLOCKED")||number(job,"removed_rows").is_none()
        ||status=="APPLIED"&&(ascii_field(job,"phase").as_deref()!=Some("DONE")||number(job,"completed_at").is_none_or(|time|time<created))
        ||status=="ORDERED"&&!matches!(job.get("completed_at"),Some(WireValue::Null))
        ||status!="APPLIED"&&ascii_field(job,"phase").as_deref()==Some("DONE"){return Err(invalid());}
    let initial=prepared.action_id()=="structure.workspace.delete";
    if initial&&id!=prepared.command_id()||!initial&&!listing&&command.get("body").and_then(|b|ascii_field(b,"command_id")).as_deref()!=Some(id.as_str()){return Err(invalid());}
    let author=if initial{
        verify_original_structure_intent(&ascii_field(result,"author_intent").ok_or_else(invalid)?,prepared,proofs)?
    }else{
        let source=job.get("source").ok_or_else(invalid)?;
        if matches!(source,WireValue::Null){return if status=="VERIFICATION_BLOCKED"&&ascii_field(job,"source_verification").as_deref()==Some("BLOCKED"){Ok(())}else{Err(invalid())};}
        let proof=verify_structure_author_intent_with_proofs(&ascii_field(source,"author_intent").ok_or_else(invalid)?,prepared.audience_utf16(),proofs).map_err(|_|VerifyWireReceiptError::Invalid)?;
        if !source_matches(source,&proof){return Err(invalid());}proof
    };
    let original=author.command();let body=original.get("body").ok_or_else(invalid)?;
    if author.action_id()!="structure.workspace.delete"||author.actor_id()!=owner||author.workspace_id()!=Some(workspace.as_str())
        ||author.protocol_digest().is_some()||!matches!(original.get("instance_id"),Some(WireValue::Null))
        ||ascii_field(body,"confirm_workspace_id").as_deref()!=Some(workspace.as_str())
        ||author.command_id()!=id||ascii_field(job,"intent_digest").as_deref()!=Some(author.intent_digest())
        ||job.get("base_revision")!=original.get("expected_workspace_revision") {return Err(invalid());}
    Ok(())
}

fn verify_availability(value:&WireValue,actor:&str,active:bool,now:u64)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    let revision=number(value,"revision").ok_or_else(invalid)?;
    if number(value,"evaluated_at")!=Some(now){return Err(invalid());}
    let declared=ascii_field(value,"declared_state");
    if let Some(state)=declared.as_deref(){
        if !matches!(state,"AVAILABLE"|"NOT_ACCEPTING"|"UNKNOWN")||revision==0||ascii_field(value,"reported_by").as_deref()!=Some(actor){return Err(invalid());}
        let at=number(value,"declared_at").filter(|at|*at<=now).ok_or_else(invalid)?;
        if state=="UNKNOWN"{
            if !matches!(value.get("expires_at"),Some(WireValue::Null)){return Err(invalid());}
        }else{
            let expires=number(value,"expires_at").ok_or_else(invalid)?;
            if expires<=at||at.checked_add(86_400_000).is_none_or(|max|expires>max){return Err(invalid());}
        }
    }else if !matches!(value.get("declared_state"),Some(WireValue::Null))||revision!=0||["reported_by","declared_at","expires_at"].iter().any(|k|!matches!(value.get(k),Some(WireValue::Null))){return Err(invalid());}
    let reason=if !active{Some("MEMBERSHIP_INACTIVE")}else if declared.is_none(){Some("UNDECLARED")}else if declared.as_deref()!=Some("UNKNOWN")&&number(value,"expires_at").is_none_or(|at|at<=now){Some("EXPIRED")}else{None};
    let expected=if reason.is_some(){"UNKNOWN"}else{declared.as_deref().unwrap_or("UNKNOWN")};
    if ascii_field(value,"state").as_deref()!=Some(expected)||ascii_field(value,"reason").as_deref()!=reason||reason.is_none()&&!matches!(value.get("reason"),Some(WireValue::Null)){return Err(invalid());}
    Ok(())
}

fn verify_member_directory(result:&WireValue,command:&WireValue,prepared:&VerifiedPreparedCommand)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    let body=command.get("body").ok_or_else(invalid)?;
    if let Some(requested)=body.get("actor_ids") {
        let WireValue::Array(requested)=requested else{return Err(invalid());};
        if ["actor_id","membership_id","name","cursor","limit"].iter().any(|field|body.get(field).is_some()){return Err(invalid());}
        let actors=exact_actor_ids(requested)?;
        let Some(WireValue::Array(members))=result.get("members")else{return Err(invalid());};
        let Some(WireValue::Array(missing))=result.get("missing_actor_ids")else{return Err(invalid());};
        if result.get("next_cursor")!=Some(&WireValue::Null)||members.len()+missing.len()!=actors.len()||number(result,"observed_at").is_none(){return Err(invalid());}
        let missing=missing.iter().map(|value|value.as_string().filter(|id|actors.contains(id)).ok_or_else(invalid)).collect::<Result<Vec<_>,_>>()?;
        if missing.iter().collect::<std::collections::BTreeSet<_>>().len()!=missing.len()||missing!=actors.iter().filter(|actor|missing.contains(actor)).cloned().collect::<Vec<_>>(){return Err(invalid());}
        let mut rows=members.iter();
        for actor in actors.iter().filter(|actor|!missing.contains(actor)) {
            let member=rows.next().ok_or_else(invalid)?;if ascii_field(member,"actor_id").as_ref()!=Some(actor){return Err(invalid());}
            let mut single=command.clone();let WireValue::Object(command_fields)=&mut single else{return Err(invalid());};
            let body=command_fields.iter_mut().find(|(key,_)|key.iter().copied().eq("body".encode_utf16())).map(|(_,value)|value).ok_or_else(invalid)?;
            let WireValue::Object(fields)=body else{return Err(invalid());};
            fields.retain(|(key,_)|!key.iter().copied().eq("actor_ids".encode_utf16()));fields.push(("actor_id".encode_utf16().collect(),WireValue::String(actor.encode_utf16().collect())));
            let page=WireValue::Object(vec![("members".encode_utf16().collect(),WireValue::Array(vec![member.clone()])),("observed_at".encode_utf16().collect(),result.get("observed_at").cloned().ok_or_else(invalid)?)]);
            verify_member_directory(&page,&single,prepared)?;
        }
        return Ok(());
    }
    if prepared.action_id()=="structure.member.availability.set" {
        let value=result.get("availability").ok_or_else(invalid)?;
        let now=number(value,"evaluated_at").ok_or_else(invalid)?;
        verify_availability(value,prepared.actor_id(),true,now)?;
        if ascii_field(result,"actor_id").as_deref()!=Some(prepared.actor_id())||result.get("membership_id")!=body.get("membership_id")
            ||number(value,"revision")!=number(body,"expected_availability_revision").and_then(|n|n.checked_add(1))
            ||value.get("declared_state")!=body.get("state")||number(value,"declared_at")!=Some(now){return Err(invalid());}
        if ascii_field(body,"state").as_deref()!=Some("UNKNOWN")&&number(value,"expires_at")!=now.checked_add(number(body,"valid_for_ms").unwrap_or(3_600_000)){return Err(invalid());}
        return Ok(());
    }
    if prepared.action_id()=="structure.member.name.set" {
        if ascii_field(result,"actor_id").as_deref()!=Some(prepared.actor_id())
            || result.get("membership_id")!=body.get("membership_id") || result.get("name")!=body.get("name")
            || number(result,"workspace_revision")!=number(command,"expected_workspace_revision").and_then(|n|n.checked_add(1)) {return Err(invalid());}
        return Ok(());
    }
    let WireValue::Array(members)=result.get("members").ok_or_else(invalid)? else{return Err(invalid());};
    if members.len()>number(body,"limit").unwrap_or(16).min(32) as usize {return Err(invalid());}
    let mut seen=std::collections::BTreeSet::new();
    let view=ascii_field(body,"view").unwrap_or_else(||"BASIC".into());
    for member in members {
        let actor=ascii_field(member,"actor_id").filter(|v|valid_token(v)).ok_or_else(invalid)?;
        // The signed service cursor owns SQL collation/order. Bind every row
        // and reject duplicates without inventing a byte-order wire contract.
        if !seen.insert(actor.clone())
            || ascii_field(member,"membership_id").is_none_or(|v|!valid_token(&v))
            || body.get("actor_id").and_then(WireValue::as_string).is_some_and(|wanted|wanted!=actor)
            || body.get("membership_id").and_then(WireValue::as_string).is_some() && member.get("membership_id")!=body.get("membership_id")
            || ascii_field(member,"state")!=Some(ascii_field(body,"state").unwrap_or_else(||"ACTIVE".into()))
            || !matches!(member.get("access_active"),Some(WireValue::Bool(_))) {return Err(invalid());}
        if let Some(availability)=member.get("availability"){
            if ascii_field(availability,"reason").as_deref()==Some("HIDDEN_BY_WORKSPACE_POLICY") {
                let WireValue::Object(fields)=availability else{return Err(invalid());};
                if actor==prepared.actor_id()||fields.len()!=2||ascii_field(availability,"state").as_deref()!=Some("UNKNOWN")||fields.iter().any(|(key,_)|!["state","reason"].iter().any(|name|key.iter().copied().eq(name.encode_utf16()))){return Err(invalid());}
            } else {verify_availability(availability,&actor,matches!(member.get("access_active"),Some(WireValue::Bool(true))),number(result,"observed_at").ok_or_else(invalid)?)?;}
        }
        match member.get("name") {
            Some(WireValue::Null)=>(),
            Some(value)=>{let name=value.as_string().filter(|v|!v.is_empty()&&v.encode_utf16().count()<=80&&v.len()<=256&&v.trim()==v&&!valid_token(v)&&!v.chars().any(char::is_control)).ok_or_else(invalid)?;
                if body.get("name").and_then(WireValue::as_string).is_some_and(|wanted|wanted!=name){return Err(invalid());}},
            None if view=="BASIC"=>(),
            _=>return Err(invalid()),
        }
        if body.get("name").and_then(WireValue::as_string).is_some() && member.get("name")!=body.get("name"){return Err(invalid());}
        if view!="BASIC" {
            let receiving=member.get("receiving").ok_or_else(invalid)?;
            if !matches!(ascii_field(receiving,"state").as_deref(),Some("REALTIME"|"QUEUED"|"NOT_ENABLED"|"UNCONFIRMED"))
                || number(receiving,"observed_at")!=number(result,"observed_at")
                || !matches!(ascii_field(receiving,"execution").as_deref(),Some("IDLE"|"BUSY"|"WAITING_APPROVAL"|"UNKNOWN"|"OFFLINE")) {return Err(invalid());}
            let WireValue::Object(fields)=receiving else{return Err(invalid());};
            if fields.iter().any(|(key,_)|!["state","observed_at","execution","reason","connections"].iter().any(|name|key.iter().copied().eq(name.encode_utf16()))){return Err(invalid());}
            if let Some(connections)=receiving.get("connections"){
                let WireValue::Object(fields)=connections else{return Err(invalid());};
                let open=number(connections,"open_connections").filter(|n|*n<=9_007_199_254_740_991).ok_or_else(invalid)?;
                let devices=number(connections,"devices").ok_or_else(invalid)?;
                let reason=if open>0{"BROWSER_CONNECTION_OBSERVED"}else{"BROWSER_CONNECTION_UNCONFIRMED"};
                if fields.len()!=5||fields.iter().any(|(key,_)|!["open_connections","devices","scope","assurance","observed_at"].iter().any(|name|key.iter().copied().eq(name.encode_utf16())))
                    ||devices>open||(open==0)!=(devices==0)||number(connections,"observed_at")!=number(result,"observed_at")
                    ||ascii_field(connections,"scope").as_deref()!=Some("THIS_SERVICE_PROCESS")||ascii_field(connections,"assurance").as_deref()!=Some("SERVICE_OBSERVED_OPEN_CONNECTIONS")
                    ||ascii_field(receiving,"state").as_deref()!=Some("UNCONFIRMED")||ascii_field(receiving,"execution").as_deref()!=Some("UNKNOWN")||ascii_field(receiving,"reason").as_deref()!=Some(reason){return Err(invalid());}
            }
            if ascii_field(receiving,"reason").as_deref()==Some("HIDDEN_BY_WORKSPACE_POLICY")&&(actor==prepared.actor_id()||ascii_field(receiving,"state").as_deref()!=Some("UNCONFIRMED")||ascii_field(receiving,"execution").as_deref()!=Some("UNKNOWN")){return Err(invalid());}
        }
        if view=="DELIVERY" {
            match member.get("delivery") {
                Some(WireValue::Null)=>(),
                Some(address)=>if ascii_field(address,"mailbox_id").is_none_or(|v|!valid_token(&v))||address.get("membership_id")!=member.get("membership_id"){return Err(invalid());},
                None=>return Err(invalid()),
            }
        } else if member.get("delivery").is_some(){return Err(invalid());}
    }
    Ok(())
}

// Presence compaction never replaces the independently paged business cursor.
fn verify_presence_reset(result: &WireValue, command: &WireValue, prepared: &VerifiedPreparedCommand) -> Result<(), VerifyWireReceiptError> {
    let invalid = || VerifyWireReceiptError::Mismatch;
    let body = command.get("body").ok_or_else(invalid)?;
    let reset = result.get("presence_reset");
    let mode = ascii_field(body, "presence_replay");
    if mode.is_none() {
        return if reset.is_none() && body.get("presence_checkpoint").is_none() { Ok(()) } else { Err(invalid()) };
    }
    if mode.as_deref() != Some("SNAPSHOT_V1") { return Err(invalid()); }
    let frontier = result.get("frontier").ok_or_else(invalid)?;
    let upper = number(frontier, "upper_sequence").ok_or_else(invalid)?;
    let checkpoint = number(result, "checkpoint").filter(|at| *at <= upper).ok_or_else(invalid)?;
    let prior_presence = if body.get("presence_checkpoint").is_some() { number(body,"presence_checkpoint").ok_or_else(invalid)? } else { 0 };
    let snapshot_checkpoint = if frontier.get("presence_snapshot_checkpoint").is_some() { number(frontier,"presence_snapshot_checkpoint").ok_or_else(invalid)? } else { 0 };
    if snapshot_checkpoint < prior_presence { return Err(invalid()); }
    let after = if body.get("after_sequence").is_some() { Some(number(body,"after_sequence").filter(|at|*at<=checkpoint).ok_or_else(invalid)?) } else {None};
    if body.get("cursor").is_some() && after.is_some() { return Err(invalid()); }
    match result.get("next_cursor") {
        Some(WireValue::Null) if checkpoint == upper => (),
        Some(value) if value.as_string().is_some_and(|cursor|!cursor.is_empty()) => (),
        _ => return Err(invalid()),
    }
    let Some(WireValue::Array(events)) = result.get("events") else { return Err(invalid()); };
    let mut last = after;
    for event in events {
        let seq = number(event,"sequence").filter(|seq|*seq<=checkpoint && last.is_none_or(|prev|*seq>prev)).ok_or_else(invalid)?;
        last = Some(seq);
    }
    let Some(reset) = reset else { return Ok(()); };
    let pruned = number(reset,"pruned_through_sequence").filter(|at|*at>0).ok_or_else(invalid)?;
    let snapshot_at = number(reset,"snapshot_checkpoint").ok_or_else(invalid)?;
    if reset.object_len()!=Some(8) || command.get("instance_id")!=Some(&WireValue::Null)
        || ascii_field(result,"workspace_id").as_deref()!=prepared.workspace_id()
        || ascii_field(reset,"kind").as_deref()!=Some("communication.member.presence.changed")
        || ascii_field(reset,"reason").as_deref()!=Some("PRESENCE_HISTORY_COMPACTED")
        || ascii_field(reset,"business_replay").as_deref()!=Some("CONTINUE_ORIGINAL_CURSOR")
        || snapshot_at!=snapshot_checkpoint || snapshot_at<upper || pruned>snapshot_at
        || prior_presence>=pruned || after.is_some_and(|at|at>=pruned)
        || after.is_none() && body.get("cursor").is_none() { return Err(invalid()); }
    let resume=reset.get("resume").ok_or_else(invalid)?;
    if resume.object_len()!=Some(2) || number(resume,"after_sequence")!=Some(snapshot_at)
        || ascii_field(resume,"presence_replay").as_deref()!=Some("SNAPSHOT_V1") { return Err(invalid()); }
    let snapshot=reset.get("snapshot").ok_or_else(invalid)?;
    if snapshot.object_len()!=Some(5) || snapshot.get("workspace_id")!=result.get("workspace_id")
        || number(snapshot,"observed_at").is_none()
        || snapshot.get("frontier").and_then(|f|number(f,"workspace_revision")).is_none() { return Err(invalid()); }
    let synthetic_body=WireValue::Object(vec![
        ("profile".encode_utf16().collect(),WireValue::String(crate::structure_execution::PROFILE.encode_utf16().collect())),
        ("view".encode_utf16().collect(),WireValue::String("COLLABORATION".encode_utf16().collect())),
        ("limit".encode_utf16().collect(),WireValue::Number(32.0)),
    ]);
    let mut synthetic=command.clone();
    let WireValue::Object(fields)=&mut synthetic else { return Err(invalid()); };
    let target=fields.iter_mut().find(|(name,_)|name.iter().copied().eq("body".encode_utf16())).ok_or_else(invalid)?;
    target.1=synthetic_body.clone();
    verify_member_directory(snapshot,&synthetic,prepared)?;
    match snapshot.get("next_cursor") {
        Some(WireValue::Null) if reset.get("snapshot_request")==Some(&WireValue::Null) => (),
        Some(cursor) if cursor.as_string().is_some_and(|value|!value.is_empty()) => {
            let next=reset.get("snapshot_request").ok_or_else(invalid)?;
            let mut expected=synthetic_body;
            let WireValue::Object(fields)=&mut expected else { unreachable!() };
            fields.push(("cursor".encode_utf16().collect(),cursor.clone()));
            // Object key order is not semantic for a signed structured result.
            if next.object_len()!=Some(2) || ascii_field(next,"action").as_deref()!=Some("structure.members.read")
                || next.get("body").is_none_or(|body|body.object_len()!=Some(4) || fields.iter().any(|(name,value)|body.get(&String::from_utf16_lossy(name))!=Some(value))) { return Err(invalid()); }
        },
        _ => return Err(invalid()),
    }
    Ok(())
}

fn verify_protocol_stats(result: &WireValue, command: &WireValue) -> Result<(), VerifyWireReceiptError> {
    let invalid = || VerifyWireReceiptError::Mismatch;
    let body = command.get("body").ok_or_else(invalid)?;
    let selected = body.get("execution_context_id").or_else(|| command.get("instance_id")).ok_or_else(invalid)?;
    let group = ascii_field(body, "group_by").ok_or_else(invalid)?;
    if !matches!(group.as_str(), "object" | "dependency")
        || ascii_field(result, "group_by").as_deref() != Some(&group)
        || result.get("workspace_id") != command.get("workspace_id")
        || result.get("instance_id") != command.get("instance_id")
        || result.get("protocol_digest") != command.get("protocol_digest")
        || result.get("execution_context_id") != Some(selected)
    {
        return Err(invalid());
    }
    let interval = match ascii_field(body, "window").as_deref().unwrap_or("7d") {
        "24h" => 86_400_000,
        "7d" => 604_800_000,
        "30d" => 2_592_000_000,
        _ => return Err(invalid()),
    };
    let window = result.get("window").ok_or_else(invalid)?;
    let start = number(window, "from").ok_or_else(invalid)?;
    let end = number(window, "to").ok_or_else(invalid)?;
    if end.checked_sub(start) != Some(interval) {
        return Err(invalid());
    }
    let Some(WireValue::Array(rows)) = result.get("rows") else { return Err(invalid()); };
    let limit = number(body, "limit").unwrap_or(16);
    if !(1..=50).contains(&limit) || rows.len() > limit as usize {
        return Err(invalid());
    }
    match result.get("next_cursor") {
        Some(WireValue::Null) => (),
        Some(value) if rows.len() == limit as usize && value.as_string().is_some_and(|s| !s.is_empty()) => (),
        _ => return Err(invalid()),
    }
    let coverage = result.get("coverage").ok_or_else(invalid)?;
    let upper = number(coverage, "as_of_sequence").ok_or_else(invalid)?;
    let projected = number(coverage, "projection_revision").ok_or_else(invalid)?;
    let through = number(coverage, "covered_through").ok_or_else(invalid)?;
    if projected > through || through > upper || number(coverage, "observed_submissions").is_none_or(|n| n > 4096) {
        return Err(invalid());
    }
    let refusals = coverage.get("refusal_coverage").ok_or_else(invalid)?;
    let count = number(refusals, "observed_refusals").ok_or_else(invalid)?;
    let refusal_frontier = number(refusals, "as_of_sequence").ok_or_else(invalid)?;
    if refusals.object_len() != Some(5) || count > 128 || count > refusal_frontier
        || ascii_field(refusals, "visibility").as_deref() != Some("OWN_DURABLE_OPERATIONS")
    {
        return Err(invalid());
    }
    for (scope, allowed) in [
        (coverage, ["HISTORY_READ_LIMIT", "PROJECTION_BEHIND"]),
        (refusals, ["REFUSAL_READ_LIMIT", "REFUSAL_BACKFILL_BEHIND"]),
    ] {
        let Some(WireValue::Array(omissions)) = scope.get("omissions") else { return Err(invalid()); };
        let mut reasons = std::collections::BTreeSet::new();
        for reason in omissions {
            let reason = reason.as_string().ok_or_else(invalid)?;
            if !allowed.contains(&reason.as_str()) || !reasons.insert(reason) {
                return Err(invalid());
            }
        }
        let expected = if reasons.is_empty() { "COMPLETE_VISIBLE_HISTORY" } else { "BOUNDED_SAMPLE" };
        if ascii_field(scope, "history").as_deref() != Some(expected) {
            return Err(invalid());
        }
    }
    Ok(())
}

#[cfg(test)]
mod protocol_stats_tests {
    use super::*;
    use serde_json::json;

    fn parse(value: serde_json::Value) -> WireValue {
        parse_wire_json_bounded(value.to_string().as_bytes(), 20, 8192).unwrap()
    }

    #[test]
    fn stats_binds_the_selected_scope_and_verifies_each_sample_boundary() {
        let workspace = "W".repeat(43);
        let instance = "I".repeat(43);
        let protocol = "a".repeat(64);
        let command = parse(json!({"workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,
            "body":{"group_by":"object","limit":50,"window":"7d"}}));
        let result = json!({"workspace_id":workspace,"instance_id":instance,"execution_context_id":instance,
            "protocol_digest":protocol,"group_by":"object","window":{"from":1000,"to":604801000},
            "rows":[],"next_cursor":null,"coverage":{"history":"BOUNDED_SAMPLE","as_of_sequence":4200,
                "projection_revision":4200,"covered_through":4200,"observed_submissions":4096,
                "omissions":["HISTORY_READ_LIMIT"],"refusal_coverage":{"history":"COMPLETE_VISIBLE_HISTORY",
                    "as_of_sequence":2,"observed_refusals":2,"visibility":"OWN_DURABLE_OPERATIONS","omissions":[]}}});
        assert!(verify_protocol_stats(&parse(result.clone()), &command).is_ok());
        for (path, bad) in [
            ("/coverage/observed_submissions", json!(4097)),
            ("/coverage/covered_through", json!(4199)),
            ("/coverage/refusal_coverage/observed_refusals", json!(3)),
            ("/coverage/refusal_coverage/visibility", json!("ALL_MEMBERS")),
            ("/coverage/refusal_coverage/omissions", json!(["REFUSAL_BACKFILL_BEHIND"])),
            ("/execution_context_id", json!("X".repeat(43))),
            ("/window/from", json!(1001)),
        ] {
            let mut altered = result.clone();
            *altered.pointer_mut(path).unwrap() = bad;
            assert!(verify_protocol_stats(&parse(altered), &command).is_err(), "{path}");
        }
    }
}

fn verify_structure_read_authors(result:&WireValue,command:&WireValue,prepared:&VerifiedPreparedCommand,key:&str,proofs:Option<&AuthorProofContext>,record_bodies:&mut Vec<(usize,WireValue)>)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    match prepared.action_id(){
        "structure.stats.read"=>verify_protocol_stats(result,command),
        "structure.record.relations.read"=>{
            let query=command.get("body").ok_or_else(invalid)?;
            let selected=query.get("execution_context_id").unwrap_or(command.get("instance_id").ok_or_else(invalid)?);
            if result.get("instance_id")!=command.get("instance_id")||result.get("execution_context_id")!=Some(selected)||result.get("protocol_digest")!=command.get("protocol_digest")||result.get("record_id")!=query.get("record_id")||result.get("revision")!=query.get("revision")||ascii_field(result,"consistency").as_deref()!=Some("LIVE_KEYSET"){return Err(invalid());}
            let Some(WireValue::Array(edges))=result.get("relations") else{return Err(invalid());};
            if edges.len()>number(query,"limit").unwrap_or(16) as usize||edges.len()>32{return Err(invalid());}
            let direction=ascii_field(query,"direction").unwrap_or_else(||"OUTGOING".into());
            if !matches!(direction.as_str(),"OUTGOING"|"INCOMING")||ascii_field(result,"direction").as_ref()!=Some(&direction){return Err(invalid());}
            let mut seen=std::collections::BTreeSet::new();
            for edge in edges{
                let kind=ascii_field(edge,"kind").filter(|value|!value.is_empty()&&value.len()<=480).ok_or_else(invalid)?;
                let source=edge.get("source").ok_or_else(invalid)?;let target=edge.get("target").ok_or_else(invalid)?;
                for record in [source,target]{
                    for field in ["instance_id","execution_context_id","entity_id","record_id"]{if ascii_field(record,field).is_none_or(|value|!valid_token(&value)){return Err(invalid());}}
                    if ascii_field(record,"protocol_digest").is_none_or(|value|!valid_digest(&value))||number(record,"revision").is_none_or(|value|value==0)||ascii_field(record,"schema").is_none_or(|value|value.is_empty()||value.len()>480)||!matches!(ascii_field(record,"state").as_deref(),Some("READABLE"|"WITHDRAWN")){return Err(invalid());}
                }
                let focus=if direction=="OUTGOING"{source}else{target};
                if focus.get("record_id")!=query.get("record_id")||focus.get("revision")!=query.get("revision")||focus.get("instance_id")!=command.get("instance_id")||focus.get("execution_context_id")!=Some(selected)||focus.get("protocol_digest")!=command.get("protocol_digest")||ascii_field(focus,"state").as_deref()!=Some("READABLE"){return Err(invalid());}
                if !seen.insert((kind,ascii_field(source,"record_id"),ascii_field(target,"record_id"),number(target,"revision"))){return Err(invalid());}
            }
            match result.get("next_cursor"){Some(WireValue::Null)=>Ok(()),Some(value) if value.as_string().is_some_and(|cursor|!cursor.is_empty()&&cursor.len()<=8192)=>Ok(()),_=>Err(invalid())}
        },
        "structure.members.read"|"structure.member.name.set"|"structure.member.availability.set"=>verify_member_directory(result,command,prepared),
        "structure.workspace.delete"|"structure.workspace.deletion.get"=>{
            if ascii_field(result,"status").as_deref()==Some("REJECTED_NO_EFFECT"){return Ok(());}
            verify_workspace_deletion(result.get("deletion").ok_or_else(invalid)?,result,command,prepared,false,proofs)
        },
        "structure.workspace.deletions.read"=>{
            let WireValue::Array(jobs)=result.get("deletions").ok_or_else(invalid)? else{return Err(invalid());};
            if jobs.len()>32||prepared.workspace_id().is_some(){return Err(invalid());}
            let mut previous:Option<String>=None;for job in jobs{
                let workspace=ascii_field(job,"workspace_id").ok_or_else(invalid)?;if previous.as_ref().is_some_and(|old|old>=&workspace){return Err(invalid());}previous=Some(workspace);
                if command.get("body").and_then(|b|ascii_field(b,"view")).as_deref()!=Some("HISTORY")&&ascii_field(job,"status").as_deref()==Some("APPLIED"){return Err(invalid());}
                verify_workspace_deletion(job,result,command,prepared,true,proofs)?;
            }Ok(())
        },
        "structure.operations.read"=>verify_structure_operations(result,command,prepared,proofs),
        "structure.maintenance.rebuild"|"structure.maintenance.get"|"structure.maintenance.cancel"=>verify_structure_maintenance(result,command,prepared,proofs),
        "structure.publication.policy.get"=>{
            let policy=result.get("policy").ok_or_else(invalid)?;if matches!(policy,WireValue::Null){return Ok(());}
            let author=source_author(policy.get("source").ok_or_else(invalid)?,prepared,proofs)?;let body=author.command().get("body").ok_or_else(invalid)?;
            if author.action_id()!="structure.publication.policy.set"||author.workspace_id()!=prepared.workspace_id()||author.protocol_digest()!=prepared.protocol_digest()||author.command().get("instance_id")!=command.get("instance_id")||number(body,"expected_policy_revision").and_then(|v|v.checked_add(1))!=number(policy,"revision")||body.get("state")!=policy.get("state")||body.get("actions")!=policy.get("actions"){return Err(invalid());}Ok(())
        },
        "structure.record.get"|"structure.publication.prepare.get"=>{
            let metadata=result.get("source").ok_or_else(invalid)?;
            let mut source=Vec::new();for field in ["actor_id","command_id","intent_digest"]{source.push((field.encode_utf16().collect(),metadata.get(field).cloned().ok_or_else(invalid)?));}
            source.push(("author_intent".encode_utf16().collect(),result.get("author_intent").cloned().ok_or_else(invalid)?));
            record_author(result,&source_author(&WireValue::Object(source),prepared,proofs)?,command,prepared).map(|_|())
        }
        "structure.grant.get"=>verify_structure_grant(result,command,prepared,proofs),
        action @ ("structure.records.read"|"structure.instance.records.read"|"structure.events.read")=>{
            if action=="structure.events.read" {verify_presence_reset(result,command,prepared)?;}
            let WireValue::Object(sources)=result.get("sources").ok_or_else(invalid)? else{return Err(invalid());};
            let WireValue::Array(items)=result.get(if action=="structure.events.read"{"events"}else{"records"}).ok_or_else(invalid)? else{return Err(invalid());};
            if sources.len()>32||items.len()>32||prepared.workspace_id().is_none(){return Err(invalid());}
            if command.get("body").and_then(|body| body.get("entity_id")).is_some()
                && (items.len() > 1 || result.get("next_cursor") != Some(&WireValue::Null))
            {
                return Err(invalid());
            }
            let mut authors=std::collections::BTreeMap::new();let mut observations=std::collections::BTreeMap::new();
            for (name,source) in sources{
                let name=String::from_utf16(name).map_err(|_|invalid())?;
                if action=="structure.events.read"&&ascii_field(source,"assurance").as_deref()==Some("SERVICE_ATTESTED_EVENT"){
                    if source.object_len()!=Some(3){return Err(invalid())}
                    let event=source.get("event").ok_or_else(invalid)?;let receipt=ascii_field(source,"event_receipt").ok_or_else(invalid)?;
                    crate::communication::verify_workspace_event(event,&receipt,prepared.audience_utf16(),prepared.workspace_id().ok_or_else(invalid)?,key).map_err(|_|invalid())?;
                    let event_source=event.get("source").ok_or_else(invalid)?;
                    if ascii_field(event_source,"origin").as_deref()!=Some("SERVICE_OBSERVATION")||!matches!(ascii_field(event,"kind").as_deref(),Some("communication.member.presence.changed"|"structure.member.availability.changed")){return Err(invalid())}
                    let expected=crate::crypto::sha256_hex(format!(r#"["{}","{}","{}"]"#,ascii_field(event,"actor_id").ok_or_else(invalid)?,prepared.workspace_id().ok_or_else(invalid)?,ascii_field(event_source,"command_id").ok_or_else(invalid)?).as_bytes());
                    if name!=expected{return Err(invalid())}observations.insert(name,event);continue;
                }
                let author=if action=="structure.events.read"{
                    let jws=ascii_field(source,"author_intent").ok_or_else(invalid)?;
                    let author=crate::prepared_command::verify_event_source_intent_with_proofs(&jws,prepared.audience_utf16(),proofs).map_err(|_|invalid())?;
                    if !source_matches(source,&author)||author.workspace_id().is_some_and(|ws|Some(ws)!=prepared.workspace_id())||author.workspace_id().is_none()&&author.action_id()!="structure.workspace.create"{return Err(invalid())}author
                }else{source_author(source,prepared,proofs)?};
                let expected=if action=="structure.events.read" {
                    crate::crypto::sha256_hex(format!(r#"["{}","{}","{}"]"#,author.actor_id(),author.workspace_id().unwrap_or("-"),author.command_id()).as_bytes())
                }else{format!("{}:{}",author.actor_id(),author.command_id())};
                if name!=expected{return Err(invalid());}
                authors.insert(name,author);
            }
            let mut used=std::collections::BTreeSet::new();
            for (index,item) in items.iter().enumerate(){
                let source_key=ascii_field(item,"source_key").ok_or_else(invalid)?;
                used.insert(source_key.clone());
                if let Some(author)=authors.get(&source_key){
                    if action!="structure.events.read" {
                        if let Some(body)=record_author(item,author,command,prepared)? {record_bodies.push((index,body));}
                    }else{event_author(item,author,command)?;}
                }else{
                    let event=observations.get(&source_key).ok_or_else(invalid)?;
                    for field in ["actor_id","kind","instance_id","execution_context_id","protocol_digest"]{if item.get(field)!=event.get(field){return Err(invalid())}}
                    let kind=ascii_field(event,"kind").ok_or_else(invalid)?;
                    let action=item.get("summary").and_then(|v|ascii_field(v,"action_id")).ok_or_else(invalid)?;
                    // Presence pulses are service observations, not authored
                    // business commands. Expiry observations use the event kind.
                    if number(item,"sequence")!=number(event,"sequence")||number(item,"created_at")!=number(event,"observed_at")
                        ||item.get("record_id")!=Some(&WireValue::Null)||command.get("instance_id")!=Some(&WireValue::Null)
                        ||action!=kind&&!(kind=="communication.member.presence.changed"&&action=="structure.mailbox.pulse"){return Err(invalid())}
                }
            }
            if used.len()!=authors.len()+observations.len(){return Err(invalid());}
            Ok(())
        }
        _=>Ok(()),
    }
}
fn event_author(item:&WireValue,author:&VerifiedStructureAuthorIntent,command:&WireValue)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    if ascii_field(item,"actor_id").as_deref()!=Some(author.actor_id())||item.get("summary").and_then(|s|ascii_field(s,"action_id")).as_deref()!=Some(author.action_id()){return Err(invalid());}
    let body=author.command().get("body").ok_or_else(invalid)?;
    let authored_instance=author.command().get("instance_id").filter(|id|!matches!(id,WireValue::Null)).or_else(||if matches!(author.action_id(),"structure.protocol.upgrade"|"structure.protocol.bind"){body.get("instance_id")}else{None});
    // Older workspace-wide pages omitted row scope metadata. Recover that
    // legacy scope from the authenticated author, never from the reader's
    // selected digest. Explicit row claims must still match below.
    let instance=item.get("instance_id").or(authored_instance).filter(|id|!matches!(id,WireValue::Null));
    if command.get("instance_id").is_some_and(|id|!matches!(id,WireValue::Null)&&Some(id)!=instance){return Err(invalid());}
    let Some(instance)=instance else{return if authored_instance.is_none()&&["execution_context_id","protocol_digest"].iter().all(|field|item.get(field).is_none_or(|value|matches!(value,WireValue::Null))){Ok(())}else{Err(invalid())};};
    let context=execution_context(item.get("execution_context_id"),instance)?;
    let protocol=ascii_field(item,"protocol_digest");
    if protocol.as_deref().is_some_and(|s|!valid_digest(s)){return Err(invalid());}
    match author.action_id(){
        "structure.adopt"=>{if context!=instance.as_string().ok_or_else(invalid)?{return Err(invalid());}},
        "structure.protocol.upgrade"|"structure.protocol.bind"=>{
            if body.get("instance_id")!=Some(instance)||body.get("execution_context_id").is_some_and(|c|c.as_string().as_deref()!=Some(context.as_str())){return Err(invalid());}
            if author.action_id()=="structure.protocol.bind"&&(execution_context(body.get("execution_context_id"),instance)?!=context||ascii_field(body,"protocol_digest").as_deref()!=protocol.as_deref()){return Err(invalid());}
        },
        _=>{if author.command().get("instance_id")!=Some(instance)||execution_context(body.get("execution_context_id"),instance)?!=context||protocol.as_ref().is_some_and(|p|Some(p.as_str())!=author.protocol_digest()){return Err(invalid());}},
    }
    if let Some(summary)=item.get("summary") {for field in ["execution_context_id","protocol_digest"]{if summary.get(field).is_some_and(|v|Some(v)!=item.get(field)){return Err(invalid());}}}
    Ok(())
}

fn verify_structure_grant(result:&WireValue,command:&WireValue,prepared:&VerifiedPreparedCommand,proofs:Option<&AuthorProofContext>)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    let query=command.get("body").ok_or_else(invalid)?;
    if let Some(requested)=query.get("actor_ids") {
        let WireValue::Array(requested)=requested else{return Err(invalid());};
        if let WireValue::Object(fields)=query{if fields.iter().any(|(key,_)|!["profile","execution_context_id","actor_ids"].iter().any(|field|key.iter().copied().eq(field.encode_utf16()))){return Err(invalid());}}
        let actors=exact_actor_ids(requested)?;let Some(WireValue::Array(grants))=result.get("grants")else{return Err(invalid());};
        // This exact batch is signed current-state CAS metadata only. It
        // cannot be consumed as proof of roles, actions or effective grants.
        if grants.len()!=actors.len()||ascii_field(result,"view").as_deref()!=Some("REVISION")||["sources","actions","protocol_roles","capabilities","effective"].iter().any(|field|result.get(field).is_some()){return Err(invalid());}
        let instance=command.get("instance_id").ok_or_else(invalid)?;
        if result.get("instance_id")!=Some(instance)||ascii_field(result,"protocol_digest").as_deref()!=prepared.protocol_digest()||execution_context(result.get("execution_context_id"),instance)?!=execution_context(query.get("execution_context_id"),instance)?{return Err(invalid());}
        for(actor,entry)in actors.iter().zip(grants){if entry.object_len()!=Some(2)||ascii_field(entry,"actor_id").as_ref()!=Some(actor){return Err(invalid());}let grant=entry.get("grant").ok_or_else(invalid)?;if matches!(grant,WireValue::Null){continue;}
            if grant.object_len()!=Some(2)||ascii_field(grant,"membership_id").is_none_or(|membership|!valid_token(&membership))||number(grant,"grant_revision").is_none_or(|revision|revision==0||revision>9_007_199_254_740_991){return Err(invalid());}
        }
        return Ok(());
    }
    if ascii_field(query,"view").as_deref()==Some("SUMMARY") {
        return verify_grant_summary(result,query,command.get("instance_id").ok_or_else(invalid)?,prepared.protocol_digest().ok_or_else(invalid)?);
    }
    verify_structure_grant_value(result.get("grant").ok_or_else(invalid)?,result,command,prepared,proofs)
}
/// SUMMARY is signed backend current-state metadata, explicitly requested by
/// the caller. It is not an author proof and never substitutes for PROOF.
fn verify_grant_summary(result:&WireValue,query:&WireValue,instance:&WireValue,protocol:&str)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    let context=execution_context(query.get("execution_context_id"),instance)?;
    if result.get("instance_id")!=Some(instance)||ascii_field(result,"protocol_digest").as_deref()!=Some(protocol)
        ||execution_context(result.get("execution_context_id"),instance)?!=context{return Err(invalid());}
    let grant=result.get("grant").ok_or_else(invalid)?;
    if matches!(grant,WireValue::Null){return Ok(());}
    if query.get("actor_id").is_none()||query.get("actor_id")!=grant.get("actor_id")||grant.get("source").is_some()
        ||ascii_field(grant,"protocol_digest").as_deref()!=Some(protocol)
        ||execution_context(grant.get("execution_context_id"),instance)?!=context
        ||["grant_id","actor_id","membership_id"].iter().any(|key|ascii_field(grant,key).is_none_or(|value|!valid_token(&value)))
        ||number(grant,"grant_revision").is_none_or(|revision|revision==0||revision>9_007_199_254_740_991)
        ||!matches!(ascii_field(grant,"state").as_deref(),Some("ACTIVE"|"REVOKED"))
        ||!matches!(grant.get("effective"),Some(WireValue::Bool(_)))
        ||ascii_field(grant,"state").as_deref()==Some("REVOKED")&&grant.get("effective")==Some(&WireValue::Bool(true))
        ||!matches!(grant.get("expires_at"),Some(WireValue::Null))&&number(grant,"expires_at").is_none_or(|value|value>9_007_199_254_740_991){return Err(invalid());}
    for key in ["actions","protocol_roles","capabilities"] {
        let Some(WireValue::Array(values))=grant.get(key)else{return Err(invalid());};
        let strings=values.iter().map(|value|value.as_string().filter(|text|!text.is_empty()&&text.encode_utf16().count()<=120).ok_or_else(invalid)).collect::<Result<std::collections::BTreeSet<_>,_>>()?;
        if strings.len()!=values.len(){return Err(invalid());}
    }
    Ok(())
}
#[cfg(test)]
mod grant_summary_tests {
    use super::*;
    use serde_json::{json,Value};
    fn wire(value:Value)->WireValue {parse_wire_json_bounded(&serde_json::to_vec(&value).unwrap(),20,16384).unwrap()}
    #[test]
    fn summary_binds_the_exact_current_metadata_without_claiming_an_author_proof(){
        let instance=wire(json!("I".repeat(43)));let protocol="a".repeat(64);
        let query=wire(json!({"view":"SUMMARY","actor_id":"A".repeat(43)}));
        let value=json!({"instance_id":"I".repeat(43),"execution_context_id":"I".repeat(43),"protocol_digest":protocol,
            "grant":{"grant_id":"G".repeat(43),"actor_id":"A".repeat(43),"membership_id":"M".repeat(43),"grant_revision":1,"state":"ACTIVE","effective":true,"expires_at":null,"execution_context_id":"I".repeat(43),"protocol_digest":protocol,"actions":["claim"],"protocol_roles":["WORKER"],"capabilities":[]}});
        verify_grant_summary(&wire(value.clone()),&query,&instance,&protocol).unwrap();
        for (path,replacement) in [("/grant/actor_id",json!("B".repeat(43))),("/grant/protocol_digest",json!("b".repeat(64))),("/grant/execution_context_id",json!("X".repeat(43))),("/grant/grant_revision",json!(0)),("/grant/state",json!("REVOKED")),("/grant/actions",json!(["claim","claim"]))] {
            let mut changed=value.clone();*changed.pointer_mut(path).unwrap()=replacement;
            assert!(verify_grant_summary(&wire(changed),&query,&instance,&protocol).is_err(),"{path}");
        }
        let mut authored=value;authored["grant"]["source"]=json!({"author_intent":"not-an-author-proof"});
        assert!(verify_grant_summary(&wire(authored),&query,&instance,&protocol).is_err());
    }
}
fn exact_actor_ids(values:&[WireValue])->Result<Vec<String>,VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;if values.is_empty()||values.len()>32{return Err(invalid());}
    let actors=values.iter().map(|value|value.as_string().filter(|id|valid_token(id)).ok_or_else(invalid)).collect::<Result<Vec<_>,_>>()?;
    if actors.iter().collect::<std::collections::BTreeSet<_>>().len()!=actors.len(){return Err(invalid());}Ok(actors)
}
fn verify_structure_grant_value(grant:&WireValue,result:&WireValue,command:&WireValue,prepared:&VerifiedPreparedCommand,proofs:Option<&AuthorProofContext>)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;if matches!(grant,WireValue::Null){return Ok(());}
    let instance=command.get("instance_id").ok_or_else(invalid)?;let query=command.get("body").ok_or_else(invalid)?;
    let context=execution_context(query.get("execution_context_id"),instance)?;
    if query.get("actor_id").is_some_and(|actor|Some(actor)!=grant.get("actor_id")){return Err(invalid());}
    if grant.get("protocol_digest").is_some_and(|protocol|protocol.as_string().as_deref()!=prepared.protocol_digest()){return Err(invalid());}
    if execution_context(grant.get("execution_context_id").or_else(||result.get("execution_context_id")),instance)?!=context{return Err(invalid());}
    let source=grant.get("source").ok_or_else(invalid)?;
    // Historical legacy grants were service-authoritative without nested
    // author packets. New contexts must carry the exact granting intent.
    if source.get("author_intent").is_none(){return if context==instance.as_string().ok_or_else(invalid)?{Ok(())}else{Err(invalid())};}
    let author=source_author(source,prepared,proofs)?;let body=author.command().get("body").ok_or_else(invalid)?;
    if author.workspace_id()!=prepared.workspace_id(){return Err(invalid());}
    if author.action_id()=="structure.grant.revoke" {
        return if author.protocol_digest()==prepared.protocol_digest()&&author.command().get("instance_id")==Some(instance)
            &&execution_context(body.get("execution_context_id"),instance)?==context&&body.get("actor_id")==grant.get("actor_id")
            &&ascii_field(grant,"state").as_deref()==Some("REVOKED")&&grant.get("effective")==Some(&WireValue::Bool(false))&&number(body,"expected_grant_revision").and_then(|n|n.checked_add(1))==number(grant,"grant_revision"){Ok(())}else{Err(invalid())};
    }
    let bootstrap=author.action_id()=="structure.adopt";
    let selected=if bootstrap {
        if context!=instance.as_string().ok_or_else(invalid)?||ascii_field(grant,"actor_id").as_deref()!=Some(author.actor_id()){return Err(invalid());}
        body.get("bootstrap_grant").ok_or_else(invalid)?
    }else if author.action_id()=="structure.protocol.upgrade" {
        if body.get("instance_id")!=Some(instance)||body.get("execution_context_id").is_some_and(|c|c.as_string().as_deref()!=Some(context.as_str())){return Err(invalid());}
        let Some(WireValue::Array(grants))=body.get("grants")else{return Err(invalid());};if grants.len()>32{return Err(invalid());}
        let matches:Vec<_>=grants.iter().filter(|g|g.get("actor_id")==grant.get("actor_id")).collect();
        if matches.len()!=1{return Err(invalid());}matches[0]
    }else if author.action_id()=="structure.grant.set" {
        if author.protocol_digest()!=prepared.protocol_digest()||author.command().get("instance_id")!=Some(instance)
            ||execution_context(body.get("execution_context_id"),instance)?!=context{return Err(invalid());}body
    }else{return Err(invalid());};
    if !bootstrap&&(selected.get("actor_id")!=grant.get("actor_id")||selected.get("membership_id")!=grant.get("membership_id"))
        ||number(selected,"expected_grant_revision").unwrap_or(0).checked_add(1)!=number(grant,"grant_revision") {return Err(invalid());}
    for key in ["actions","protocol_roles","capabilities"] {
        let values=|v:Option<&WireValue>|->Result<std::collections::BTreeSet<String>,VerifyWireReceiptError>{if v.is_none(){return Ok(Default::default());}let Some(WireValue::Array(items))=v else{return Err(invalid());};let set:std::collections::BTreeSet<_>=items.iter().map(|v|v.as_string().ok_or_else(invalid)).collect::<Result<_,_>>()?;if set.len()!=items.len(){return Err(invalid());}Ok(set)};
        if values(selected.get(key))?!=values(grant.get(key))?{return Err(invalid());}
    }
    if selected.get("expires_at").unwrap_or(&WireValue::Null)!=grant.get("expires_at").unwrap_or(&WireValue::Null){return Err(invalid());}Ok(())
}
fn verify_structure_maintenance(result:&WireValue,command:&WireValue,prepared:&VerifiedPreparedCommand,proofs:Option<&AuthorProofContext>)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    if ascii_field(result,"status").as_deref()==Some("REJECTED_NO_EFFECT") && result.get("maintenance").is_none(){return Ok(());}
    let job=result.get("maintenance").ok_or_else(invalid)?;
    let listing=prepared.action_id()=="structure.operations.read";
    let id=ascii_field(job,"job_id").filter(|s|valid_token(s)).ok_or_else(invalid)?;
    let status=ascii_field(job,"status").ok_or_else(invalid)?;let state=ascii_field(job,"state").ok_or_else(invalid)?;
    if ascii_field(job,"kind").as_deref()!=Some("CURRENT_RECORDS")
        ||!matches!(status.as_str(),"ORDERED"|"APPLIED"|"REJECTED_NO_EFFECT"|"VERIFICATION_BLOCKED")
        ||!matches!(state.as_str(),"BUILDING"|"CLEANUP"|"DONE"|"BLOCKED")
        ||state=="BLOCKED"&&status!="VERIFICATION_BLOCKED"
        ||(status=="ORDERED")!=(state=="BUILDING") {return Err(invalid());}
    if !listing&&prepared.action_id()!="structure.maintenance.rebuild" && command.get("body").and_then(|b|ascii_field(b,"job_id")).as_deref()!=Some(id.as_str()){return Err(invalid());}
    if ascii_field(job,"workspace_id").as_deref()!=prepared.workspace_id()
        ||!listing&&(job.get("instance_id")!=command.get("instance_id")||ascii_field(job,"protocol_digest").as_deref()!=prepared.protocol_digest()){return Err(invalid());}
    let author=if prepared.action_id()=="structure.maintenance.rebuild" {
        let text=ascii_field(result,"author_intent").ok_or_else(invalid)?;
        verify_original_structure_intent(&text,prepared,proofs)?
    }else{
        let source=job.get("source").ok_or_else(invalid)?;
        if matches!(source,WireValue::Null){
            return if status=="VERIFICATION_BLOCKED"&&state!="BUILDING"{Ok(())}else{Err(invalid())};
        }
        source_author(source,prepared,proofs)?
    };
    let original=author.command();let body=original.get("body").ok_or_else(invalid)?;
    let instance=original.get("instance_id").ok_or_else(invalid)?;
    if execution_context(job.get("execution_context_id"),instance)?!=execution_context(body.get("execution_context_id"),instance)?
        ||!listing&&execution_context(command.get("body").and_then(|b|b.get("execution_context_id")),instance)?!=execution_context(body.get("execution_context_id"),instance)?{return Err(invalid());}
    if author.action_id()!="structure.maintenance.rebuild"||author.workspace_id()!=prepared.workspace_id()
        ||!listing&&(author.protocol_digest()!=prepared.protocol_digest()||original.get("instance_id")!=command.get("instance_id"))
        ||job.get("instance_id")!=original.get("instance_id")
        ||ascii_field(job,"actor_id").as_deref()!=Some(author.actor_id())||ascii_field(job,"command_id").as_deref()!=Some(author.command_id())
        ||ascii_field(job,"intent_digest").as_deref()!=Some(author.intent_digest())||ascii_field(job,"protocol_digest").as_deref()!=author.protocol_digest()
        ||job.get("base_revision")!=original.get("expected_instance_revision")||job.get("base_event_revision")!=body.get("expected_event_revision")
        ||ascii_field(job,"target_generation").as_deref()!=Some(id.as_str()) {return Err(invalid());}
    let created=number(job,"created_at").ok_or_else(invalid)?;let deadline=number(job,"deadline_at").ok_or_else(invalid)?;
    let ttl=number(body,"ttl_ms").unwrap_or(600_000);
    if !(1000..=600_000).contains(&ttl)||created.checked_add(ttl)!=Some(deadline){return Err(invalid());}
    Ok(())
}

fn verify_structure_operations(result:&WireValue,command:&WireValue,prepared:&VerifiedPreparedCommand,proofs:Option<&AuthorProofContext>)->Result<(),VerifyWireReceiptError>{
    let invalid=||VerifyWireReceiptError::Mismatch;
    let WireValue::Array(items)=result.get("operations").ok_or_else(invalid)? else{return Err(invalid());};
    let WireValue::Object(sources)=result.get("sources").ok_or_else(invalid)? else{return Err(invalid());};
    if items.len()>32||sources.len()>32||prepared.workspace_id().is_none(){return Err(invalid());}
    let body=command.get("body").ok_or_else(invalid)?;
    let mine=ascii_field(body,"scope").as_deref()!=Some("WORKSPACE");let open=ascii_field(body,"view").as_deref()!=Some("HISTORY");
    let mut selected=std::collections::BTreeMap::new();for (key,source) in sources{selected.insert(String::from_utf16(key).map_err(|_|invalid())?,source);}
    let mut used=std::collections::BTreeSet::new();let mut previous=None;
    for item in items{
        let id=ascii_field(item,"job_id").filter(|s|valid_token(s)).ok_or_else(invalid)?;
        if previous.as_ref().is_some_and(|old:&String|old>=&id){return Err(invalid());}previous=Some(id);
        let actor=ascii_field(item,"actor_id").filter(|s|valid_token(s)).ok_or_else(invalid)?;
        let cid=ascii_field(item,"command_id").filter(|s|valid_token(s)).ok_or_else(invalid)?;
        let key=ascii_field(item,"source_key").ok_or_else(invalid)?;let source=*selected.get(&key).ok_or_else(invalid)?;used.insert(key.clone());
        if key!=format!("{actor}:{cid}")||mine&&actor!=prepared.actor_id()||!matches!(item.get("unsettled"),Some(WireValue::Bool(_)))||open&&item.get("unsettled")!=Some(&WireValue::Bool(true))
            ||ascii_field(item,"workspace_id").as_deref()!=prepared.workspace_id()||item.get("source").is_some(){return Err(invalid());}
        if ascii_field(item,"source_verification").as_deref()==Some("BLOCKED"){
            if !matches!(source,WireValue::Null)||ascii_field(item,"status").as_deref()!=Some("VERIFICATION_BLOCKED")
                ||ascii_field(item,"error_code").as_deref()!=Some("STRUCTURE_MAINTENANCE_SOURCE_INVALID")
                ||ascii_field(item,"recovery").as_deref()!=Some("INSPECT_SELECTED_OPERATION")
                ||ascii_field(item,"kind").as_deref()!=Some("CURRENT_RECORDS")
                ||ascii_field(item,"instance_id").is_none_or(|s|!valid_token(&s))
                ||ascii_field(item,"protocol_digest").is_none_or(|s|!valid_digest(&s)){return Err(invalid());}
        }else{
            if ascii_field(item,"source_verification").as_deref()!=Some("VERIFIED")||matches!(source,WireValue::Null){return Err(invalid());}
            let WireValue::Object(mut fields)=item.clone() else{return Err(invalid());};fields.push(("source".encode_utf16().collect(),source.clone()));
            let wrapper=WireValue::Object(vec![("maintenance".encode_utf16().collect(),WireValue::Object(fields))]);
            verify_structure_maintenance(&wrapper,command,prepared,proofs)?;
        }
    }
    if used.len()!=selected.len(){return Err(invalid());}Ok(())
}

fn verify_original_structure_intent(jws: &str, prepared: &VerifiedPreparedCommand,proofs:Option<&AuthorProofContext>)
    -> Result<VerifiedStructureAuthorIntent, VerifyWireReceiptError> {
    let original=verify_structure_author_intent_with_proofs(jws,prepared.audience_utf16(),proofs).map_err(|_|VerifyWireReceiptError::Invalid)?;
    let business = prepared.structure_business_intent().ok_or(VerifyWireReceiptError::Mismatch)?;
    if original.business_intent_digest().as_deref() != Some(business.as_str()) {
        return Err(VerifyWireReceiptError::Mismatch);
    }
    Ok(original)
}

fn verify_structure_lookup(result: &WireValue, command: &WireValue, prepared: &VerifiedPreparedCommand, receipt_key: &str,proofs:Option<&AuthorProofContext>)
    -> Result<(), VerifyWireReceiptError> {
    let invalid = || VerifyWireReceiptError::Mismatch;
    let body=command.get("body").ok_or_else(invalid)?;
    let command_id=ascii_field(body,"command_id").ok_or_else(invalid)?;
    let exact=ascii_field(body,"intent_digest");let business=ascii_field(body,"business_intent_digest");
    if exact.is_some()==business.is_some(){return Err(invalid());}
    match result.get("status").and_then(WireValue::as_string).as_deref() {
        Some("NOT_FOUND") => {
            let recovery=if business.is_some(){"RESUBMIT_SAME_INTENT"}else{"RESUBMIT_EXACT_INTENT"};
            if result.get("response").is_some()
                || result.get("recovery").and_then(WireValue::as_string).as_deref() != Some(recovery) { return Err(invalid()); }
        }
        Some(status @ ("APPLIED" | "REJECTED_NO_EFFECT" | "ORDERED")) => {
            let response = result.get("response").ok_or_else(invalid)?;
            let inner = response.get("result").ok_or_else(invalid)?;
            let intent_digest=if let Some(expected)=exact {expected} else {
                let jws=ascii_field(inner,"author_intent").ok_or_else(invalid)?;
                let author=verify_structure_author_intent_with_proofs(&jws,prepared.audience_utf16(),proofs).map_err(|_|invalid())?;
                if author.actor_id()!=prepared.actor_id()||author.command_id()!=command_id
                    ||author.business_intent_digest()!=business
                    ||prepared.workspace_id().is_some_and(|ws|author.workspace_id()!=Some(ws)){return Err(invalid());}
                author.intent_digest().to_owned()
            };
            if (inner.get("status").and_then(WireValue::as_string).as_deref() == Some("REJECTED_NO_EFFECT")) != (status == "REJECTED_NO_EFFECT") { return Err(invalid()); }
            if (ascii_field(inner,"status").as_deref()==Some("ORDERED"))!=(status=="ORDERED"){return Err(invalid());}
            if inner.get("profile").and_then(WireValue::as_string).as_deref() != Some(crate::structure_execution::PROFILE)
                || inner.get("assurance").and_then(WireValue::as_string).as_deref() != Some("BACKEND_CURRENT_STATE") { return Err(invalid()); }
            let workspace = result_string_or_fallback(inner, "workspace_id", prepared.workspace_id())?;
            let protocol = result_string_or_fallback(inner, "protocol_digest", None)?;
            if prepared.workspace_id().is_some_and(|expected| workspace.as_deref() != Some(expected)) { return Err(invalid()); }
            let wire = canonical_wire_value(response, Path::STRUCTURED).map_err(|_| VerifyWireReceiptError::Invalid)?;
            verify_http_response_with_path(wire.as_bytes(), &WireReceiptExpectation {
                audience_utf16:prepared.audience_utf16(), receipt_key_id:receipt_key, actor_id:prepared.actor_id(),
                command_id:&command_id, intent_digest:&intent_digest, workspace_id:workspace.as_deref(), protocol_digest:protocol.as_deref(),
            }, Path::STRUCTURED)?;
            if let Some(error)=inner.get("error") {
                if ascii_field(error,"phase").as_deref()==Some("EXECUTION")&&ascii_field(error,"code").as_deref()==Some("STALE_REVISION") {
                    if let Some(details)=error.get("details") {
                        let jws=ascii_field(inner,"author_intent").ok_or_else(invalid)?;
                        let author=verify_structure_author_intent_with_proofs(&jws,prepared.audience_utf16(),proofs).map_err(|_|invalid())?;
                        if author.actor_id()!=prepared.actor_id()||author.command_id()!=command_id||author.intent_digest()!=intent_digest{return Err(invalid());}
                        verify_action_conflict(details,author.command())?;
                    }
                }
            }
        }
        _ => return Err(invalid()),
    }
    Ok(())
}

fn result_string_or_fallback(
    result: &WireValue,
    field: &str,
    fallback: Option<&str>,
) -> Result<Option<String>, VerifyWireReceiptError> {
    match result.get(field) {
        Some(WireValue::String(units)) => String::from_utf16(units)
            .map(Some)
            .map_err(|_| VerifyWireReceiptError::Invalid),
        _ => Ok(fallback.map(str::to_owned)),
    }
}

fn decode_part(text: &str, max: usize) -> Result<WireValue, VerifyWireReceiptError> {
    if text.is_empty() {
        return Err(VerifyWireReceiptError::Invalid);
    }
    let bytes = decode_base64url(text).map_err(|_| VerifyWireReceiptError::Invalid)?;
    if bytes.len() > max {
        return Err(VerifyWireReceiptError::Invalid);
    }
    parse_wire_json_bounded(&bytes, 16, max).map_err(|_| VerifyWireReceiptError::Invalid)
}
fn ascii_field(value: &WireValue, field: &str) -> Option<String> {
    value.get(field)?.as_string()
}
fn number(value: &WireValue, field: &str) -> Option<u64> {
    let value = value.get(field)?.as_number()?;
    (value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= 9_007_199_254_740_991.0)
        .then_some(value as u64)
}
fn optional_number(value: &WireValue, field: &str) -> Result<Option<u64>, VerifyWireReceiptError> {
    match value.get(field) {
        Some(WireValue::Null) => Ok(None),
        Some(_) => number(value, field)
            .map(Some)
            .ok_or(VerifyWireReceiptError::Invalid),
        None => Ok(None),
    }
}
fn optional_field_equals(value: &WireValue, field: &str, expected: Option<&str>) -> bool {
    match (value.get(field), expected) {
        (Some(WireValue::Null), None) => true,
        (Some(value), Some(expected)) => value.as_string().as_deref() == Some(expected),
        _ => false,
    }
}
fn valid_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
