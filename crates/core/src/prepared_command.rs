//! Authenticate exact saved kernel command bytes before using them as receipt pins.

use crate::{
    canonical::Path,
    crypto::{actor_id, base64url, decode_base64url, key_id, sha256_hex, verifying_key},
    discovery::ParsedDiscovery,
    human_author::{AuthorProofContext,ResolvedCommandAuthor,verify_account_command},
    wire_json::{canonical_wire_value, parse_wire_json_bounded, WireValue},
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use thiserror::Error;

const COMMAND_TYPE: &str = "peerwork.kernel-command.v1+jws";

#[derive(Debug, Error)]
pub enum PreparedCommandError {
    #[error("signed command, body, or pinned identity is invalid")]
    Invalid,
}

/// Exact signed bytes for the durable intent journal. Keep this internal to
/// runtime; bindings should expose only redacted command metadata.
pub struct SignedPreparedCommand {
    command_canonical: String,
    jws: String,
    http_body: Vec<u8>,
    proof: VerifiedPreparedCommand,
}

impl SignedPreparedCommand {
    pub fn command_canonical(&self) -> &str {
        &self.command_canonical
    }
    pub fn jws(&self) -> &str {
        &self.jws
    }
    pub fn http_body(&self) -> &[u8] {
        &self.http_body
    }
    pub fn proof(&self) -> &VerifiedPreparedCommand {
        &self.proof
    }
}

/// Sign a fully specified command after tracked schema and byte validation.
/// The caller supplies the command ID and timestamps before durable insertion;
/// the signing key remains in the caller's protected in-memory identity store.
pub fn prepare_signed_command_wire(
    command: &WireValue,
    signing_key: &SigningKey,
    discovery: &ParsedDiscovery,
    attachment: Option<&[u8]>,
) -> Result<SignedPreparedCommand, PreparedCommandError> {
    let invalid = || PreparedCommandError::Invalid;
    let public = signing_key.verifying_key().to_bytes();
    let kid = key_id(&public);
    let actor = actor_id(&public);
    validate_command_schema(command, discovery.audience_utf16(), &actor).map_err(|_| invalid())?;
    let command_canonical =
        canonical_wire_value(command, command_canonical_path(command)).map_err(|_| invalid())?;
    if command_canonical.len() > 180_000 {
        return Err(invalid());
    }
    // Constructed WireValue objects may contain duplicate members even though
    // wire parsing rejects them. Reparse the exact signed bytes in strict mode.
    parse_wire_json_bounded(command_canonical.as_bytes(), 40, 180_000).map_err(|_| invalid())?;
    let header = WireValue::Object(vec![
        (
            "alg".encode_utf16().collect(),
            WireValue::String("EdDSA".encode_utf16().collect()),
        ),
        (
            "typ".encode_utf16().collect(),
            WireValue::String(COMMAND_TYPE.encode_utf16().collect()),
        ),
        (
            "kid".encode_utf16().collect(),
            WireValue::String(kid.encode_utf16().collect()),
        ),
    ]);
    let header_canonical = canonical_wire_value(&header, Path::KERNEL).map_err(|_| invalid())?;
    let signing_input = format!(
        "{}.{}",
        base64url(header_canonical.as_bytes()),
        base64url(command_canonical.as_bytes())
    );
    let signature = base64url(&signing_key.sign(signing_input.as_bytes()).to_bytes());
    let jws = format!("{signing_input}.{signature}");
    if jws.len() > 250_000 {
        return Err(invalid());
    }
    let path = command
        .get("path")
        .and_then(WireValue::as_string)
        .ok_or_else(invalid)?;
    let mut body = String::new();
    if path == "/api/workspace/v1/catalog/upload" {
        let chunk = attachment.ok_or_else(invalid)?;
        if chunk.is_empty() || chunk.len() > 64 * 1024 {
            return Err(invalid());
        }
        validate_catalog_chunk(command.get("body").ok_or_else(invalid)?, chunk)
            .map_err(|_| invalid())?;
        body.push_str("{\"chunk\":\"");
        body.push_str(&base64url(chunk));
        body.push_str("\",\"command\":{\"jws\":\"");
        body.push_str(&jws);
        body.push_str("\"}}");
    } else if detached_conversation_content(command).is_some() {
        let ciphertext = attachment.ok_or_else(invalid)?;
        if !(16..=65_552).contains(&ciphertext.len()) {
            return Err(invalid());
        }
        body.push_str("{\"detached_body\":\"");
        body.push_str(&base64url(ciphertext));
        body.push_str("\",\"jws\":\"");
        body.push_str(&jws);
        body.push_str("\"}");
    } else {
        if attachment.is_some() {
            return Err(invalid());
        }
        body.push_str("{\"jws\":\"");
        body.push_str(&jws);
        body.push_str("\"}");
    }
    let http_body = body.into_bytes();
    let proof = verify_prepared_command_wire(
        &jws,
        &http_body,
        &CommandPins {
            local_key_id: &kid,
            audience_utf16: discovery.audience_utf16(),
        },
    )?;
    Ok(SignedPreparedCommand {
        command_canonical,
        jws,
        http_body,
        proof,
    })
}

fn detached_conversation_content(command: &WireValue) -> Option<&WireValue> {
    if string(command, "path").as_deref() != Some("/api/workspace/v1/commands")
        || string(command, "action_id").as_deref() != Some("structure.conversation.post")
    {
        return None;
    }
    let content = command.get("body")?.get("content")?;
    (string(content, "mode").as_deref() == Some("WORKSPACE_E2EE_DETACHED")).then_some(content)
}

fn validate_catalog_chunk(body: &WireValue, chunk: &[u8]) -> Result<(), ()> {
    let WireValue::Object(fields) = body else {
        return Err(());
    };
    let required = [
        "bundle_digest",
        "byte_length",
        "chunk_digest",
        "index",
        "offset",
        "upload_id",
    ];
    if fields.len() != required.len() || required.iter().any(|name| body.get(name).is_none()) {
        return Err(());
    }
    if !body
        .get("bundle_digest")
        .and_then(WireValue::as_string)
        .is_some_and(|value| hex_digest(&value))
        || body.get("byte_length").and_then(WireValue::as_number) != Some(chunk.len() as f64)
        || body
            .get("chunk_digest")
            .and_then(WireValue::as_string)
            .as_deref()
            != Some(sha256_hex(chunk).as_str())
        || !safe_number(body.get("index"), false)
        || !safe_number(body.get("offset"), false)
        || !body
            .get("upload_id")
            .and_then(WireValue::as_string)
            .is_some_and(|value| token(&value))
    {
        return Err(());
    }
    Ok(())
}

fn carries_program(command: &WireValue) -> bool {
    matches!(
        command
            .get("action_id")
            .or_else(|| command.get("action"))
            .and_then(WireValue::as_string)
            .as_deref(),
        Some(
            "protocol.publish"
                | "admin.draft.create"
                | "admin.draft.update"
                | "protocol.package.derive.preview"
                | "structure.adopt"
                | "structure.protocol.register"
                | "structure.protocol.bind"
                | "structure.checkpoint.instance"
        )
    )
}
/// Protocol-bearing commands have a structural budget. Ordinary state/action
/// inputs retain the smaller data budget.
pub fn command_canonical_path(command: &WireValue) -> Path {
    if carries_program(command) {
        Path::Structure { max_depth: 40 }
    } else {
        Path::COMMAND
    }
}
pub(crate) fn validate_command_schema(command: &WireValue, audience: &[u16], actor: &str) -> Result<(), ()> {
    const FIELDS: [&str; 17] = [
        "v",
        "audience",
        "command_id",
        "actor_id",
        "authority",
        "method",
        "path",
        "workspace_id",
        "instance_id",
        "protocol_digest",
        "action_id",
        "expected_workspace_revision",
        "expected_instance_revision",
        "exact_input_refs",
        "body",
        "issued_at",
        "expires_at",
    ];
    let WireValue::Object(fields) = command else {
        return Err(());
    };
    let generation=command.get("expected_membership_id");
    if fields.len() != FIELDS.len()+usize::from(generation.is_some()) || FIELDS.iter().any(|name| command.get(name).is_none())
        || generation.is_some_and(|value|value.as_string().is_none_or(|id|!token(&id))) {
        return Err(());
    }
    if command.get("v").and_then(WireValue::as_number) != Some(1.0)
        || command.get("audience").and_then(WireValue::as_utf16) != Some(audience)
        || command
            .get("actor_id")
            .and_then(WireValue::as_string)
            .as_deref()
            != Some(actor)
        || command
            .get("method")
            .and_then(WireValue::as_string)
            .as_deref()
            != Some("POST")
    {
        return Err(());
    }
    if !command
        .get("command_id")
        .and_then(WireValue::as_string)
        .is_some_and(|s| token(&s))
        || !command
            .get("authority")
            .and_then(WireValue::as_string)
            .is_some_and(|s| hex_digest(&s))
    {
        return Err(());
    }
    let path = command
        .get("path")
        .and_then(WireValue::as_string)
        .ok_or(())?;
    if !matches!(
        path.as_str(),
        "/api/workspace/v1/commands"
            | "/api/workspace/v1/catalog/upload"
            | "/api/workspace/v1/private/packages/upload"
    ) && !(path.starts_with("/api/workspace/v1/browser/sessions/")
        && path.ends_with("/commands")
        && path.len() == "/api/workspace/v1/browser/sessions/".len() + 43 + "/commands".len()
        && token(
            &path["/api/workspace/v1/browser/sessions/".len()..path.len() - "/commands".len()],
        ))
    {
        return Err(());
    }
    for name in ["workspace_id", "instance_id"] {
        if !nullable(command.get(name), token) {
            return Err(());
        }
    }
    if !nullable(command.get("protocol_digest"), hex_digest) {
        return Err(());
    }
    if !command
        .get("action_id")
        .and_then(WireValue::as_utf16)
        .is_some_and(|s| !s.is_empty() && s.len() <= 120)
    {
        return Err(());
    }
    for name in ["expected_workspace_revision", "expected_instance_revision"] {
        if !nullable_number(command.get(name), false) {
            return Err(());
        }
    }
    for (name, positive) in [("issued_at", false), ("expires_at", true)] {
        if !safe_number(command.get(name), positive) {
            return Err(());
        }
    }
    let Some(WireValue::Array(refs)) = command.get("exact_input_refs") else {
        return Err(());
    };
    if refs.len() > 32 {
        return Err(());
    }
    for reference in refs {
        let WireValue::Object(fields) = reference else {
            return Err(());
        };
        if fields.len() != 2
            || !reference
                .get("record_id")
                .and_then(WireValue::as_string)
                .is_some_and(|s| token(&s))
            || !safe_number(reference.get("revision"), true)
        {
            return Err(());
        }
    }
    let body = command.get("body").ok_or(())?;
    if command
        .get("action_id")
        .and_then(WireValue::as_string)
        .is_some_and(|action| crate::structure_execution::is_structure_action(&action))
        && body
            .get("profile")
            .and_then(WireValue::as_string)
            .as_deref()
            != Some(crate::structure_execution::PROFILE)
    {
        return Err(());
    }
    let special = carries_program(command);
    validate_json_strings(body)?;
    canonical_wire_value(
        body,
        if special {
            Path::STRUCTURED
        } else {
            Path::KERNEL
        },
    )
    .map_err(|_| ())?;
    Ok(())
}
fn validate_json_strings(value: &WireValue) -> Result<(), ()> {
    match value {
        WireValue::String(units) => {
            if String::from_utf16_lossy(units).len() > 8192 {
                return Err(());
            }
        }
        WireValue::Array(items) => {
            for item in items {
                validate_json_strings(item)?
            }
        }
        WireValue::Object(fields) => {
            for (_, item) in fields {
                validate_json_strings(item)?
            }
        }
        _ => {}
    }
    Ok(())
}
fn safe_number(value: Option<&WireValue>, positive: bool) -> bool {
    value.and_then(WireValue::as_number).is_some_and(|n| {
        n.is_finite()
            && n.fract() == 0.0
            && n <= 9_007_199_254_740_991.0
            && if positive { n > 0.0 } else { n >= 0.0 }
    })
}
fn nullable_number(value: Option<&WireValue>, positive: bool) -> bool {
    matches!(value, Some(WireValue::Null)) || safe_number(value, positive)
}
fn nullable(value: Option<&WireValue>, check: fn(&str) -> bool) -> bool {
    matches!(value, Some(WireValue::Null))
        || value
            .and_then(WireValue::as_string)
            .is_some_and(|s| check(&s))
}
fn hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// The caller must obtain these pins from its local identity and pinned discovery.
pub struct CommandPins<'a> {
    pub local_key_id: &'a str,
    pub audience_utf16: &'a [u16],
}

/// Authenticated external authorship, deliberately distinct from a locally
/// prepared command. Peers may use any valid JSON member order accepted by the
/// service. Signature bytes stay exact; duplicate members and schema/domain/
/// audience mismatches still fail. This cannot authorize local journal replay.
#[derive(Debug, Clone)]
pub struct VerifiedStructureAuthorIntent {
    command: WireValue,
    actor: String,
    id: String,
    action: String,
    digest: String,
    workspace: Option<String>,
    protocol: Option<String>,
    author: ResolvedCommandAuthor,
}
impl VerifiedStructureAuthorIntent {
    pub fn command(&self) -> &WireValue {
        &self.command
    }
    pub fn actor_id(&self) -> &str {
        &self.actor
    }
    pub fn author(&self)->&ResolvedCommandAuthor { &self.author }
    pub fn command_id(&self) -> &str {
        &self.id
    }
    pub fn action_id(&self) -> &str {
        &self.action
    }
    pub fn intent_digest(&self) -> &str {
        &self.digest
    }
    pub fn workspace_id(&self) -> Option<&str> {
        self.workspace.as_deref()
    }
    pub fn protocol_digest(&self) -> Option<&str> {
        self.protocol.as_deref()
    }
    pub fn business_intent_digest(&self) -> Option<String> {
        let WireValue::Object(mut fields) = self.command.clone() else {
            return None;
        };
        fields.retain(|(key, _)| {
            !["issued_at", "expires_at"]
                .iter()
                .any(|name| key.iter().copied().eq(name.encode_utf16()))
        });
        let command = WireValue::Object(fields);
        Some(sha256_hex(
            canonical_wire_value(&command, command_canonical_path(&command))
                .ok()?
                .as_bytes(),
        ))
    }
}
pub fn verify_structure_author_intent(jws:&str,audience_utf16:&[u16])->Result<VerifiedStructureAuthorIntent,PreparedCommandError>{
    verify_structure_author_intent_with_proofs(jws,audience_utf16,None)
}
pub fn verify_structure_author_intent_with_proofs(jws:&str,audience_utf16:&[u16],proofs:Option<&AuthorProofContext>)->Result<VerifiedStructureAuthorIntent,PreparedCommandError>{
    verify_authored_structure(jws,audience_utf16,AuthorIntentUse::Business,proofs)
}
/// A separate finite evidence boundary. Host control attestations cannot be
/// substituted for immutable business author-intent proofs.
pub(crate) fn verify_host_report_intent_with_proofs(jws:&str,audience_utf16:&[u16],proofs:Option<&AuthorProofContext>)->Result<VerifiedStructureAuthorIntent,PreparedCommandError>{
    verify_authored_structure(jws,audience_utf16,AuthorIntentUse::HostReport,proofs)
}
pub(crate) fn verify_event_source_intent_with_proofs(jws:&str,audience_utf16:&[u16],proofs:Option<&AuthorProofContext>)->Result<VerifiedStructureAuthorIntent,PreparedCommandError>{verify_authored_structure(jws,audience_utf16,AuthorIntentUse::Event,proofs)}
enum AuthorIntentUse{Business,HostReport,Event}
fn verify_authored_structure(jws:&str,audience_utf16:&[u16],intent_use:AuthorIntentUse,proofs:Option<&AuthorProofContext>)->Result<VerifiedStructureAuthorIntent,PreparedCommandError>{
    let invalid = || PreparedCommandError::Invalid;
    if jws.len() > 250_000 || audience_utf16.is_empty() || audience_utf16.len() > 200 {
        return Err(invalid());
    }
    let parts: Vec<_> = jws.split('.').collect();
    if parts.len() != 3 {
        return Err(invalid());
    }
    let header = decode_base64url(parts[0]).map_err(|_| invalid())?;
    let payload = decode_base64url(parts[1]).map_err(|_| invalid())?;
    let signature: [u8; 64] = decode_base64url(parts[2])
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    let header = parse_wire_json_bounded(&header, 3, 256).map_err(|_| invalid())?;
    let kid = string(&header, "kid").ok_or_else(invalid)?;
    if header.object_len() != Some(3)
        || string(&header, "alg").as_deref() != Some("EdDSA")
        || string(&header, "typ").as_deref() != Some(COMMAND_TYPE)
    {
        return Err(invalid());
    }
    let key = verifying_key(&kid).map_err(|_| invalid())?;
    let command = parse_wire_json_bounded(&payload, 40, 180_000).map_err(|_| invalid())?;
    let actual=actor_id(&key.to_bytes());
    let author=if command.get("author").is_some(){
        verify_account_command(jws,audience_utf16,proofs).map_err(|_|invalid())?.author().clone()
    }else{
        // Keep the direct-key wire/UTF16 boundary unchanged. The Human path
        // performs its three signatures without repeating the command check.
        key.verify(format!("{}.{}",parts[0],parts[1]).as_bytes(),&Signature::from_bytes(&signature)).map_err(|_|invalid())?;
        validate_command_schema(&command,audience_utf16,&actual).map_err(|_|invalid())?;
        ResolvedCommandAuthor{kind:"direct-key-v1",principal_actor_id:actual.clone(),actual_signer_id:actual,account_id:None,root_generation:None,device_id:None,root_certificate_hash:None,device_certificate_hash:None}
    };
    let actor=author.principal_actor_id.clone();
    let action = string(&command, "action_id").ok_or_else(invalid)?;
    let business=crate::structure_execution::is_structure_mutation(&action)||crate::structure_execution::is_owner_checkpoint_evidence(&action);
    if !(match intent_use{AuthorIntentUse::Business=>business,AuthorIntentUse::HostReport=>action=="structure.mailbox.report",AuthorIntentUse::Event=>business||action=="structure.mailbox.pulse"})
        || command
            .get("body")
            .and_then(|b| b.get("profile"))
            .and_then(WireValue::as_string)
            .as_deref()
            != Some(crate::structure_execution::PROFILE)
        || string(&command, "path").as_deref() != Some("/api/workspace/v1/commands")
    {
        return Err(invalid());
    }
    Ok(VerifiedStructureAuthorIntent {
        actor,
        id: string(&command, "command_id").ok_or_else(invalid)?,
        action,
        digest: sha256_hex(jws.as_bytes()),
        workspace: nullable_string(&command, "workspace_id").ok_or_else(invalid)?,
        protocol: nullable_string(&command, "protocol_digest").ok_or_else(invalid)?,
        author,
        command,
    })
}

/// Private-constructor evidence bound to a verified signature and exact HTTP body.
#[derive(Debug, Clone)]
pub struct VerifiedPreparedCommand {
    command_canonical_json: String,
    command_id: String,
    actor_id: String,
    action_id: String,
    expires_at_ms: u64,
    intent_digest: String,
    path: String,
    audience_utf16: Vec<u16>,
    workspace_id: Option<String>,
    protocol_digest: Option<String>,
    detached_body: Option<String>,
}

impl VerifiedPreparedCommand {
    /// Stable business intent for the explicitly renewable backend mutations.
    /// Only authorization timestamps are excluded. No state, CAS, encrypted
    /// bytes, actor, command ID or source pin can change during renewal.
    pub fn detached_body(&self) -> Option<&str> {
        self.detached_body.as_deref()
    }

    pub fn structure_business_intent(&self) -> Option<String> {
        if !crate::structure_execution::is_structure_mutation(&self.action_id) {
            return None;
        }
        let command =
            parse_wire_json_bounded(self.command_canonical_json.as_bytes(), 40, 180_000).ok()?;
        if command.get("body")?.get("profile")?.as_string().as_deref()
            != Some(crate::structure_execution::PROFILE)
        {
            return None;
        }
        let WireValue::Object(mut fields) = command else {
            return None;
        };
        fields.retain(|(key, _)| {
            !["issued_at", "expires_at"]
                .iter()
                .any(|excluded| key.iter().copied().eq(excluded.encode_utf16()))
        });
        let command = WireValue::Object(fields);
        let canonical = canonical_wire_value(&command, command_canonical_path(&command)).ok()?;
        Some(sha256_hex(canonical.as_bytes()))
    }

    /// Canonical payload from the authenticated, schema-validated JWS.
    /// This is a public low-level Rust getter; language bindings must project
    /// only their audited redacted result fields.
    pub fn command_canonical_json(&self) -> &str {
        &self.command_canonical_json
    }
    pub fn command_id(&self) -> &str {
        &self.command_id
    }
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }
    pub fn action_id(&self) -> &str {
        &self.action_id
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
    pub fn intent_digest(&self) -> &str {
        &self.intent_digest
    }
    pub fn path(&self) -> &str {
        &self.path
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
}

pub fn verify_prepared_command_wire(
    jws: &str,
    http_body: &[u8],
    pins: &CommandPins<'_>,
) -> Result<VerifiedPreparedCommand, PreparedCommandError> {
    let invalid = || PreparedCommandError::Invalid;
    if jws.len() > 250_000 || http_body.len() > 262_144 {
        return Err(invalid());
    }
    let parts: Vec<_> = jws.split('.').collect();
    if parts.len() != 3 {
        return Err(invalid());
    }
    let header_bytes = decode_base64url(parts[0]).map_err(|_| invalid())?;
    let payload_bytes = decode_base64url(parts[1]).map_err(|_| invalid())?;
    let sig: [u8; 64] = decode_base64url(parts[2])
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    let header = parse_wire_json_bounded(&header_bytes, 3, 256).map_err(|_| invalid())?;
    if header.object_len() != Some(3)
        || string(&header, "alg").as_deref() != Some("EdDSA")
        || string(&header, "typ").as_deref() != Some(COMMAND_TYPE)
        || string(&header, "kid").as_deref() != Some(pins.local_key_id)
        || pins.audience_utf16.is_empty()
        || pins.audience_utf16.len() > 200
    {
        return Err(invalid());
    }
    let key = verifying_key(pins.local_key_id).map_err(|_| invalid())?;
    key.verify(
        format!("{}.{}", parts[0], parts[1]).as_bytes(),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| invalid())?;
    let payload = parse_wire_json_bounded(&payload_bytes, 40, 180_000).map_err(|_| invalid())?;
    let expected_actor = actor_id(&key.to_bytes());
    validate_command_schema(&payload, pins.audience_utf16, &expected_actor)
        .map_err(|_| invalid())?;
    if canonical_wire_value(&payload, command_canonical_path(&payload))
        .map_err(|_| invalid())?
        .as_bytes()
        != payload_bytes.as_slice()
    {
        return Err(invalid());
    }
    let command_id = string(&payload, "command_id").ok_or_else(invalid)?;
    let path = string(&payload, "path").ok_or_else(invalid)?;
    let workspace_id = nullable_string(&payload, "workspace_id").ok_or_else(invalid)?;
    let protocol_digest = nullable_string(&payload, "protocol_digest").ok_or_else(invalid)?;
    let body = parse_wire_json_bounded(http_body, 42, 262_144).map_err(|_| invalid())?;
    let mut detached_body = None;
    let body_jws = if path == "/api/workspace/v1/catalog/upload" {
        if body.object_len() != Some(2) {
            return Err(invalid());
        }
        let nested = body.get("command").ok_or_else(invalid)?;
        let chunk = body
            .get("chunk")
            .and_then(WireValue::as_string)
            .ok_or_else(invalid)?;
        let chunk_bytes = decode_base64url(&chunk).map_err(|_| invalid())?;
        if nested.object_len() != Some(1)
            || string(&payload, "action_id").as_deref() != Some("catalog.upload.chunk")
            || chunk_bytes.is_empty()
            || chunk_bytes.len() > 64 * 1024
            || validate_catalog_chunk(payload.get("body").ok_or_else(invalid)?, &chunk_bytes)
                .is_err()
        {
            return Err(invalid());
        }
        string(nested, "jws")
    } else if let Some(content) = detached_conversation_content(&payload) {
        if body.object_len() != Some(2) {
            return Err(invalid());
        }
        let encoded = string(&body, "detached_body").ok_or_else(invalid)?;
        crate::communication::verify_detached_conversation_body(content, &encoded).map_err(|_| invalid())?;
        detached_body = Some(encoded);
        string(&body, "jws")
    } else {
        if body.object_len() != Some(1) {
            return Err(invalid());
        }
        string(&body, "jws")
    };
    if body_jws.as_deref() != Some(jws)
        || canonical_wire_value(&body, Path::Kernel { max_depth: 42 })
            .map_err(|_| invalid())?
            .as_bytes()
            != http_body
    {
        return Err(invalid());
    }
    Ok(VerifiedPreparedCommand {
        command_canonical_json: String::from_utf8(payload_bytes).map_err(|_| invalid())?,
        command_id,
        actor_id: expected_actor,
        action_id: string(&payload, "action_id").ok_or_else(invalid)?,
        expires_at_ms: payload
            .get("expires_at")
            .and_then(WireValue::as_number)
            .ok_or_else(invalid)? as u64,
        intent_digest: sha256_hex(jws.as_bytes()),
        path,
        audience_utf16: pins.audience_utf16.to_vec(),
        workspace_id,
        protocol_digest,
        detached_body,
    })
}

fn string(value: &WireValue, field: &str) -> Option<String> {
    value.get(field)?.as_string()
}
fn nullable_string(value: &WireValue, field: &str) -> Option<Option<String>> {
    match value.get(field)? {
        WireValue::Null => Some(None),
        v => v.as_string().map(Some),
    }
}
fn token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod membership_generation_tests {
    use super::*;
    use crate::crypto::{base64url, decode_base64url, key_id, sign_compact};
    use ed25519_dalek::SigningKey;
    use serde_json::{json, Value};

    #[test]
    fn generation_bound_authors_preserve_legacy_evidence_and_reject_ambiguous_fields() {
        let fixture: Value = serde_json::from_str(include_str!("../../../tests/fixtures/structure-access-v1.json")).unwrap();
        let wire = fixture["owner_jws"].as_str().unwrap();
        let mut command: Value = serde_json::from_slice(&decode_base64url(wire.split('.').nth(1).unwrap()).unwrap()).unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let audience: Vec<_> = "structure-test".encode_utf16().collect();
        let signed = |value: &Value| sign_compact(&json!({"alg":"EdDSA","typ":"peerwork.kernel-command.v1+jws","kid":key_id(&key.verifying_key().to_bytes())}),value,&key).unwrap();
        assert!(verify_structure_author_intent(wire, &audience).is_ok());
        command["expected_membership_id"] = json!(base64url(&[14; 32]));
        let verified = verify_structure_author_intent(&signed(&command), &audience).unwrap();
        assert_eq!(verified.command().get("expected_membership_id").and_then(WireValue::as_string), Some(base64url(&[14; 32])));
        for invalid in [Value::Null, json!(0), json!(""), json!("not-a-membership")] {
            let mut bad = command.clone(); bad["expected_membership_id"] = invalid;
            assert!(verify_structure_author_intent(&signed(&bad), &audience).is_err());
        }
        command["unknown_generation_field"] = json!(true);
        assert!(verify_structure_author_intent(&signed(&command), &audience).is_err());
    }
}
