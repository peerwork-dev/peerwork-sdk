//! Native directed mail. Immutable author evidence, service disclosure and
//! mailbox delivery are separate proofs; none establishes model execution.
#[path = "communication_host_report.rs"]
mod host_report;
#[path = "communication_events.rs"]
mod events;
#[path = "communication_conversation.rs"]
mod conversation;
pub use conversation::{ConversationContext,ConversationInstanceContext,ConversationRecordContext,ConversationContentContext,ConversationDeliveryMode,ConversationSummary,ConversationOpenItem,ConversationOpenKind,ConversationRetentionIntent,NativeMessageContext,VerifiedConversationMessage,space_conversation_id,conversation_thread_id,authored_native_message_content,authored_native_message_attachment,detach_conversation_content,verify_conversation_message,verify_conversation_message_with_proofs};
pub use conversation::{FEATURE as CONVERSATION_FEATURE,FORMAT as CONVERSATION_FORMAT,RETENTION_FEATURE as CONVERSATION_RETENTION_FEATURE,RETENTION_MIN_MS,RETENTION_MAX_MS};
pub(crate) use conversation::verify_detached_conversation_body;
pub use events::FORMAT as WORKSPACE_EVENT_FORMAT;
pub(crate) use events::verify_event as verify_workspace_event;

use crate::{
    canonical::{canonical, Path},
    human_author::AuthorProofContext,
    crypto::{base64url, decode_base64url, sha256, sha256_hex, verifying_key},
    prepared_command::{
        verify_structure_author_intent_with_proofs, VerifiedPreparedCommand, VerifiedStructureAuthorIntent,
    },
    receipt_wire::{
        verify_http_response_with_path, VerifiedCommandResponse, WireReceiptExpectation,
    },
    structure_content::{
        open_content_with_aad, seal_content_with_aad, StructureContentError, StructureSealedContent,
    },
    structure_execution::PROFILE,
    wire_json::{canonical_wire_value, parse_wire_json_bounded, WireValue},
};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use zeroize::Zeroizing;
#[cfg(test)]use crate::prepared_command::verify_structure_author_intent;

pub const FEATURE: &str = "native-mailbox-v1";
pub const FRAME_TYPE: &str = "peerwork.mailbox-frame.v1+jws";
pub const STREAM_TYPE: &str = "peerwork.mailbox-stream.v1+jws";
/// Includes envelope/JWS escaping overhead beyond the service's one-MiB data budget.
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_FRAME_NODES: usize = 16_000;
const MAX_SEQUENCE: u64 = 9_007_199_254_740_991;

#[derive(Debug, Error)]
#[error("invalid or mismatched native communication evidence")]
pub struct CommunicationError;
type Result<T> = std::result::Result<T, CommunicationError>;

/// Stable, body-free failure classes for mailbox recovery. A valid service
/// signature alone is insufficient to attribute a frame to a selected scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("{code}", code = self.code())]
pub enum FrameVerificationError {
    Format,
    ServiceProof,
    Scope,
    Binding,
    Time,
    Digest,
    Cursor,
    ItemEvidence,
    ControlEvidence,
    AuthorProof,
}
impl FrameVerificationError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Format => "STREAM_FRAME_FORMAT_INVALID",
            Self::ServiceProof => "STREAM_SERVICE_PROOF_INVALID",
            Self::Scope => "STREAM_SCOPE_MISMATCH",
            Self::Binding => "STREAM_BINDING_MISMATCH",
            Self::Time => "STREAM_TIME_WINDOW_INVALID",
            Self::Digest => "STREAM_FRAME_DIGEST_INVALID",
            Self::Cursor => "STREAM_CURSOR_INVALID",
            Self::ItemEvidence => "STREAM_ITEM_EVIDENCE_INVALID",
            Self::ControlEvidence => "STREAM_CONTROL_EVIDENCE_INVALID",
            Self::AuthorProof => "STREAM_AUTHOR_PROOF_INVALID",
        }
    }
    pub fn authenticated_scope(self) -> bool {
        !matches!(self, Self::Format | Self::ServiceProof | Self::Scope)
    }
}

fn text(v: &WireValue, key: &str) -> Result<String> {
    v.get(key)
        .and_then(WireValue::as_string)
        .ok_or(CommunicationError)
}
fn number(v: &WireValue, key: &str) -> Result<u64> {
    let n = v
        .get(key)
        .and_then(WireValue::as_number)
        .ok_or(CommunicationError)?;
    if !n.is_finite() || n.fract() != 0.0 || n < 0.0 || n > MAX_SEQUENCE as f64 {
        return Err(CommunicationError);
    }
    Ok(n as u64)
}
fn flag(v: &WireValue, key: &str) -> Result<bool> {
    match v.get(key) {
        Some(WireValue::Bool(v)) => Ok(*v),
        _ => Err(CommunicationError),
    }
}
fn array<'a>(v: &'a WireValue, key: &str, max: usize) -> Result<&'a [WireValue]> {
    match v.get(key) {
        Some(WireValue::Array(v)) if v.len() <= max => Ok(v),
        _ => Err(CommunicationError),
    }
}
fn token(v: &str) -> bool {
    v.len() == 43
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}
fn digest(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
fn exact(v: &WireValue, names: &[&str]) -> Result<()> {
    if v.object_len() != Some(names.len()) || names.iter().any(|name| v.get(name).is_none()) {
        return Err(CommunicationError);
    }
    Ok(())
}
fn token_field(v: &WireValue, name: &str) -> Result<String> {
    let s = text(v, name)?;
    if !token(&s) {
        return Err(CommunicationError);
    }
    Ok(s)
}
fn wire<T: serde::de::DeserializeOwned>(v: &WireValue) -> Result<T> {
    serde_json::from_str(
        &canonical_wire_value(v, Path::STRUCTURED).map_err(|_| CommunicationError)?,
    )
    .map_err(|_| CommunicationError)
}
fn id(value: serde_json::Value) -> Result<String> {
    Ok(base64url(&sha256(
        canonical(&value, Path::SecureArtifact)
            .map_err(|_| CommunicationError)?
            .as_bytes(),
    )))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MailboxAddress {
    pub mailbox_id: String,
    pub membership_id: String,
}
impl MailboxAddress {
    pub fn validate(&self) -> Result<()> {
        if token(&self.mailbox_id) && token(&self.membership_id) {
            Ok(())
        } else {
            Err(CommunicationError)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageContentContext {
    pub workspace_id: String,
    pub actor_id: String,
    pub command_id: String,
    pub conversation_id: String,
    pub reply_to: Option<String>,
    pub reply_address: Option<MailboxAddress>,
    pub recipients: Vec<MailboxAddress>,
}
impl MessageContentContext {
    pub fn from_command(command: &WireValue) -> Result<Self> {
        if text(command, "action_id")? != "structure.message.send"
            || command.get("instance_id") != Some(&WireValue::Null)
            || command.get("protocol_digest") != Some(&WireValue::Null)
            || command.get("expected_workspace_revision") != Some(&WireValue::Null)
            || command.get("expected_instance_revision") != Some(&WireValue::Null)
            || !matches!(command.get("exact_input_refs"),Some(WireValue::Array(items)) if items.is_empty())
        {
            return Err(CommunicationError);
        }
        let body = command.get("body").ok_or(CommunicationError)?;
        let WireValue::Object(fields) = body else {
            return Err(CommunicationError);
        };
        if fields.iter().any(|(key, _)| {
            ![
                "profile",
                "conversation_id",
                "reply_to",
                "reply_address",
                "recipients",
                "content",
            ]
            .iter()
            .any(|name| key.iter().copied().eq(name.encode_utf16()))
        }) || text(body, "profile")? != PROFILE
        {
            return Err(CommunicationError);
        }
        let reply_to = match body.get("reply_to") {
            None | Some(WireValue::Null) => None,
            Some(WireValue::String(v)) => {
                Some(String::from_utf16(v).map_err(|_| CommunicationError)?)
            }
            _ => return Err(CommunicationError),
        };
        let reply_address = match body.get("reply_address") {
            None | Some(WireValue::Null) => None,
            Some(v) => Some(wire(v)?),
        };
        let result = Self {
            workspace_id: token_field(command, "workspace_id")?,
            actor_id: token_field(command, "actor_id")?,
            command_id: token_field(command, "command_id")?,
            conversation_id: token_field(body, "conversation_id")?,
            reply_to,
            reply_address,
            recipients: array(body, "recipients", 8)?
                .iter()
                .map(wire)
                .collect::<Result<_>>()?,
        };
        result.canonical_aad().map_err(|_| CommunicationError)?;
        Ok(result)
    }
    pub fn from_author(author: &VerifiedStructureAuthorIntent) -> Result<Self> {
        Self::from_command(author.command())
    }
    pub fn canonical_aad(&self) -> std::result::Result<String, StructureContentError> {
        if ![
            &self.workspace_id,
            &self.actor_id,
            &self.command_id,
            &self.conversation_id,
        ]
        .iter()
        .all(|s| token(s))
            || self.reply_to.as_ref().is_some_and(|v| !token(v))
            || self
                .reply_address
                .as_ref()
                .is_some_and(|v| v.validate().is_err())
            || self.recipients.is_empty()
            || self.recipients.len() > 8
            || self.recipients.iter().any(|v| v.validate().is_err())
        {
            return Err(StructureContentError::Invalid);
        }
        let mut seen = std::collections::BTreeSet::new();
        if self.recipients.iter().any(|v| !seen.insert(&v.mailbox_id)) {
            return Err(StructureContentError::Invalid);
        }
        canonical(&json!({"format":"peerwork.message-content.v1","profile":PROFILE,"workspace_id":self.workspace_id,
            "actor_id":self.actor_id,"command_id":self.command_id,"conversation_id":self.conversation_id,
            "reply_to":self.reply_to,"reply_address":self.reply_address,"recipients":self.recipients}),Path::SecureArtifact).map_err(|_|StructureContentError::Invalid)
    }
    pub fn message_id(&self) -> Result<String> {
        id(json!([
            "peerwork.message.v1",
            self.workspace_id,
            self.actor_id,
            self.command_id
        ]))
    }
}
pub fn seal_message_content(
    key: &[u8; 32],
    plaintext: &[u8],
    context: &MessageContentContext,
) -> std::result::Result<StructureSealedContent, StructureContentError> {
    seal_content_with_aad(key, plaintext, &context.canonical_aad()?)
}
pub fn open_message_content(
    key: &[u8; 32],
    sealed: &StructureSealedContent,
    context: &MessageContentContext,
) -> std::result::Result<Zeroizing<Vec<u8>>, StructureContentError> {
    open_content_with_aad(key, sealed, &context.canonical_aad()?)
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", deny_unknown_fields)]
pub enum MessageContent {
    #[serde(rename = "WORKSPACE_E2EE")]
    WorkspaceE2ee { body: StructureSealedContent },
    #[serde(rename = "SOURCE")]
    Source {
        instance_id: String,
        protocol_digest: String,
        record_id: String,
        revision: u64,
    },
}
pub fn authored_message_content(
    author: &VerifiedStructureAuthorIntent,
) -> Result<(MessageContentContext, MessageContent)> {
    let context = MessageContentContext::from_author(author)?;
    let content: MessageContent = wire(
        author
            .command()
            .get("body")
            .and_then(|v| v.get("content"))
            .ok_or(CommunicationError)?,
    )?;
    match &content {
        MessageContent::WorkspaceE2ee { body } => {
            body.decoded_ciphertext().map_err(|_| CommunicationError)?;
            if body.algorithm != "A256GCM"
                || !token(&body.key_id)
                || body.nonce.len() != 16
                || decode_base64url(&body.nonce).is_err()
                || body.aad_digest
                    != sha256_hex(
                        context
                            .canonical_aad()
                            .map_err(|_| CommunicationError)?
                            .as_bytes(),
                    )
            {
                return Err(CommunicationError);
            }
        }
        MessageContent::Source {
            instance_id,
            protocol_digest,
            record_id,
            revision,
        } => {
            if !token(instance_id)
                || !token(record_id)
                || !digest(protocol_digest)
                || *revision == 0
                || *revision > MAX_SEQUENCE
            {
                return Err(CommunicationError);
            }
        }
    }
    Ok((context, content))
}

#[derive(Debug, Clone)]
pub struct VerifiedMessage {
    author: VerifiedStructureAuthorIntent,
    context: MessageContentContext,
    content: MessageContent,
    message_id: String,
    sender_membership: String,
    accepted_at: u64,
}
impl VerifiedMessage {
    pub fn author(&self) -> &VerifiedStructureAuthorIntent {
        &self.author
    }
    pub fn context(&self) -> &MessageContentContext {
        &self.context
    }
    pub fn content(&self) -> &MessageContent {
        &self.content
    }
    pub fn message_id(&self) -> &str {
        &self.message_id
    }
    /// Membership and acceptance time are attested by the verified service
    /// disclosure, not directly signed in the sender's original command.
    pub fn sender_membership(&self) -> &str {
        &self.sender_membership
    }
    pub fn accepted_at(&self) -> u64 {
        self.accepted_at
    }
}
fn message(
    value: &WireValue,
    audience: &[u16],
    workspace: &str,
    recipient: Option<&MailboxAddress>,
proofs:Option<&AuthorProofContext>) -> Result<VerifiedMessage> {
    exact(
        value,
        &[
            "message_id",
            "sender_actor",
            "sender_membership",
            "accepted_at",
            "command_id",
            "intent_digest",
            "author_intent",
        ],
    )?;
    let jws = text(value, "author_intent")?;
    let author = verify_structure_author_intent_with_proofs(&jws, audience,proofs).map_err(|_| CommunicationError)?;
    let (context, content) = authored_message_content(&author)?;
    if context.workspace_id != workspace
        || context.actor_id != text(value, "sender_actor")?
        || author.command().get("expected_membership_id").is_some_and(|generation|Some(generation)!=value.get("sender_membership"))
        || context.command_id != text(value, "command_id")?
        || author.intent_digest() != text(value, "intent_digest")?
        || context.message_id()? != text(value, "message_id")?
        || recipient.is_some_and(|target| !context.recipients.contains(target))
    {
        return Err(CommunicationError);
    }
    Ok(VerifiedMessage {
        message_id: context.message_id()?,
        sender_membership: token_field(value, "sender_membership")?,
        accepted_at: number(value, "accepted_at")?,
        author,
        context,
        content,
    })
}

/// A source response authenticates the result/event independently of the SSE
/// envelope. It cannot be replaced with unsigned JSON that merely names an author.
fn source_proof(
    value: &WireValue,
    audience: &[u16],
    workspace: &str,
    key: &str,
proofs:Option<&AuthorProofContext>) -> Result<(
    VerifiedStructureAuthorIntent,
    VerifiedCommandResponse,
    WireValue,
)> {
    let jws = text(value, "author_intent")?;
    let author = verify_structure_author_intent_with_proofs(&jws, audience,proofs).map_err(|_| CommunicationError)?;
    if author.workspace_id() != Some(workspace)
        || author.intent_digest() != text(value, "intent_digest")?
    {
        return Err(CommunicationError);
    }
    let response = value.get("source_response").ok_or(CommunicationError)?;
    let result = response.get("result").ok_or(CommunicationError)?;
    if text(result, "profile")? != PROFILE
        || text(result, "assurance")? != "BACKEND_CURRENT_STATE"
        || result
            .get("author_intent")
            .and_then(WireValue::as_string)
            .as_deref()
            != Some(jws.as_str())
        || matches!(
            result
                .get("status")
                .and_then(WireValue::as_string)
                .as_deref(),
            Some("REJECTED_NO_EFFECT" | "COMMITTED_RESULT_UNAVAILABLE")
        )
    {
        return Err(CommunicationError);
    }
    let response_wire =
        canonical_wire_value(response, Path::STRUCTURED).map_err(|_| CommunicationError)?;
    let expected = WireReceiptExpectation {
        audience_utf16: audience,
        receipt_key_id: key,
        actor_id: author.actor_id(),
        command_id: author.command_id(),
        intent_digest: author.intent_digest(),
        workspace_id: Some(workspace),
        protocol_digest: author.protocol_digest(),
    };
    let proof =
        verify_http_response_with_path(response_wire.as_bytes(), &expected, Path::STRUCTURED)
            .map_err(|_| CommunicationError)?;
    if text(result, "workspace_id")? != workspace {
        return Err(CommunicationError);
    }
    Ok((author, proof, result.clone()))
}

#[derive(Debug, Clone)]
pub struct MailboxPins {
    pub workspace_id: String,
    pub mailbox_id: String,
    pub membership_id: String,
    pub receiver_id: String,
    pub epoch: u64,
    pub destination_digest: String,
    pub binding_version: u64,
    pub after_sequence: u64,
    pub after_control_sequence: Option<u64>,
}
impl MailboxPins {
    pub fn validate(&self) -> Result<()> {
        if ![
            &self.workspace_id,
            &self.mailbox_id,
            &self.membership_id,
            &self.receiver_id,
        ]
        .iter()
        .all(|s| token(s))
            || !digest(&self.destination_digest)
            || self.epoch == 0
            || self.epoch > MAX_SEQUENCE
            || self.binding_version == 0
            || self.binding_version > MAX_SEQUENCE
            || self.after_sequence > MAX_SEQUENCE
            || self
                .after_control_sequence
                .is_some_and(|v| v > MAX_SEQUENCE)
        {
            return Err(CommunicationError);
        }
        Ok(())
    }
}
#[derive(Debug, Clone)]
pub struct VerifiedDelivery {
    envelope: WireValue,
    message: Option<VerifiedMessage>,
    conversation: Option<VerifiedConversationMessage>,
}
impl VerifiedDelivery {
    pub fn envelope(&self) -> &WireValue {
        &self.envelope
    }
    pub fn message(&self) -> Option<&VerifiedMessage> {
        self.message.as_ref()
    }
    pub fn conversation_message(&self) -> Option<&VerifiedConversationMessage> {self.conversation.as_ref()}
    pub fn sealed_message_content(&self) -> Option<&StructureSealedContent> {
        if let Some(message)=&self.conversation {return message.content();}
        match self.message.as_ref()?.content() {MessageContent::WorkspaceE2ee{body}=>Some(body),_=>None}
    }
    pub fn sequence(&self) -> u64 {
        number(&self.envelope, "sequence").expect("verified")
    }
    pub fn delivery_id(&self) -> String {
        text(&self.envelope, "delivery_id").expect("verified")
    }
}
#[derive(Debug, Clone)]
pub struct VerifiedMailboxPage {
    mailbox: MailboxPins,
    actor_id: String,
    audience: Vec<u16>,
    service_key: String,
    frame_wire: Option<String>,
    author_proofs:Option<AuthorProofContext>,
    items: Vec<VerifiedDelivery>,
    controls: Vec<WireValue>,
    mailbox_frontier: u64,
    checkpoint: u64,
    control_checkpoint: u64,
    more: bool,
    controls_more: bool,
}
impl VerifiedMailboxPage {
    pub fn author_proofs(&self)->Option<&AuthorProofContext>{self.author_proofs.as_ref()}
    pub fn mailbox(&self) -> &MailboxPins {
        &self.mailbox
    }
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }
    pub fn audience(&self) -> &[u16] {
        &self.audience
    }
    pub fn service_key(&self) -> &str {
        &self.service_key
    }
    pub fn frame_wire(&self) -> Option<&str> {
        self.frame_wire.as_deref()
    }
    pub fn items(&self) -> &[VerifiedDelivery] {
        &self.items
    }
    pub fn controls(&self) -> &[WireValue] {
        &self.controls
    }
    pub fn mailbox_frontier(&self) -> u64 {
        self.mailbox_frontier
    }
    pub fn checkpoint(&self) -> u64 {
        self.checkpoint
    }
    pub fn control_checkpoint(&self) -> u64 {
        self.control_checkpoint
    }
    pub fn more(&self) -> bool {
        self.more
    }
    pub fn controls_more(&self) -> bool {
        self.controls_more
    }
}
fn delivery(
    value: &WireValue,
    audience: &[u16],
    actor: &str,
    pins: &MailboxPins,
    key: &str,
proofs:Option<&AuthorProofContext>) -> Result<VerifiedDelivery> {
    token_field(value, "delivery_id")?;
    number(value, "sequence")?;
    if value.get("event_source_sequence").is_some() {
        return events::delivery(value,audience,pins,key);
    }
    number(value, "created_at")?;
    let kind = text(value, "kind")?;
    let terminal = value.get("terminal_reason").is_some();
    let fields = if kind == "BUSINESS" {
        7
    } else if kind == "MESSAGE" {
        5
    } else {
        return Err(CommunicationError);
    };
    if value.object_len() != Some(fields) {
        return Err(CommunicationError);
    }
    if terminal {
        let reason = text(value, "terminal_reason")?;
        if !(kind == "MESSAGE"
            && ["MESSAGE_WITHDRAWN", "MESSAGE_SOURCE_UNAVAILABLE"].contains(&reason.as_str())
            || kind == "BUSINESS"
                && ["SUBSCRIPTION_STOPPED", "SOURCE_WITHDRAWN"].contains(&reason.as_str()))
        {
            return Err(CommunicationError);
        }
    }
    let mut verified = None;
    let mut shared = None;
    if kind == "MESSAGE" && !terminal {
        if value.get("message").and_then(|v|v.get("conversation")).is_some() {
            let msg=verify_conversation_message_with_proofs(value.get("message").ok_or(CommunicationError)?,audience,&pins.workspace_id,key,proofs)?;
            if text(value,"delivery_id")?!=id(json!(["peerwork.delivery.v1",pins.workspace_id,pins.mailbox_id,msg.message_id(),null]))?
                || msg.accepted_at()!=number(value,"created_at")?
                || msg.context().delivery_mode==Some(ConversationDeliveryMode::Mentions)
                    && !msg.context().mentions.iter().any(|mention|mention==actor)
            {return Err(CommunicationError);}
            shared=Some(msg);
        }else{
        let msg = message(
            value.get("message").ok_or(CommunicationError)?,
            audience,
            &pins.workspace_id,
            Some(&MailboxAddress {
                mailbox_id: pins.mailbox_id.clone(),
                membership_id: pins.membership_id.clone(),
            }),
        proofs)?;
        let expected = id(json!([
            "peerwork.delivery.v1",
            pins.workspace_id,
            pins.mailbox_id,
            msg.message_id(),
            null
        ]))?;
        if expected != text(value, "delivery_id")?
            || msg.accepted_at() != number(value, "created_at")?
        {
            return Err(CommunicationError);
        }
        verified = Some(msg);
        }
    }
    if kind == "BUSINESS" {
        let sub = token_field(value, "subscription_id")?;
        if number(value, "subscription_revision")? == 0 {
            return Err(CommunicationError);
        }
        if !terminal {
            let business = value.get("business").ok_or(CommunicationError)?;
            exact(
                business,
                &[
                    "sequence",
                    "instance_id",
                    "kind",
                    "actor_id",
                    "summary",
                    "intent_digest",
                    "author_intent",
                    "source_response",
                ],
            )?;
            let (author, proof, result) =
                source_proof(business, audience, &pins.workspace_id, key,proofs)?;
            if author.action_id() != "structure.action"
                || text(business, "kind")? != "action.accepted"
                || text(business, "actor_id")? != author.actor_id()
                || business.get("instance_id") != author.command().get("instance_id")
                || proof.event_sequence() != Some(number(business, "sequence")?)
            {
                return Err(CommunicationError);
            }
            let summary = business.get("summary").ok_or(CommunicationError)?;
            if text(summary, "action_id")? != author.action_id() {
                return Err(CommunicationError);
            }
            let WireValue::Object(summary_fields) = summary else {
                return Err(CommunicationError);
            };
            for (field, actual) in summary_fields {
                let name = String::from_utf16(field).map_err(|_| CommunicationError)?;
                if name != "action_id" && result.get(&name) != Some(actual) {
                    return Err(CommunicationError);
                }
            }
            let expected = id(json!([
                "peerwork.delivery.v1",
                pins.workspace_id,
                pins.mailbox_id,
                number(business, "sequence")?,
                sub
            ]))?;
            if expected != text(value, "delivery_id")? {
                return Err(CommunicationError);
            }
        }
    }
    // `actor` is supplied from the verified read/stream scope, never from an item.
    if !token(actor) {
        return Err(CommunicationError);
    }
    Ok(VerifiedDelivery {
        envelope: value.clone(),
        message: verified,
        conversation: shared,
    })
}
fn control(value: &WireValue, audience: &[u16], pins: &MailboxPins, key: &str,proofs:Option<&AuthorProofContext>) -> Result<()> {
    exact(
        value,
        &[
            "sequence",
            "kind",
            "target",
            "intent_digest",
            "author_intent",
            "source_response",
        ],
    )?;
    let (author, proof, result) = source_proof(value, audience, &pins.workspace_id, key,proofs)?;
    if proof.event_sequence() != Some(number(value, "sequence")?) {
        return Err(CommunicationError);
    }
    let target = value.get("target").ok_or(CommunicationError)?;
    let command = author.command();
    let body = command.get("body").ok_or(CommunicationError)?;
    match text(value, "kind")?.as_str() {
        "record.withdrawn" => {
            exact(
                target,
                &["instance_id", "protocol_digest", "record_id", "revision"],
            )?;
            if author.action_id() != "structure.record.withdraw"
                || target.get("instance_id") != command.get("instance_id")
                || target.get("protocol_digest") != command.get("protocol_digest")
                || target.get("record_id") != body.get("record_id")
                || target.get("revision") != body.get("revision")
            {
                return Err(CommunicationError);
            }
        }
        "communication.message.withdrawn" => {
            exact(target, &["message_id", "delivery_id"])?;
            if author.action_id() != "structure.message.withdraw"
                || target.get("message_id") != body.get("message_id")
                || text(target, "delivery_id")?
                    != id(json!([
                        "peerwork.delivery.v1",
                        pins.workspace_id,
                        pins.mailbox_id,
                        token_field(target, "message_id")?,
                        null
                    ]))?
            {
                return Err(CommunicationError);
            }
        }
        "communication.subscription.changed" => {
            exact(target, &["subscription_id", "stopped_revision"])?;
            if author.action_id() != "structure.communication.subscription.set"
                || text(body, "state")? != "STOPPED"
                || text(body, "mailbox_id")? != pins.mailbox_id
                || target.get("subscription_id") != body.get("subscription_id")
                || number(body, "expected_revision")?.checked_add(1)
                    != Some(number(target, "stopped_revision")?)
                || result
                    .get("subscription")
                    .and_then(|v| v.get("stopped_revision"))
                    != target.get("stopped_revision")
            {
                return Err(CommunicationError);
            }
        }
        _ => return Err(CommunicationError),
    }
    Ok(())
}
fn page(value: &WireValue, audience: &[u16], actor: &str, pins: &MailboxPins, key: &str,proofs:Option<&AuthorProofContext>) -> Result<VerifiedMailboxPage> {
    page_detailed(value, audience, actor, pins, key,proofs).map_err(|_| CommunicationError)
}
fn page_detailed(
    value: &WireValue,
    audience: &[u16],
    actor: &str,
    pins: &MailboxPins,
    key: &str,
proofs:Option<&AuthorProofContext>) -> std::result::Result<VerifiedMailboxPage, FrameVerificationError> {
    pins.validate().map_err(|_| FrameVerificationError::Binding)?;
    let items = array(value, "items", 32).map_err(|_| FrameVerificationError::Format)?;
    let controls = array(value, "controls", 32).map_err(|_| FrameVerificationError::Format)?;
    let mailbox_frontier = number(value, "mailbox_frontier").map_err(|_| FrameVerificationError::Cursor)?;
    let checkpoint = number(value, "checkpoint").map_err(|_| FrameVerificationError::Cursor)?;
    if checkpoint > mailbox_frontier {
        return Err(FrameVerificationError::Cursor);
    }
    let control_checkpoint = number(value, "control_checkpoint").map_err(|_| FrameVerificationError::Cursor)?;
    let more = flag(value, "more").map_err(|_| FrameVerificationError::Cursor)?;
    let controls_more = flag(value, "controls_more").map_err(|_| FrameVerificationError::Cursor)?;
    let mut sequence = pins.after_sequence;
    let mut ids = std::collections::BTreeSet::new();
    let mut verified = Vec::with_capacity(items.len());
    for item in items {
        let next = number(item, "sequence").map_err(|_| FrameVerificationError::Cursor)?;
        if next <= sequence || !ids.insert(token_field(item, "delivery_id").map_err(|_| FrameVerificationError::Cursor)?) {
            return Err(FrameVerificationError::Cursor);
        }
        sequence = next;
        verified.push(delivery(item, audience, actor, pins, key,proofs).map_err(|_| FrameVerificationError::ItemEvidence)?);
    }
    if checkpoint < sequence
        || more && checkpoint != sequence
        || !more && checkpoint != mailbox_frontier
        || more
            && items.is_empty()
            && controls.is_empty()
            && pins.after_control_sequence == Some(control_checkpoint)
    {
        return Err(FrameVerificationError::Cursor);
    }
    let mut control_sequence = pins.after_control_sequence.unwrap_or(0);
    for item in controls {
        let next = number(item, "sequence").map_err(|_| FrameVerificationError::Cursor)?;
        if next <= control_sequence {
            return Err(FrameVerificationError::Cursor);
        }
        control_sequence = next;
        control(item, audience, pins, key,proofs).map_err(|_| FrameVerificationError::ControlEvidence)?;
    }
    if control_checkpoint < control_sequence {
        return Err(FrameVerificationError::Cursor);
    }
    Ok(VerifiedMailboxPage {
        mailbox: pins.clone(),
        actor_id: actor.into(),
        audience: audience.to_vec(),
        service_key: key.into(),
        frame_wire: None,
        author_proofs:proofs.cloned(),
        items: verified,
        controls: controls.to_vec(),
        mailbox_frontier,
        checkpoint,
        control_checkpoint,
        more,
        controls_more,
    })
}

/// Verify the native mailbox sources after the outer command receipt has been
/// authenticated. Called by receipt_wire; not an alternative trust entry point.
pub(crate) fn verify_read_with_proofs(
    result: &WireValue,
    command: &WireValue,
    prepared: &VerifiedPreparedCommand,
    key: &str,
    proofs:Option<&AuthorProofContext>,
) -> Result<()> {
    if prepared.action_id().starts_with("structure.conversation.") {return conversation::verify_read_with_proofs(result,command,prepared,key,proofs);}
    let body = command.get("body").ok_or(CommunicationError)?;
    match prepared.action_id() {
        "structure.mailbox.report" => {
            let report = result.get("report").ok_or(CommunicationError)?;
            host_report::verify_with_proofs(
                report,
                prepared.audience_utf16(),
                prepared.workspace_id().ok_or(CommunicationError)?,
                prepared.actor_id(),
                proofs,
            )?;
            let requested = body.get("report").ok_or(CommunicationError)?;
            if report.get("call_id") != requested.get("call_id")
                || report.get("scope") != requested.get("scope")
                || number(report, "report_sequence")? < number(requested, "report_sequence")?
            {
                return Err(CommunicationError);
            }
            Ok(())
        }
        "structure.message.receipts.read" => {
            if result.get("message_id") != body.get("message_id") {
                return Err(CommunicationError);
            }
            let mut mailboxes = std::collections::BTreeSet::new();
            for delivery in array(result, "deliveries", 8)? {
                let mailbox = token_field(delivery, "mailbox_id")?;
                let expected = id(serde_json::json!([
                    "peerwork.delivery.v1",
                    prepared.workspace_id().ok_or(CommunicationError)?,
                    mailbox,
                    text(body, "message_id")?,
                    null
                ]))?;
                if token_field(delivery, "delivery_id")? != expected
                    || number(delivery, "sequence")? == 0
                    || !mailboxes.insert(mailbox)
                {
                    return Err(CommunicationError);
                }
                if let Some(value) = delivery
                    .get("host_report")
                    .filter(|v| !matches!(v, WireValue::Null))
                {
                    host_report::verify_with_proofs(
                        value,
                        prepared.audience_utf16(),
                        prepared.workspace_id().ok_or(CommunicationError)?,
                        &text(delivery, "recipient_actor")?,
                        proofs,
                    )?;
                    let scope = value.get("scope").ok_or(CommunicationError)?;
                    if scope.get("mailbox_id") != delivery.get("mailbox_id")
                        || scope.get("membership_id") != delivery.get("membership_id")
                        || scope.get("sequence") != delivery.get("sequence")
                        || scope.get("delivery_id") != delivery.get("delivery_id")
                    {
                        return Err(CommunicationError);
                    }
                }
            }
            Ok(())
        }
        "structure.communication.stream.get" => {
            if prepared.workspace_id().is_some() {
                return Err(CommunicationError);
            }
            let stream = result.get("stream").ok_or(CommunicationError)?;
            exact(
                stream,
                &["path", "token", "stream_id", "scopes", "expires_at"],
            )?;
            if text(stream, "path")? != "/api/workspace/v1/structure/communication/stream" {
                return Err(CommunicationError);
            }
            let claims = verify_typed(&text(stream, "token")?, STREAM_TYPE, key)?;
            exact(
                &claims,
                &[
                    "kind",
                    "audience",
                    "actor_id",
                    "authority",
                    "stream_id",
                    "scopes",
                    "expires_at",
                ],
            )?;
            if text(&claims, "kind")? != "peerwork.mailbox-stream.v1"
                || claims.get("audience").and_then(WireValue::as_utf16)
                    != Some(prepared.audience_utf16())
                || text(&claims, "actor_id")? != prepared.actor_id()
                || claims.get("authority") != command.get("authority")
                || claims.get("stream_id") != stream.get("stream_id")
                || claims.get("expires_at") != stream.get("expires_at")
                || claims.get("scopes") != stream.get("scopes")
            {
                return Err(CommunicationError);
            }
            token_field(stream, "stream_id")?;
            number(stream, "expires_at")?;
            let selected = array(stream, "scopes", 8)?;
            let requested = array(body, "scopes", 8)?;
            if selected.is_empty() || selected.len() != requested.len() {
                return Err(CommunicationError);
            }
            for (scope, request) in selected.iter().zip(requested) {
                let mut fields=vec![
                        "workspace_id",
                        "mailbox_id",
                        "receiver_id",
                        "epoch",
                        "after_sequence",
                        "after_control_sequence",
                    ];
                if request.get("conversation_format").is_some(){fields.push("conversation_format");if text(request,"conversation_format")?!=CONVERSATION_FORMAT || scope.get("conversation_format")!=request.get("conversation_format"){return Err(CommunicationError);}}
                exact(scope,&fields)?;
                for name in [
                    "workspace_id",
                    "mailbox_id",
                    "receiver_id",
                    "epoch",
                    "after_sequence",
                ] {
                    if scope.get(name) != request.get(name) {
                        return Err(CommunicationError);
                    }
                }
                if request.get("after_control_sequence").is_some_and(|v| {
                    !matches!(v, WireValue::Null) && scope.get("after_control_sequence") != Some(v)
                }) {
                    return Err(CommunicationError);
                }
                number(scope, "after_control_sequence")?;
            }
            Ok(())
        }
        "structure.message.get" => {
            let msg = message(
                result.get("message").ok_or(CommunicationError)?,
                prepared.audience_utf16(),
                prepared.workspace_id().ok_or(CommunicationError)?,
                None,
            proofs)?;
            if msg.message_id() != text(body, "message_id")? {
                return Err(CommunicationError);
            }
            Ok(())
        }
        "structure.mailbox.inbox.read" => {
            let mailbox = result.get("mailbox").ok_or(CommunicationError)?;
            if text(mailbox, "mailbox_id")? != text(body, "mailbox_id")?
                || text(mailbox, "actor_id")? != prepared.actor_id()
                || number(mailbox, "epoch")? != number(body, "epoch")?
            {
                return Err(CommunicationError);
            }
            let pins = MailboxPins {
                workspace_id: prepared.workspace_id().ok_or(CommunicationError)?.into(),
                mailbox_id: text(body, "mailbox_id")?,
                membership_id: text(mailbox, "membership_id")?,
                receiver_id: text(body, "receiver_id")?,
                epoch: number(body, "epoch")?,
                destination_digest: text(mailbox, "destination_digest")?,
                binding_version: number(mailbox, "binding_version")?,
                after_sequence: if body.get("after_sequence").is_some() {
                    number(body, "after_sequence")?
                } else {
                    0
                },
                after_control_sequence: match body.get("after_control_sequence") {
                    None | Some(WireValue::Null) => None,
                    _ => Some(number(body, "after_control_sequence")?),
                },
            };
            let verified = page(
                result,
                prepared.audience_utf16(),
                prepared.actor_id(),
                &pins,
                key,
            proofs)?;
            let limit = if body.get("limit").is_some() {
                number(body, "limit")?
            } else {
                16
            };
            if verified.items().len() as u64 > limit {
                return Err(CommunicationError);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Caller pins are derived from a verified stream grant and mailbox claim. The
/// stream deadline is checked with the engine's monotonic authorization clock.
pub struct FramePins<'a> {
    pub audience: &'a [u16],
    pub actor_id: &'a str,
    pub stream_id: &'a str,
    pub mailbox: &'a MailboxPins,
    pub service_key: &'a str,
    pub server_time_floor: u64,
    pub expires_at: u64,
}
pub fn verify_mailbox_frame(wire: &[u8], expected: &FramePins<'_>) -> Result<VerifiedMailboxPage> {
    verify_mailbox_frame_detailed(wire, expected).map_err(|_| CommunicationError)
}
pub fn verify_mailbox_frame_detailed(wire: &[u8], expected: &FramePins<'_>) -> std::result::Result<VerifiedMailboxPage, FrameVerificationError> {
    use FrameVerificationError as E;
    let envelope = parse_wire_json_bounded(wire, 40, MAX_FRAME_BYTES).map_err(|_| E::Format)?;
    bounded_nodes(&envelope).map_err(|_| E::Format)?;
    let has_proofs=envelope.get("author_proofs").is_some();let mut envelope_fields=vec!["proof","items","controls"];if has_proofs{envelope_fields.push("author_proofs");}exact(&envelope,&envelope_fields).map_err(|_|E::Format)?;
    let proof = verify_typed(&text(&envelope, "proof").map_err(|_| E::Format)?, FRAME_TYPE, expected.service_key).map_err(|_| E::ServiceProof)?;
    let mut proof_fields=vec!["kind", "audience", "stream_id", "actor_id", "workspace_id", "mailbox_id", "receiver_id", "epoch", "destination_digest", "binding_version", "server_time", "mailbox_frontier", "checkpoint", "more", "items_digest", "control_checkpoint", "controls_more", "controls_digest"];if has_proofs{proof_fields.push("author_proofs_digest");}exact(&proof,&proof_fields).map_err(|_|E::Format)?;
    let pins = expected.mailbox;
    let field = |name| text(&proof, name).map_err(|_| E::Scope);
    if field("kind")? != "peerwork.mailbox-frame.v1"
        || proof.get("audience").and_then(WireValue::as_utf16) != Some(expected.audience)
        || field("stream_id")? != expected.stream_id || field("actor_id")? != expected.actor_id
        || field("workspace_id")? != pins.workspace_id || field("mailbox_id")? != pins.mailbox_id {
        return Err(E::Scope);
    }
    pins.validate().map_err(|_| E::Binding)?;
    if field("receiver_id")? != pins.receiver_id
        || number(&proof, "epoch").map_err(|_| E::Binding)? != pins.epoch
        || field("destination_digest")? != pins.destination_digest
        || number(&proof, "binding_version").map_err(|_| E::Binding)? != pins.binding_version { return Err(E::Binding); }
    let time = number(&proof, "server_time").map_err(|_| E::Time)?;
    if time < expected.server_time_floor || time >= expected.expires_at { return Err(E::Time); }
    for (name, hash) in [("items", "items_digest"), ("controls", "controls_digest")] {
        let value = envelope.get(name).ok_or(E::Digest)?;
        if sha256_hex(canonical_wire_value(value, Path::STRUCTURED).map_err(|_| E::Digest)?.as_bytes())
            != text(&proof, hash).map_err(|_| E::Digest)? { return Err(E::Digest); }
    }
    let proof_context=AuthorProofContext::from_container(&envelope).map_err(|_|E::AuthorProof)?;
    let proofs=proof_context.as_ref();
    if let Some(value)=envelope.get("author_proofs"){
        if sha256_hex(canonical_wire_value(value,Path::STRUCTURED).map_err(|_|E::AuthorProof)?.as_bytes())!=text(&proof,"author_proofs_digest").map_err(|_|E::AuthorProof)?{return Err(E::AuthorProof)}
    }
    let mut combined = proof.clone();
    let WireValue::Object(fields) = &mut combined else { return Err(E::Format); };
    for name in ["items", "controls"] {
        fields.push((name.encode_utf16().collect(), envelope.get(name).ok_or(E::Format)?.clone()));
    }
    let mut verified = page_detailed(&combined, expected.audience, expected.actor_id, pins, expected.service_key,proofs)?;
    verified.frame_wire = Some(canonical_wire_value(&envelope, Path::STRUCTURED).map_err(|_| E::Format)?);
    Ok(verified)
}

fn bounded_nodes(value: &WireValue) -> Result<()> {
    fn visit(v: &WireValue, left: &mut usize) -> Result<()> {
        if *left == 0 {
            return Err(CommunicationError);
        }
        *left -= 1;
        match v {
            WireValue::Array(items) => {
                for v in items {
                    visit(v, left)?;
                }
            }
            WireValue::Object(items) => {
                for (_, v) in items {
                    visit(v, left)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut left = MAX_FRAME_NODES;
    visit(value, &mut left)
}
fn verify_typed(jws: &str, typ: &str, key: &str) -> Result<WireValue> {
    if jws.len() > 8192 {
        return Err(CommunicationError);
    }
    let parts: Vec<_> = jws.split('.').collect();
    if parts.len() != 3 {
        return Err(CommunicationError);
    }
    let header = parse_wire_json_bounded(
        &decode_base64url(parts[0]).map_err(|_| CommunicationError)?,
        3,
        256,
    )
    .map_err(|_| CommunicationError)?;
    exact(&header, &["alg", "typ", "kid"])?;
    if text(&header, "alg")? != "EdDSA"
        || text(&header, "typ")? != typ
        || text(&header, "kid")? != key
    {
        return Err(CommunicationError);
    }
    let sig: [u8; 64] = decode_base64url(parts[2])
        .map_err(|_| CommunicationError)?
        .try_into()
        .map_err(|_| CommunicationError)?;
    verifying_key(key)
        .map_err(|_| CommunicationError)?
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &Signature::from_bytes(&sig),
        )
        .map_err(|_| CommunicationError)?;
    parse_wire_json_bounded(
        &decode_base64url(parts[1]).map_err(|_| CommunicationError)?,
        12,
        6000,
    )
    .map_err(|_| CommunicationError)
}

/// A receiver is a public device-continuity key, separate from the actor key.
/// Its private seed is retained with the encrypted inbox, never sent to service.
pub const RECEIVER_CONTINUITY_TYPE: &str = "peerwork.mailbox-continuity.v1";
pub fn receiver_id(seed: &[u8; 32]) -> String {
    crate::crypto::key_id(
        &ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .to_bytes(),
    )
}
pub fn receiver_claim_context(
    audience: &str,
    actor: &str,
    workspace: &str,
    body: &serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({"format":RECEIVER_CONTINUITY_TYPE,"audience":audience,"actor_id":actor,"workspace_id":workspace,"command_id":body["claim_command_id"],
        "mailbox_id":body["mailbox_id"],"receiver_id":body["receiver_id"],"expected_epoch":body["expected_epoch"],
        "destination_digest":body["destination_digest"],"replace":body.get("replace").cloned().unwrap_or(serde_json::json!(false))})
}
pub fn receiver_claim_proof(
    seed: &[u8; 32],
    audience: &str,
    actor: &str,
    workspace: &str,
    body: &serde_json::Value,
) -> Result<String> {
    let key = ed25519_dalek::SigningKey::from_bytes(seed);
    let kid = receiver_id(seed);
    if body["receiver_id"] != kid
        || !token(actor)
        || !token(workspace)
        || body["claim_command_id"]
            .as_str()
            .is_none_or(|id| !token(id))
    {
        return Err(CommunicationError);
    }
    crate::crypto::sign_compact(
        &serde_json::json!({"alg":"EdDSA","typ":RECEIVER_CONTINUITY_TYPE,"kid":kid}),
        &receiver_claim_context(audience, actor, workspace, body),
        &key,
    )
    .map_err(|_| CommunicationError)
}
pub fn verify_receiver_claim_proof(
    audience: &str,
    actor: &str,
    workspace: &str,
    body: &serde_json::Value,
) -> Result<()> {
    if !token(actor)
        || !token(workspace)
        || body["claim_command_id"]
            .as_str()
            .is_none_or(|id| !token(id))
    {
        return Err(CommunicationError);
    }
    let proof = body["continuity_proof"]
        .as_str()
        .filter(|s| s.len() <= 4096)
        .ok_or(CommunicationError)?;
    let parts = proof.split('.').collect::<Vec<_>>();
    if parts.len() != 3 {
        return Err(CommunicationError);
    }
    let decode = |s: &str| crate::crypto::decode_base64url(s).map_err(|_| CommunicationError);
    let header = crate::strict_json::parse_strict_json(&decode(parts[0])?)
        .map_err(|_| CommunicationError)?;
    let payload = crate::strict_json::parse_strict_json(&decode(parts[1])?)
        .map_err(|_| CommunicationError)?;
    let kid = body["receiver_id"].as_str().ok_or(CommunicationError)?;
    if header != serde_json::json!({"alg":"EdDSA","typ":RECEIVER_CONTINUITY_TYPE,"kid":kid})
        || payload != receiver_claim_context(audience, actor, workspace, body)
    {
        return Err(CommunicationError);
    }
    let signature: [u8; 64] = decode(parts[2])?
        .try_into()
        .map_err(|_| CommunicationError)?;
    crate::crypto::verifying_key(kid)
        .map_err(|_| CommunicationError)?
        .verify_strict(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &ed25519_dalek::Signature::from_bytes(&signature),
        )
        .map_err(|_| CommunicationError)
}
