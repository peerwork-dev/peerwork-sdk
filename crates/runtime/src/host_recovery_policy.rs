//! Host failures are recovery facts, not new authority or input receipts.
use serde_json::{json, Value};
use std::time::Duration;

pub(crate) const BOUND_RECEIVER: &str = "RECEIVER_ALREADY_BOUND_TO_ANOTHER_HOST";
const LEGACY_BOUND_RECEIVER: &str = "CLAUDE_CHANNEL_SOURCE_ALREADY_BOUND_TO_ANOTHER_HOST";

pub(crate) fn bound_receiver_error(phase: &str) -> crate::participant::ParticipantError {
    let mut error = crate::participant::ParticipantError::local(BOUND_RECEIVER, phase);
    error.recovery = action(BOUND_RECEIVER).into();
    let mut details = diagnostic(BOUND_RECEIVER);
    details["required_source"] = json!("UNBOUND_NATIVE_INBOX");
    error.details = Some(details);
    error
}

pub(crate) fn background_receiver_error(error: crate::participant::ParticipantError) -> crate::participant::ParticipantError {
    if error.code == LEGACY_BOUND_RECEIVER {
        return bound_receiver_error(&error.phase);
    }
    error
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Policy { Retry, Observe, Change, Defer }
pub(crate) fn policy(code: &str) -> Policy {
    match code {
        "HOST_SESSION_OWNERSHIP_CONFLICT" | "HOST_SESSION_ALREADY_OWNED" | "HOST_SESSION_NOT_LOADED"
        | "AGY_STDIO_SESSION_ALREADY_OWNED" | "AGY_STDIO_PREVIOUS_PROCESS_RUNNING" => Policy::Observe,
        "CONTENT_KEY_FOLLOW_NOT_REGISTERED" | "CONTENT_KEY_FOLLOW_EXPIRED" | "CONTENT_KEY_GRANT_MISSING" => Policy::Observe,
        "HOST_WAITING_APPROVAL" | "HOST_BUSY" => Policy::Defer,
        "HOST_BINDING_MISMATCH" | "HOST_SESSION_BINDING_UNAVAILABLE" |
        "HOST_ACCESS_DENIED" | "HOST_AUTHENTICATION_FAILED" | "HOST_API_UNSUPPORTED" |
        "HOST_CONFIG_INVALID" | "HOST_ENDPOINT_INVALID" | "HOST_SELECTION_CONFLICT" | "CODEX_ROUTE_AMBIGUOUS" |
        "OPENCODE_SERVICE_INVALID" | "OPENCODE_SERVICE_SELECTION_REQUIRED" | "OPENCODE_SESSION_SELECTION_REQUIRED" |
        "OPENCODE_RESOURCE_NOT_FOUND" | "OPENCODE_SESSION_ARCHIVED" |
        "HOST_STATE_INVALID" | "HOST_BINDING_CHANGED_REQUIRES_REVIEW" |
        "HOST_SUBSCRIPTION_CONFLICT" | "HOST_CLIENT_BINDING_CHANGED" |
        "HOST_KIND_UNSUPPORTED" | "HOST_UNIX_ENDPOINT_UNSUPPORTED" |
        "CODEX_EXECUTABLE_REQUIRED" | "CODEX_EXECUTABLE_INVALID" |
        "CODEX_EXECUTABLE_UNTRUSTED" | "CODEX_HOME_INVALID" | "CODEX_HOME_REQUIRED" |
        "CODEX_HOST_USER_MISMATCH" | "ANTIGRAVITY_SIDECAR_REQUIRED" |
        "AGY_HOST_ENVIRONMENT_INVALID" | "AGY_HOST_ENVIRONMENT_UNAVAILABLE" |
        "AGY_ACP_RESUME_UNSUPPORTED" | "AGY_ACP_ORIGINAL_SESSION_UNAVAILABLE" |
        BOUND_RECEIVER | LEGACY_BOUND_RECEIVER |
        "CLAUDE_CHANNEL_LAUNCH_REQUIRED" | "CLAUDE_CHANNEL_LAUNCH_MISMATCH" |
        "CLAUDE_CHANNEL_CONFIRMATION_EXPIRED" |
        "CLAUDE_CHANNEL_SESSION_ENDED" | "CLAUDE_CHANNEL_LIFECYCLE_UNCONFIRMED" |
        "CLAUDE_CHANNEL_SESSION_SELECTION_REQUIRED" | "CLAUDE_CHANNEL_SESSION_MISMATCH" |
        "CLAUDE_CHANNEL_RUNTIME_UPGRADE_REQUIRED" | "CLAUDE_CHANNEL_LAUNCH_UNSUPPORTED" => Policy::Change,
        "CLAUDE_CHANNEL_LAUNCH_ALREADY_CONNECTED" | "CLAUDE_CHANNEL_LAUNCH_SUPERSEDED" => Policy::Observe,
        "CLAUDE_CHANNEL_CONFIRMATION_REQUIRED" => Policy::Defer,
        _ => Policy::Retry,
    }
}
pub(crate) fn action(code: &str) -> &'static str {
    match code {
        "CONTENT_KEY_FOLLOW_NOT_REGISTERED" | "CONTENT_KEY_FOLLOW_EXPIRED" => "REQUEST_OWNER_KEY_AUTHORIZATION",
        "CONTENT_KEY_GRANT_MISSING" => "REQUEST_OWNER_DELIVERY_REVIEW",
        "CONTENT_KEY_DELIVERY_PENDING" => "WAIT_FOR_KEY_DELIVERY",
        "ACCESS_STATE_BUSY" => "RESUME_ORIGINAL_OWNING_INTEGRATION",
        "BACKGROUND_NOTIFICATION_READ_PENDING" => "WAIT_FOR_CURRENT_SESSION_BATCH_READ",
        "BACKGROUND_LISTEN_NOT_ARMED" => "REARM_BACKGROUND_LISTENER_IN_CURRENT_SESSION",
        "CLAUDE_CHANNEL_STANDBY" => "WAIT_FOR_CURRENT_CLAUDE_CHANNEL_TO_CLOSE",
        "CLAUDE_CHANNEL_LAUNCH_ALREADY_CONNECTED" => "USE_THE_CHANNEL_ALREADY_RUNNING_IN_THIS_LAUNCH",
        "CLAUDE_CHANNEL_LAUNCH_SUPERSEDED" => "CONTINUE_ON_THE_SELECTED_CLAUDE_LAUNCH",
        "CLAUDE_CHANNEL_LAUNCH_REQUIRED" | "CLAUDE_CHANNEL_LAUNCH_MISMATCH" |
        "CLAUDE_CHANNEL_SESSION_ENDED" => "RESUME_ORIGINAL_CLAUDE_SESSION_WITH_INSTALLED_CHANNEL",
        "CLAUDE_CHANNEL_LIFECYCLE_UNCONFIRMED" => "REPAIR_LOCAL_CLAUDE_CHANNEL_HOOKS_AND_RESTART_ORIGINAL_SESSION",
        "CLAUDE_CHANNEL_CONFIRMATION_REQUIRED" => "WAIT_FOR_CURRENT_CLAUDE_CHANNEL_STARTUP_CHECK",
        "CLAUDE_CHANNEL_CONFIRMATION_EXPIRED" => "CHECK_CLAUDE_CHANNEL_REGISTRATION_AND_STARTUP_STATUS",
        "CLAUDE_CHANNEL_SESSION_SELECTION_REQUIRED" => "SELECT_THIS_CLAUDE_SESSION_FROM_THE_INTERACTIVE_TERMINAL",
        "CLAUDE_CHANNEL_SESSION_MISMATCH" => "RESUME_SELECTED_CLAUDE_SESSION_OR_EXPLICITLY_SELECT_ANOTHER",
        "CLAUDE_CHANNEL_RUNTIME_UPGRADE_REQUIRED" => "UPGRADE_ORIGINAL_LOCAL_RUNTIME",
        "HOST_SESSION_OWNERSHIP_CONFLICT" => "VERIFY_SELECTED_CODEX_ROUTE_AND_ORIGINAL_SESSION_OWNER",
        "HOST_SESSION_ALREADY_OWNED" => "REUSE_ORIGINAL_HOST_DISPATCHER",
        "HOST_SESSION_NOT_LOADED" => "LOAD_ORIGINAL_THREAD_ON_SELECTED_CODEX_ENDPOINT",
        "BRIDGE_UNAVAILABLE" => "RESTORE_ORIGINAL_BRIDGE",
        "CODEX_ROUTE_AMBIGUOUS" => "VERIFY_UNIQUE_CODEX_THREAD_OWNER",
        "HOST_API_UNSUPPORTED" => "UPDATE_OR_SELECT_SUPPORTED_ORIGINAL_HOST",
        "AGY_ACP_RESUME_UNSUPPORTED" => "UPDATE_AGY_FOR_ORIGINAL_SESSION_RESUME",
        "AGY_ACP_ORIGINAL_SESSION_UNAVAILABLE" => "VERIFY_ORIGINAL_AGY_SESSION_AND_PROJECT",
        "AGY_STDIO_SESSION_ALREADY_OWNED" | "AGY_STDIO_PREVIOUS_PROCESS_RUNNING" => "REUSE_ORIGINAL_AGY_DISPATCHER",
        "HOST_ACCESS_DENIED" | "HOST_AUTHENTICATION_FAILED" => "REPAIR_ORIGINAL_HOST_ACCESS",
        BOUND_RECEIVER | LEGACY_BOUND_RECEIVER => "USE_SELECTED_HOST_OR_EXPLICIT_REBIND",
        _ => match policy(code) { Policy::Retry => "WAIT_FOR_SAME_TARGET_RECOVERY", Policy::Defer => "WAIT_FOR_ORIGINAL_HOST", _ => "REPAIR_SELECTED_HOST_CONFIGURATION" },
    }
}
pub(crate) fn delay(code: &str, attempt: u32, salt: &str) -> Duration {
    match policy(code) {
        Policy::Observe | Policy::Change => Duration::from_secs(60),
        _ => crate::communication_host::operation::retry_delay(attempt, salt),
    }
}
pub(crate) fn diagnostic(code: &str) -> Value {
    let mut value=json!({"code":code,"retry_policy":match policy(code) {Policy::Retry=>"SAME_TARGET_BACKOFF",Policy::Observe=>"OBSERVE_OWNER",Policy::Change=>"WAIT_FOR_CONFIGURATION_CHANGE",Policy::Defer=>"WAIT_FOR_HOST"},"next_action":action(code)});
    if code=="HOST_SESSION_OWNERSHIP_CONFLICT" {
        value["owner_identity"]=json!("NOT_DETERMINED");
        value["exit_required"]=json!("NOT_DETERMINED");
        value["automatic_second_writer"]=json!(false);
        value["handover"]=json!("ONLY_AFTER_CONFIRMING_UNSUPPORTED_STANDALONE_OWNER");
    }
    value
}
/// A notification wait observes the original receiver; it does not reset or
/// authorize its stream. An actual quarantine must remain visible.
pub(crate) fn notification_wait_retry(error: &crate::participant::ParticipantError) -> bool {
    match error.code.as_str() {
        "NOTIFICATION_RECEIVER_PARTIALLY_AVAILABLE" | "RUNTIME_UNAVAILABLE" | "IPC_DISCONNECTED" | "IPC_OBSERVATION_TIMEOUT"
        | "IPC_HANDSHAKE_TIMEOUT" | "IPC_WRITE_TIMEOUT" | "ENDPOINT_NOT_FOUND" | "ENDPOINT_CHANGED"
        | "PRESENTATION_REBIND_PENDING" => true,
        "CLAUDE_CHANNEL_ALREADY_ACTIVE_OR_STATE_UNAVAILABLE" => error.details.as_ref()
            .is_some_and(|detail| detail["local_state"]["cause"] == "BUSY"),
        "NOTIFICATION_RECEIVER_NOT_VERIFIED" => error.details.as_ref().is_none_or(|detail| {
            let fault = &detail["verification_failure"];
            if !fault.is_null() {
                return fault["code"] == "STREAM_TIME_WINDOW_INVALID"
                    && fault["phase"] == "FRAME_VERIFICATION"
                    && fault["scope_authenticated"] == true;
            }
            !matches!(detail["state"].as_str(), Some("BLOCKED" | "LOCAL_STOPPED" | "PAUSED"))
                || detail["state"] == "BLOCKED" && matches!(detail["code"].as_str(),
                    Some("RESOURCE_EXHAUSTED" | "CAPACITY_RESERVATION_EXHAUSTED" | "KEY_SYNC_TIMEOUT"))
        }),
        _ => false,
    }
}

/// Structured host categories win; bounded legacy text is classified locally
/// and discarded. Never retain arbitrary host errors, paths, prompts or tokens.
pub(crate) fn rpc_error(value: &Value) -> &'static str {
    let category=value["data"]["type"].as_str().or_else(||value["data"]["code"].as_str()).unwrap_or("");
    if matches!(category,"activeWriter"|"active_writer"|"threadAlreadyActive"|"sessionAlreadyOwned"|"ACTIVE_WRITER") {return "HOST_SESSION_OWNERSHIP_CONFLICT";}
    if matches!(category,"unauthorized"|"authenticationFailed"|"UNAUTHORIZED") {return "HOST_AUTHENTICATION_FAILED";}
    if value["code"]==-32601 {return "HOST_API_UNSUPPORTED";}
    if let Some(message)=value["message"].as_str().filter(|s|s.len()<=4096) {
        let message=message.to_ascii_lowercase();
        if message.contains("active writer") || message.contains("active_writer") || message.contains("another process holds") && message.contains("session") {return "HOST_SESSION_OWNERSHIP_CONFLICT";}
    }
    "HOST_RPC_REJECTED"
}

#[cfg(test)] mod tests {
    use super::*;
    #[test]
    fn waiting_does_not_treat_invalid_evidence_or_revocation_as_transient() {
        let mut error = crate::participant::ParticipantError::local("NOTIFICATION_RECEIVER_NOT_VERIFIED", "LOCAL_IPC");
        for detail in [
            json!({"state":"BLOCKED","code":"MEMBER_REVOKED"}),
            json!({"state":"BLOCKED","verification_failure":{"code":"STREAM_SIGNATURE_INVALID"}}),
            json!({"state":"BLOCKED","verification_failure":{"code":"STREAM_TIME_WINDOW_INVALID",
                "phase":"FRAME_VERIFICATION","scope_authenticated":false}}),
            json!({"state":"LOCAL_STOPPED"}),
        ] {
            error.details = Some(detail);
            assert!(!notification_wait_retry(&error));
        }
        error.details = Some(json!({"state":"RECONNECTING","code":"RESOURCE_EXHAUSTED"}));
        assert!(notification_wait_retry(&error));
    }
    #[test]
    fn only_transient_descriptor_errors_resume_the_original_wait() {
        for code in ["ENDPOINT_NOT_FOUND", "ENDPOINT_CHANGED", "IPC_DISCONNECTED"] {
            assert!(notification_wait_retry(&crate::participant::ParticipantError::local(code, "LOCAL_IPC")), "{code}");
        }
        for code in ["ENDPOINT_NOT_PRIVATE", "ENDPOINT_ACCESS_DENIED", "ENDPOINT_JSON_INVALID",
            "ORIGINAL_RUNTIME_BINDING_CHANGED", "PRESENTATION_ACTIVATION_SUPERSEDED"] {
            assert!(!notification_wait_retry(&crate::participant::ParticipantError::local(code, "LOCAL_IPC")), "{code}");
        }
    }
    #[test] fn ownership_and_unsupported_api_are_not_transport_retries() {
        assert_eq!(rpc_error(&json!({"code":-32600,"message":"session has an active writer: SECRET"})),"HOST_SESSION_OWNERSHIP_CONFLICT");
        assert_eq!(rpc_error(&json!({"code":-32600,"data":{"type":"activeWriter"}})),"HOST_SESSION_OWNERSHIP_CONFLICT");
        assert_eq!(rpc_error(&json!({"code":-32601})),"HOST_API_UNSUPPORTED");
        assert_eq!(rpc_error(&json!({"code":-32000,"message":"unknown SECRET"})),"HOST_RPC_REJECTED");
        assert_eq!(policy("HOST_SESSION_OWNERSHIP_CONFLICT"),Policy::Observe);
        assert_eq!(policy("HOST_API_UNSUPPORTED"),Policy::Change);
        assert_eq!(policy("HOST_OPERATION_TIMEOUT"),Policy::Retry);
        assert_eq!(delay("CLAUDE_CHANNEL_SOURCE_ALREADY_BOUND_TO_ANOTHER_HOST",1,"selected"),Duration::from_secs(60));
        assert_eq!(delay("CLAUDE_CHANNEL_SOURCE_ALREADY_BOUND_TO_ANOTHER_HOST",50,"selected"),Duration::from_secs(60));
        assert!(!diagnostic("HOST_API_UNSUPPORTED").to_string().contains("SECRET"));
    }

    #[test]
    fn background_listener_describes_a_bound_receiver_with_or_without_legacy_runtime() {
        use crate::participant::ParticipantError;
        let current = bound_receiver_error("PRESENTATION");
        let legacy = background_receiver_error(ParticipantError::local(LEGACY_BOUND_RECEIVER, "PRESENTATION"));
        for error in [current, legacy] {
            assert_eq!(error.code, BOUND_RECEIVER);
            assert_eq!(error.effect_certainty, "NOT_SUBMITTED");
            assert_eq!(error.recovery, "USE_SELECTED_HOST_OR_EXPLICIT_REBIND");
            let details = error.details.unwrap();
            assert_eq!(details["required_source"], "UNBOUND_NATIVE_INBOX");
            assert_eq!(details["retry_policy"], "WAIT_FOR_CONFIGURATION_CHANGE");
        }
        let unrelated = ParticipantError::local("HOST_UNAVAILABLE", "PRESENTATION");
        assert_eq!(background_receiver_error(unrelated).code, "HOST_UNAVAILABLE");
    }
}
