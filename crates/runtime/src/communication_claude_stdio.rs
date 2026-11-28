//! One at a time, owner-selected Claude Code print-mode turns.
use super::{operation::Budget, text, R};
use crate::{communication_store, secure_state::SecureStateStore};
use serde_json::{json, Value};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdout, Command},
    runtime::Handle,
    sync::oneshot,
};

const FORMAT: &str = "peerwork.claude-managed-launch.v1";

pub(crate) fn destination(config: &Value) -> R<Value> {
    let session = text(config, "session_id")?;
    if session.len() != 36 || session.bytes().enumerate().any(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) { byte != b'-' } else { !byte.is_ascii_hexdigit() }
    }) {
        return Err("HOST_CONFIG_INVALID");
    }
    Ok(json!({"host":"CLAUDE_CODE_MANAGED","conversation_id":session,"session_id":session}))
}

pub(super) struct ClaudeStdio {
    config: Value,
    mcp: String,
    fence: SecureStateStore,
    child: Option<Child>,
    executor: Handle,
    budget: Budget,
}

impl ClaudeStdio {
    pub(super) fn open(config: &Value, executor: Handle, budget: Budget) -> R<Self> {
        destination(config)?;
        let binary = Path::new(text(config, "executable")?);
        let directory = Path::new(text(config, "working_directory")?);
        if !binary.is_absolute() || !binary.is_file() || !directory.is_absolute() || !directory.is_dir() {
            return Err("HOST_CONFIG_INVALID");
        }
        let server = text(config, "mcp_server")?;
        if server.strip_prefix("peerwork-").is_none_or(|name| name.len() != 16 ||
            !name.bytes().all(|byte| byte.is_ascii_hexdigit())) {
            return Err("HOST_CONFIG_INVALID");
        }
        let selected = &config["local_client"];
        let registry = text(selected, "registry")?;
        let participant = text(selected, "participant")?;
        let workspace = text(selected, "workspace")?;
        if !selected.as_object().is_some_and(|object| object.len() == 3)
            || !Path::new(registry).is_absolute() || !communication_store::identifier(participant)
            || !communication_store::identifier(workspace) {
            return Err("HOST_CONFIG_INVALID");
        }
        let peerwork = std::env::current_exe().map_err(|_| "HOST_CONFIG_INVALID")?;
        let mcp = json!({"mcpServers":{(server):{"type":"stdio","command":peerwork,"alwaysLoad":true,
            "args":["agent","--local",registry,"--participant",participant,"--workspace",workspace,"mcp"]}}}).to_string();
        let path = Path::new(text(config, "launch_fence")?);
        let fence = SecureStateStore::open(path).map_err(|_| "HOST_SESSION_ALREADY_OWNED")?;
        if let Some(wire) = fence.read_exact().map_err(|_| "HOST_STATE_INVALID")? {
            let prior: Value = serde_json::from_slice(&wire).map_err(|_| "HOST_STATE_INVALID")?;
            if prior["format"] != FORMAT || prior["session_id"] != config["session_id"] {
                return Err("HOST_BINDING_MISMATCH");
            }
            match prior["phase"].as_str() {
                Some("STARTING") => return Err("CLAUDE_MANAGED_LAUNCH_RECOVERY_REQUIRED"),
                Some("RUNNING") => {
                    let pid = prior["pid"].as_u64().and_then(|pid| u32::try_from(pid).ok())
                        .filter(|pid| *pid > 0).ok_or("HOST_STATE_INVALID")?;
                    if communication_store::process_alive(pid, prior["process_token"].as_str()) {
                        return Err("CLAUDE_MANAGED_PREVIOUS_TURN_RUNNING");
                    }
                }
                Some("STOPPED") => (),
                _ => return Err("HOST_STATE_INVALID"),
            }
        }
        Ok(Self { config: config.clone(), mcp, fence, child: None, executor, budget })
    }

    fn save(&self, phase: &str, pid: Option<u32>) -> R<()> {
        let token = pid.and_then(communication_store::process_token);
        self.fence.write_exact(json!({"format":FORMAT,"phase":phase,
            "session_id":self.config["session_id"],"pid":pid,"process_token":token})
            .to_string().as_bytes()).map_err(|_| "HOST_STATE_FAILED")
    }

    pub(super) fn health(&mut self) -> R<Value> {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait().map_err(|_| "HOST_STATE_INVALID")?.is_none() {
                return Ok(json!({"ready":false,"can_attempt":false,"execution_state":"BUSY"}));
            }
            self.save("STOPPED", None)?;
            self.child.take();
        }
        Ok(json!({"ready":true,"can_attempt":true,"execution_state":"IDLE"}))
    }

    pub(super) fn deliver(&mut self, message: &Value) -> R<Value> {
        if self.health()?["ready"] != true { return Err("HOST_NOT_READY"); }
        if message["format"] != "peerwork.notification-frame.v1" { return Err("HOST_INPUT_INVALID"); }
        let batch = text(message, "batch")?;
        if batch.len() != 43 || !batch.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')) {
            return Err("HOST_INPUT_INVALID");
        }
        let timeout = self.budget.remaining().map_err(|_| "HOST_PREFLIGHT_DEADLINE")?;
        let token = peerwork_core::crypto::sha256_hex(batch.as_bytes());
        let receipt = format!("{}-{}-{}-{}-{}", &token[..8], &token[8..12], &token[12..16], &token[16..20], &token[20..32]);
        let session = text(&self.config, "session_id")?.to_owned();
        self.save("STARTING", None)?;
        let _runtime = self.executor.enter();
        let child = Command::new(text(&self.config, "executable")?)
            .args(["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
                   "--replay-user-messages", "--resume", &session, "--strict-mcp-config", "--mcp-config", &self.mcp])
            .current_dir(text(&self.config, "working_directory")?)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(_) => { self.save("STOPPED", None)?; return Err("HOST_NOT_SENT"); }
        };
        if let Err(code) = self.save("RUNNING", child.id()) {
            let _ = self.executor.block_on(child.kill()); // No input has been sent.
            return Err(code);
        }
        let Some(mut input) = child.stdin.take() else { return Err("HOST_ACK_UNKNOWN"); };
        let Some(output) = child.stdout.take() else { return Err("HOST_ACK_UNKNOWN"); };
        self.child = Some(child);
        let (accepted, observed) = oneshot::channel();
        self.executor.spawn(drain_output(output, session.clone(), receipt.clone(), accepted));
        let payload = json!({"type":"user","session_id":session,"uuid":receipt,
            "message":{"role":"user","content":crate::communication_notifications::text(batch)}});
        let wire = payload.to_string() + "\n";
        self.executor.block_on(tokio::time::timeout(timeout.min(Duration::from_secs(8)), async move {
            input.write_all(wire.as_bytes()).await.map_err(|_| "HOST_ACK_UNKNOWN")?;
            drop(input);
            observed.await.map_err(|_| "HOST_ACK_UNKNOWN")?;
            Ok::<_, &'static str>(())
        })).map_err(|_| "HOST_ACK_UNKNOWN")??;
        Ok(json!({"state":"HOST_ACCEPTED","receipt":receipt}))
    }
}

async fn drain_output(output: ChildStdout, session: String, receipt: String, accepted: oneshot::Sender<()>) {
    let mut reader = BufReader::new(output);
    let mut accepted = Some(accepted);
    let mut line = Vec::new();
    loop {
        let Ok(chunk) = reader.fill_buf().await else { return; };
        if chunk.is_empty() { return; }
        let end = chunk.iter().position(|byte| *byte == b'\n');
        let used = end.map_or(chunk.len(), |index| index + 1);
        // Drain all later output without retaining model responses or receipts.
        if accepted.is_some() {
            if line.len() + used <= 262_144 { line.extend_from_slice(&chunk[..used]); }
            else { accepted.take(); }
            if end.is_some() {
                if serde_json::from_slice::<Value>(&line).is_ok_and(|value| {
                    value["type"] == "user" && value["isReplay"] == true
                        && value["uuid"] == receipt && value["session_id"] == session
                }) {
                    if let Some(sender) = accepted.take() { let _ = sender.send(()); }
                }
                line.clear();
            }
        }
        reader.consume(used);
    }
}
