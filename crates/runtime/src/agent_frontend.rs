//! Native CLI and stdio MCP entrypoints over the same scoped tool projection.
use crate::{
    agent_tools::{self, AgentProfile, AgentRequest},
    participant::{ParticipantError, Result},
};
use serde_json::{json, Value};
use std::{io::Read, path::Path};
fn invalid() -> ParticipantError {
    ParticipantError::local("AGENT_ARGUMENT_INVALID_SEE_HELP", "AGENT_CLI")
}
pub fn help() -> Value {
    json!({"state":"HELP","maturity":"EXPERIMENTAL","runtime_dependencies":[],"usage":[
"peerwork agent tools",
"peerwork connect --help",
"peerwork agent --local PROTECTED_DIRECTORY context|mcp",
"peerwork agent claude-start SERVER --resume SESSION_ID [--select-session]",
"peerwork agent claude-start SERVER --new-session",
"peerwork agent --local PROTECTED_DIRECTORY --participant HANDLE --workspace WORKSPACE mcp --claude-channel",
"peerwork agent --local ABS_REGISTRY --participant HANDLE --workspace WORKSPACE delivery-live inspect SCOPE",
"peerwork agent --local ABS_REGISTRY --participant HANDLE --workspace WORKSPACE delivery-live resume SCOPE --decision-id ID",
"peerwork agent --profile PROFILE.json mcp --claude-channel",
"peerwork agent --profile PROFILE.json context",
"peerwork agent --profile PROFILE.json reachability [--workspace WORKSPACE]",
"peerwork agent --profile PROFILE.json send --to MEMBER --id OPERATION_ID [--text-file FILE] < message.txt",
"peerwork agent --profile PROFILE.json reply SCOPE SEQUENCE/DELIVERY_ID --id OPERATION_ID [--text-file FILE] < reply.txt",
"peerwork agent --profile PROFILE.json inbox SCOPE",
"peerwork agent --profile PROFILE.json delivery status|pause|resume|self-test [SCOPE]",
"peerwork agent --profile PROFILE.json status|recover OPERATION_ID",
"peerwork agent --profile PROFILE.json call TOOL ARGUMENTS_JSON",
"peerwork agent --profile PROFILE.json manage [describe OPERATION]",
"peerwork agent --local ORIGINAL_REGISTRY call manage - < BUSINESS_REQUEST.json",
"peerwork agent --profile PROFILE.json mcp"],"tools":agent_tools::catalog(),"identity":"Protected profile pins a scoped client endpoint, actor and Origin. Installed managed MCP restores only its original runtime. External clients and models keep their owning lifecycle.","recovery":"Keep the operation_id. Unknown means recover the original intent, not send a replacement.","terminology":"A Peer is an independently identified Agent or program in a Workspace, not a local subagent.","scheduling":"Service acceptance does not wait for a Peer reply. Continue independent work; use wait only for a real dependency."})
}
fn text(args: &[String]) -> Result<String> {
    let mut bytes = Vec::new();
    match args {
        [] => {
            std::io::stdin()
                .take(8193)
                .read_to_end(&mut bytes)
                .map_err(|_| invalid())?;
        }
        [flag, path] if flag == "--text-file" => {
            std::fs::File::open(path)
                .map_err(|_| invalid())?
                .take(8193)
                .read_to_end(&mut bytes)
                .map_err(|_| invalid())?;
        }
        _ => return Err(invalid()),
    }
    if bytes.is_empty() || bytes.len() > 8192 {
        return Err(ParticipantError::local("MESSAGE_TEXT_LIMIT", "AGENT_CLI"));
    }
    String::from_utf8(bytes).map_err(|_| invalid())
}
fn selection(args: &[String]) -> Result<AgentRequest> {
    let (name, body) = match args {
        [command] if command == "context" => ("context", json!({})),
        [command] if command == "manage" => ("manage", json!({"mode":"catalog"})),
        [command, mode, operation] if command=="manage"&&mode=="describe" => ("manage",json!({"mode":"describe","operation":operation})),
        [command, scope] if command == "inbox" => ("inbox", json!({"scope":scope})),
        [command, mode] if command == "delivery" => ("delivery",json!({"mode":mode.replace('-',"_")})),
        [command, mode, scope] if command == "delivery" => ("delivery",json!({"mode":mode.replace('-',"_"),"scope":scope})),
        [command] if command == "reachability" => ("reachability", json!({})),
        [command, scope] if command == "reachability" => ("reachability", json!({"scope":scope})),
        [command, flag, workspace] if command == "reachability"&&flag=="--workspace" => ("reachability", json!({"workspace":workspace})),
        [command, id] if ["status", "recover"].contains(&command.as_str()) => {
            (command.as_str(), json!({"operation_id":id}))
        }
        [command, selector, target, flag, id, rest @ ..] if command == "send"&&selector=="--to"&&flag=="--id" => (
            "send",json!({"to":target,"operation_id":id,"text":text(rest)?}),
        ),
        [command, target, flag, id, rest @ ..] if command == "send" && flag == "--id" => (
            "send",
            json!({"contact":target,"operation_id":id,"text":text(rest)?}),
        ),
        [command, scope, item, flag, id, rest @ ..] if command == "reply" && flag == "--id" => {
            let (sequence, delivery) = item.split_once('/').ok_or_else(invalid)?;
            let sequence = sequence.parse::<u64>().map_err(|_| invalid())?;
            (
                "reply",
                json!({"scope":scope,"item":{"sequence":sequence,"delivery_id":delivery},"operation_id":id,"text":text(rest)?}),
            )
        }
        [command, tool, body] if command == "call" => (
            tool.as_str().strip_prefix("peerwork_").unwrap_or(tool),
            peerwork_core::strict_json::parse_strict_json(if body=="-" {
                let mut wire=Vec::new();std::io::stdin().take(512*1024+1).read_to_end(&mut wire).map_err(|_|invalid())?;
                if wire.len()>512*1024{return Err(invalid());}wire
            }else{body.as_bytes().to_vec()}.as_slice())
                .map_err(|_| invalid())?,
        ),
        _ => return Err(invalid()),
    };
    AgentRequest::parse(name, body)
}
pub fn cli(args: &[String]) -> Value {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        return help();
    }
    if args == ["tools"] {
        return json!({"tools":agent_tools::catalog(),"maturity":"EXPERIMENTAL"});
    }
    // Live recovery requires the literal absolute path and an existing registration.
    // Dispatch before local path normalization, store creation and lifecycle startup.
    if let [flag, _, participant, _, workspace, _, command, ..] = args {
        if flag == "--local" && participant == "--participant"
            && workspace == "--workspace" && command == "delivery-live"
        {
            return crate::participant_connect::live_delivery::run(args);
        }
    }
    let run = || -> Result<Value> {
        if let [command, arguments @ ..] = args {
            if command == "claude-start" {
                crate::claude_channel_launch::start(arguments)?;
                return Ok(Value::Null);
            }
            if matches!(command.as_str(),"claude-session-start"|"claude-session-end") && arguments.len() <= 1 {
                crate::claude_channel_launch::session_hook(command=="claude-session-end", arguments.first().map(String::as_str))?;
                return Ok(Value::Null);
            }
        }
        let [flag, path, rest @ ..] = args else {
            return Err(invalid());
        };
        if flag != "--profile" && flag != "--local" {
            return Err(invalid());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| invalid())?;
        if flag == "--local" {
            let path=std::path::absolute(path).map_err(|_|invalid())?;
            let (handle,rest)=match rest {
                [selected,value,tail @ ..] if selected=="--participant"=>(Some(value.clone()),tail),
                _=>(None,rest),
            };
            let (workspace,rest)=match rest {
                [selected,value,tail @ ..] if selected=="--workspace"=>(Some(value.clone()),tail),
                _=>(None,rest),
            };
            if rest == ["mcp"] || rest == ["mcp","--claude-channel"] {
                if rest.len()==2 {runtime.block_on(crate::agent_mcp::serve_claude_local(path,handle,workspace,tokio::io::BufReader::new(tokio::io::stdin()),tokio::io::stdout()))?;}
                else {runtime.block_on(crate::agent_mcp::serve_local_selected(path,handle,workspace,tokio::io::BufReader::new(tokio::io::stdin()),tokio::io::stdout()))?;}
                return Ok(Value::Null);
            }
            let request=selection(rest)?;
            if !path.exists(){drop(crate::participant_connect::Connect::open(&path)?);}
            return runtime.block_on(crate::agent_lifecycle::Lifecycle::local(path,handle,workspace).call(request));
        }
        let profile = AgentProfile::load(Path::new(path))?;
        if rest == ["mcp"] || rest == ["mcp","--claude-channel"] {
            if rest.len()==2 {runtime.block_on(crate::agent_mcp::serve_claude(profile,tokio::io::BufReader::new(tokio::io::stdin()),tokio::io::stdout()))?;}
            else {runtime.block_on(crate::agent_mcp::serve(
                profile,
                tokio::io::BufReader::new(tokio::io::stdin()),
                tokio::io::stdout(),
            ))?;}
            return Ok(Value::Null);
        }
        let request = selection(rest)?;
        runtime.block_on(crate::agent_lifecycle::Lifecycle::profile(profile).call(request))
    };
    match run() {
        Ok(v) => v,
        Err(error) => {
            let diagnostic=error.local_diagnostic.clone();
            let mut value=json!({"state":"FAILED","error":error});
            if let Some(diagnostic)=diagnostic{value["error"]["local_diagnostic"]=diagnostic;}
            value
        },
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_delivery_requires_review_and_never_initializes_a_registry() {
        let temp = crate::test_support::protected_test_dir();
        let missing = temp.path().join("absent");
        let mut args = ["--local", "relative", "--participant", "worker", "--workspace",
            "workspace", "delivery-live", "inspect", "workspace"].map(str::to_owned).to_vec();
        args[5] = "W".repeat(43);
        let invalid = "EXACT_LIVE_DELIVERY_SELECTION_REQUIRED";
        assert_eq!(cli(&args)["code"], invalid);
        args[1] = missing.to_str().unwrap().into();
        for action in ["inspect", "resume"] {
            args[7] = action.into();
            if action == "resume" {
                assert_eq!(cli(&args)["code"], invalid);
                args.extend(["--decision-id".into(), "a".repeat(64)]);
            }
            let response = cli(&args);
            assert_eq!(response["resume_effect"], "NOT_SUBMITTED");
            assert_ne!(response["code"], invalid);
            assert!(!missing.exists());
        }
        args[7] = "inspect".into();
        assert_eq!(cli(&args)["code"], invalid);
        args.drain(2..4);
        assert_eq!(cli(&args)["state"], "FAILED");
        assert!(!missing.exists());
    }
    #[test]
    fn member_target_is_explicit_and_never_reinterprets_a_contact(){
        let temp=crate::test_support::protected_test_dir();let file=temp.path().join("message");std::fs::write(&file,"Hello").unwrap();let path=file.to_str().unwrap();
        let legacy=selection(&["send","worker","--id","same","--text-file",path].map(str::to_owned)).unwrap();
        assert!(matches!(legacy,AgentRequest::Send{contact,to:None,..}if contact=="worker"));
        let member=selection(&["send","--to","worker","--id","same","--text-file",path].map(str::to_owned)).unwrap();
        assert!(matches!(member,AgentRequest::Send{contact,to:Some(to),..}if contact.is_empty()&&to=="worker"));
    }
    #[test]
    fn fixed_cli_rejects_guessed_flags_and_authority_selection() {
        assert!(selection(&["send", "worker", "--json", "{}"].map(str::to_owned)).is_err());
        assert!(selection(
            &[
                "call",
                "send",
                r#"{"contact":"worker","operation_id":"id","text":"hello","profile":"other"}"#
            ]
            .map(str::to_owned)
        )
        .is_err());
        assert!(selection(
            &["reply", "project", "bad-reference", "--id", "same"].map(str::to_owned)
        )
        .is_err());
        assert!(selection(&["status", "original"].map(str::to_owned)).is_ok());
        assert!(matches!(selection(&["delivery","self-test"].map(str::to_owned)).unwrap(),AgentRequest::Delivery{mode,scope:None}if mode=="self_test"));
        assert!(matches!(selection(&["inbox","main"].map(str::to_owned)).unwrap(),AgentRequest::InboxRead{scope:Some(_),..}));
    }
}
