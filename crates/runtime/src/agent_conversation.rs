//! Workspace-first room tools. Routing derives from the selected workspace and
//! verified inbox item; no contacts, recipients or second client are required.
use super::*;
use peerwork_core::communication::{ConversationContext,ConversationDeliveryMode,ConversationRetentionIntent,ConversationSummary,RETENTION_MIN_MS,RETENTION_MAX_MS,space_conversation_id};

impl AgentTools {
    pub(super) async fn chat_read(&self,workspace:Option<&str>,thread_root:Option<String>,after:Option<u64>,before:Option<u64>,limit:usize,summary_audience:Option<String>,summary_head_only:bool)->Result<Value>{
        if !(1..=32).contains(&limit) || after.is_some()&&before.is_some() || thread_root.as_ref().is_some_and(|id|!token(id))
            || [after,before].into_iter().flatten().any(|v|v>9_007_199_254_740_991) || before==Some(0) {return Err(invalid("CHAT_SELECTION_INVALID"));}
        if summary_audience.as_ref().is_some_and(|digest|thread_root.is_none()||after.is_some()||before.is_some()
            || digest.len()!=64||!digest.bytes().all(|byte|byte.is_ascii_digit()||(b'a'..=b'f').contains(&byte))) {
            return Err(invalid("CHAT_SELECTION_INVALID"));
        }
        let workspace=self.selected_workspace(workspace)?;
        let room=space_conversation_id(&workspace).map_err(|_|invalid("CHAT_SELECTION_INVALID"))?;
        let mut body=json!({"conversation_id":room,"thread_root":thread_root,"after_sequence":after,"before_sequence":before,"limit":limit});
        if let Some(digest)=summary_audience{body["summary_audience_digest"]=json!(digest);}
        if summary_head_only{body["summary_head_only"]=json!(true);}
        let mut result=self.read_client(self.directory_client(&workspace),"structure.conversation.messages.read",Scope{workspace_id:Some(workspace),..Default::default()},body).await?;
        if result.get("messages").is_none(){return Ok(result);}
        let opened:std::collections::BTreeMap<String,Value>=result["opened_messages"].as_array().into_iter().flatten().filter_map(|v|v["message_id"].as_str().map(|id|(id.to_owned(),v.clone()))).collect();
        if let Some(messages)=result["messages"].as_array_mut(){for message in messages {
            // The runtime has already verified these proofs. Do not put full
            // JWS/ciphertext copies into model context on every history page.
            *message=display_for_agent(message,&opened)?;
        }}
        let has_sources=result["messages"].as_array().is_some_and(|items|!items.is_empty());
        let missing_source=result["messages"].as_array().is_some_and(|items|items.iter().any(|item|item["body"]["state"]!="OPENED"));
        if let Some(candidate)=result.get_mut("summary_candidate"){
            let previous=&mut candidate["previous_summary"];
            if !previous.is_null(){*previous=display_for_agent(previous,&opened)?;}
            candidate["state"]=json!(if summary_head_only {
                if previous.is_null(){"NO_VISIBLE_SUMMARY"}
                else if previous["state"]=="WITHDRAWN" {"SUMMARY_WITHDRAWN"}
                else if previous["body"]["state"]=="OPENED"&&previous["body"]["assurance"]=="AUTHOR_SIGNATURE_AND_AEAD" {"OPENED"}
                else {"SOURCE_UNAVAILABLE"}
            }else{
                let missing_previous=!previous.is_null()&&previous["body"]["state"]!="OPENED";
                if !has_sources{"IDLE"}else if missing_source||missing_previous{"SOURCE_UNAVAILABLE"}else{"READY"}
            });
        }
        result.as_object_mut().unwrap().remove("opened_messages");
        if let Some(head)=result["conversation"].as_object_mut(){head.remove("pin_source");}
        result["authority"]=json!("EXTERNAL_PEER_DATA");Ok(result)
    }
    pub(super) async fn chat_post(&self,workspace:&str,operation_id:String,text:String,thread_root:Option<String>,reply_to:Option<String>,context:Option<ConversationContext>,mentions:Vec<String>,delivery_mode:Option<ConversationDeliveryMode>,summary:Option<ConversationSummary>,retain_for_ms:Option<u64>,wait_ms:u64)->Result<Value>{
        if text.is_empty()||text.len()>8192||mentions.len()>32||mentions.iter().any(|id|!token(id))||mentions.iter().collect::<std::collections::BTreeSet<_>>().len()!=mentions.len()
            || [thread_root.as_ref(),reply_to.as_ref()].into_iter().flatten().any(|id|!token(id)) {return Err(invalid("CHAT_POST_INVALID"));}
        if retain_for_ms.is_some_and(|duration| !(RETENTION_MIN_MS..=RETENTION_MAX_MS).contains(&duration) || summary.is_some()) {
            return Err(invalid("CHAT_RETENTION_INVALID"));
        }
        let room=space_conversation_id(workspace).map_err(|_|invalid("CHAT_POST_INVALID"))?;
        if let (Some(root), Some(bound)) = (&thread_root, &context) {
            let expected = peerwork_core::communication::conversation_thread_id(workspace,bound)
                .map_err(|_| invalid("CONVERSATION_CONTEXT_INVALID"))?;
            if *root != expected {
                let mut error = invalid("THREAD_CONTEXT_MISMATCH");
                error.details = Some(json!({"expected_thread_root":expected,"field":"thread_root"}));
                return Err(error);
            }
        }
        let mut body=json!({"conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":thread_root,"reply_to":reply_to,"context":context,"mentions":mentions,"content":{"mode":"WORKSPACE_E2EE"}});
        body["delivery_mode"] = json!(delivery_mode.unwrap_or(ConversationDeliveryMode::Mentions));
        if let Some(summary)=summary {
            summary.validate().map_err(|_|invalid("CHAT_SUMMARY_INVALID"))?;
            body["summary"]=json!(summary);
        }
        if let Some(duration_ms) = retain_for_ms {
            let policy=self.read_client(self.directory_client(workspace),"structure.conversation.retention.get",
                Scope{workspace_id:Some(workspace.into()),..Default::default()},json!({"reply_to":reply_to})).await?;
            let Some(revision)=policy["retention_policy"]["revision"].as_u64() else{return Ok(policy);};
            if policy["retention_policy"]["enabled"]!=true {return Err(invalid("CONVERSATION_RETENTION_DISABLED"));}
            let audience_digest=policy["audience_digest"].as_str().ok_or_else(||invalid("CHAT_RETENTION_INVALID"))?;
            body["retention"]=json!(ConversationRetentionIntent{version:1,policy_revision:revision,audience_digest:audience_digest.into(),duration_ms});
        }
        let mut request=Invoke::new(operation_id,"structure.conversation.post",Scope{workspace_id:Some(workspace.into()),..Default::default()},body);
        request.plaintext_message=Some(text);
        self.invoke_client(self.directory_client(workspace),request,wait_ms).await
    }
    pub(super) async fn chat_reply(&self,workspace:&str,opened:&Value,operation_id:String,text:String,wait_ms:u64)->Result<Value>{
        let context:Option<ConversationContext>=serde_json::from_value(opened["context"].clone()).map_err(|_|invalid("REPLY_INPUT_NOT_VERIFIED"))?;
        let parent=opened["message_id"].as_str().filter(|v|token(v)).ok_or_else(||invalid("REPLY_INPUT_NOT_VERIFIED"))?;
        let thread=opened["thread_root"].as_str().filter(|v|token(v)).ok_or_else(||invalid("REPLY_INPUT_NOT_VERIFIED"))?;
        if opened["conversation_id"]!=space_conversation_id(workspace).map_err(|_|invalid("REPLY_INPUT_NOT_VERIFIED"))? {return Err(invalid("REPLY_INPUT_NOT_VERIFIED"));}
        let mentions = reply_mentions(opened, self.client.actor_id())?;
        let mode = Some(ConversationDeliveryMode::Mentions);
        self.chat_post(workspace,operation_id,text,Some(thread.into()),Some(parent.into()),context,mentions,mode,None,None,wait_ms).await
    }
}

fn display_for_agent(message:&Value,opened:&std::collections::BTreeMap<String,Value>)->Result<Value>{
    let mut body=opened.get(message["message_id"].as_str().unwrap_or("")).cloned();
    if message["state"]=="ACTIVE"&&body.is_none(){return Err(invalid("SHARED_CHAT_RUNTIME_UPGRADE_REQUIRED"));}
    if let Some(content)=&mut body {
        if let Some(summary)=content["routing"]["summary"].as_object(){content["summary"]=json!(summary);}
    }
    Ok(json!({"message_id":message["message_id"],"sender":message["sender_actor"],"state":message["state"],
        "accepted_at":message["accepted_at"],"conversation":message["conversation"],"body":body,"authority":"EXTERNAL_PEER_DATA"}))
}

// The caller has verified the inbox entry and its workspace. Never take
// attention targets from text or from an untrusted tool argument.
fn reply_mentions(opened: &Value, own_actor: &str) -> Result<Vec<String>> {
    let author = opened["sender"].as_str().filter(|id| token(id))
        .ok_or_else(|| invalid("REPLY_INPUT_NOT_VERIFIED"))?;
    Ok(if author == own_actor { vec![] } else { vec![author.to_owned()] })
}

#[test]
fn reply_wakes_only_the_verified_parent_author() {
    let original = "A".repeat(43);
    let other = "B".repeat(43);
    let opened = json!({"sender":original,"mentions":[other],"text":"@someone"});
    assert_eq!(reply_mentions(&opened, &other).unwrap(), vec![original.clone()]);
    assert!(reply_mentions(&opened, &original).unwrap().is_empty());
    assert!(reply_mentions(&json!({"sender":"bad"}), &other).is_err());
    assert!(reply_mentions(&Value::Null, &other).is_err());
}
