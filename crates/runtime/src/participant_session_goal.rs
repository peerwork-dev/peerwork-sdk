//! Native Goal revision checks for a previously authorized, exact host session.
use peerwork_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Active,
    Paused,
    Blocked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Checkpoint {
    pub status: Status,
    revision: String,
    identity: String,
}

impl Checkpoint {
    pub(crate) fn from_native(goal: &Value, stable: &Value) -> Result<Self> {
        let status = match goal["status"].as_str() {
            Some("active") => Status::Active,
            Some("paused") => Status::Paused,
            Some("blocked") => Status::Blocked,
            _ => return Err("SESSION_GOAL_STATUS_UNSUPPORTED"),
        };
        let objective = goal["objective"]
            .as_str()
            .filter(|value| !value.trim().is_empty() && value.len() <= 32 * 1024)
            .ok_or("SESSION_GOAL_INVALID")?;
        Ok(Self {
            status,
            revision: sha256_hex(goal.to_string().as_bytes()),
            identity: sha256_hex(
                json!([stable, objective, goal["tokenBudget"], goal["maxRounds"]])
                    .to_string()
                    .as_bytes(),
            ),
        })
    }

    pub(crate) fn same_goal(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}

pub(crate) fn transition(observed: &Checkpoint, expected: &Checkpoint, next: Status) -> Result<()> {
    // An active Goal can account for work between registration and pause.
    // Resume still requires the exact paused snapshot.
    if observed.status != expected.status
        || !observed.same_goal(expected)
        || expected.status != Status::Active && observed != expected
    {
        return Err("SESSION_GOAL_CHANGED");
    }
    if !matches!(
        (observed.status, next),
        (Status::Active, Status::Paused) | (Status::Paused | Status::Blocked, Status::Active)
    ) {
        return Err("SESSION_GOAL_TRANSITION_INVALID");
    }
    Ok(())
}

pub(crate) fn read_back(
    previous: &Checkpoint,
    observed: Checkpoint,
    status: Status,
) -> Result<Checkpoint> {
    if observed.status != status || !previous.same_goal(&observed) {
        return Err("SESSION_GOAL_TRANSITION_UNCONFIRMED");
    }
    Ok(observed)
}

/// An existing protocol decision on an exact revision. The selected action
/// must itself mean approval under the protocol. No free-form text is matched.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub instance_id: String,
    pub protocol_digest: String,
    pub action_id: String,
    pub actor_id: String,
    pub record_id: String,
    pub revision: u64,
    #[serde(default)]
    pub record_match: RecordMatch,
    #[serde(default)]
    pub after_event: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordMatch {
    #[default]
    Produced,
    Input,
}

impl Dependency {
    pub(crate) fn validate(&self) -> Result<()> {
        let token = crate::workspace_urls::token;
        if !token(&self.instance_id)
            || !token(&self.actor_id)
            || !token(&self.record_id)
            || self.protocol_digest.len() != 64
            || !self
                .protocol_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || self.action_id.is_empty()
            || self.action_id.len() > 120
            || !self
                .action_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            || !(1..=9_007_199_254_740_991).contains(&self.revision)
            || self.after_event > 9_007_199_254_740_991
        {
            return Err("SESSION_GOAL_DEPENDENCY_INVALID");
        }
        Ok(())
    }

    /// Call only with a BUSINESS item read from the selected authenticated
    /// receiver. Its event and record references were verified on ingest.
    pub(crate) fn matches_event(&self, workspace: &str, event: &Value) -> bool {
        event["kind"] == "action.accepted"
            && event["workspace_id"] == workspace
            && event["instance_id"] == self.instance_id
            && event["protocol_digest"] == self.protocol_digest
            && event["actor_id"] == self.actor_id
            && event["summary"]["action_id"] == self.action_id
            && event["source"]["origin"] == "AUTHOR_COMMAND"
            && event["source"]["command_id"]
                .as_str()
                .is_some_and(crate::workspace_urls::token)
    }

    pub(crate) fn matches_ref(&self, reference: &Value) -> bool {
        reference["record_id"] == self.record_id && reference["revision"] == self.revision
    }

    pub(crate) fn replay_command(
        &self,
        workspace: &str,
        event: &Value,
        sources: &Value,
    ) -> Option<String> {
        if self.record_match != RecordMatch::Input
            || event["kind"] != "action.accepted"
            || event["actor_id"] != self.actor_id
            || event["instance_id"] != self.instance_id
            || event["protocol_digest"] != self.protocol_digest
        {
            return None;
        }
        let source = &sources[event["source_key"].as_str()?];
        let id = source["command_id"].as_str()?;
        self.author_command(workspace, &source["author_intent"], id)
    }

    /// This is called only on the signed result of the existing exact record
    /// read. Its record source and author intent are tied together by the
    /// verifier. Recheck the scope and exact protocol action locally.
    pub(crate) fn record_command(&self, workspace: &str, record: &Value) -> Option<String> {
        if record["workspace_id"] != workspace
            || record["instance_id"] != self.instance_id
            || record["protocol_digest"] != self.protocol_digest
            || record["source"]["actor_id"] != self.actor_id
            || self.record_match != RecordMatch::Produced
            || !self.matches_ref(record)
        {
            return None;
        }
        let id = record["source"]["command_id"].as_str()?;
        self.author_command(workspace, &record["author_intent"], id)
    }

    fn author_command(&self, workspace: &str, intent: &Value, id: &str) -> Option<String> {
        if !crate::workspace_urls::token(id) {
            return None;
        }
        let compact = intent.as_str().filter(|wire| wire.len() <= 256 * 1024)?;
        let payload = compact.split('.').nth(1)?;
        let wire = peerwork_core::crypto::decode_base64url(payload).ok()?;
        let command = peerwork_core::strict_json::parse_strict_json(&wire).ok()?;
        (command["command_id"] == id
            && command["actor_id"] == self.actor_id
            && command["workspace_id"] == workspace
            && command["instance_id"] == self.instance_id
            && command["protocol_digest"] == self.protocol_digest
            && command["action_id"] == "structure.action"
            && command["body"]["action_id"] == self.action_id
            && (self.record_match == RecordMatch::Produced
                || command["exact_input_refs"]
                    .as_array()
                    .is_some_and(|refs| refs.iter().any(|reference| self.matches_ref(reference)))))
        .then(|| id.into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", deny_unknown_fields)]
pub(crate) enum WaitPhase {
    Checking { selected: Checkpoint },
    Pausing { active: Checkpoint },
    Waiting { paused: Checkpoint },
    Ready { paused: Checkpoint, event: String },
    Resuming { paused: Checkpoint, event: String },
    HostAccepted { event: String },
    ReadyBeforePause { event: String },
    Blocked { code: String },
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Wait {
    pub id: String,
    pub dependency: Dependency,
    pub start_after: u64,
    pub after: u64,
    #[serde(default)]
    pub reviewed_through: Option<u64>,
    #[serde(default)]
    pub replay_after: u64,
    pub phase: WaitPhase,
}

impl Wait {
    pub(crate) fn terminal(&self) -> bool {
        matches!(
            self.phase,
            WaitPhase::HostAccepted { .. }
                | WaitPhase::ReadyBeforePause { .. }
                | WaitPhase::Blocked { .. }
                | WaitPhase::Cancelled
        )
    }

    pub(crate) fn view(&self) -> Value {
        let (state, event) = match &self.phase {
            WaitPhase::Checking { .. } => ("CHECKING", None),
            WaitPhase::Pausing { .. } => ("PAUSING", None),
            WaitPhase::Waiting { .. } => ("WAITING", None),
            WaitPhase::Ready { event, .. } => ("RELEASED", Some(event)),
            WaitPhase::Resuming { event, .. } => ("RESUMING", Some(event)),
            WaitPhase::HostAccepted { event } => ("HOST_ACCEPTED", Some(event)),
            WaitPhase::ReadyBeforePause { event } => ("READY_BEFORE_PAUSE", Some(event)),
            WaitPhase::Blocked { .. } => ("BLOCKED", None),
            WaitPhase::Cancelled => ("CANCELLED", None),
        };
        let code = match &self.phase {
            WaitPhase::Blocked { code } => Some(code),
            _ => None,
        };
        json!({"wait_id":self.id,"state":state,"dependency":self.dependency,
            "evidence_id":event,"code":code,"new_turn_started":"NOT_ATTESTED"})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkpoint(status: &str, id: &str, revision: u64) -> Checkpoint {
        Checkpoint::from_native(
            &json!({"status":status,"objective":"Wait for review","updatedAt":revision}),
            &json!(id),
        )
        .unwrap()
    }

    #[test]
    fn goal_transition_does_not_accept_a_new_pause_or_a_replacement_goal() {
        let expected = checkpoint("paused", "first", 7);
        assert!(transition(&expected, &expected, Status::Active).is_ok());
        let manual = checkpoint("paused", "first", 8);
        assert_eq!(
            transition(&manual, &expected, Status::Active),
            Err("SESSION_GOAL_CHANGED")
        );
        let different = checkpoint("active", "other", 9);
        assert_eq!(
            read_back(&expected, different, Status::Active),
            Err("SESSION_GOAL_TRANSITION_UNCONFIRMED")
        );
    }

    #[test]
    fn goal_readback_verifies_the_native_transition() {
        let expected = checkpoint("paused", "first", 7);
        let resumed = checkpoint("active", "first", 8);
        assert_eq!(
            read_back(&expected, resumed.clone(), Status::Active),
            Ok(resumed)
        );
    }

    #[test]
    fn active_progress_keeps_a_pause_eligible_but_cannot_change_its_goal() {
        let registered = checkpoint("active", "first", 7);
        let progressing = checkpoint("active", "first", 8);
        assert_eq!(
            transition(&progressing, &registered, Status::Paused),
            Ok(())
        );
        let replacement = checkpoint("active", "replacement", 8);
        assert_eq!(
            transition(&replacement, &registered, Status::Paused),
            Err("SESSION_GOAL_CHANGED")
        );
    }

    #[test]
    fn a_previously_blocked_goal_requires_its_exact_checkpoint() {
        let original = checkpoint("blocked", "first", 7);
        let changed = checkpoint("blocked", "first", 8);
        assert_eq!(transition(&original, &original, Status::Active), Ok(()));
        assert_eq!(
            transition(&changed, &original, Status::Active),
            Err("SESSION_GOAL_CHANGED")
        );
    }

    #[test]
    fn approval_requires_the_exact_author_action_and_revision() {
        let dependency = Dependency {
            instance_id: "instance".into(),
            protocol_digest: "0".repeat(64),
            action_id: "review.accept".into(),
            actor_id: "reviewer".into(),
            record_id: "review".into(),
            revision: 3,
            record_match: RecordMatch::Produced,
            after_event: 0,
        };
        let event = json!({"kind":"action.accepted","workspace_id":"space",
            "instance_id":"instance","protocol_digest":dependency.protocol_digest,"actor_id":"reviewer",
            "summary":{"action_id":"review.accept"}, "source":{"command_id":"c".repeat(43),"origin":"AUTHOR_COMMAND"}});
        assert!(dependency.matches_event("space", &event));
        assert!(!dependency.matches_event("another", &event));
        assert!(dependency.matches_ref(&json!({"record_id":"review","revision":3})));
        assert!(!dependency.matches_ref(&json!({"record_id":"review","revision":2})));
        for (path, value) in [
            ("/actor_id", json!("other")),
            ("/summary/action_id", json!("review.reject")),
            ("/source/command_id", Value::Null),
        ] {
            let mut altered = event.clone();
            *altered.pointer_mut(path).unwrap() = value;
            assert!(!dependency.matches_event("space", &altered));
        }
    }

    #[test]
    fn exact_input_replay_checks_the_verified_original_author_command() {
        let dependency = Dependency {
            instance_id: "instance".into(),
            protocol_digest: "0".repeat(64),
            action_id: "review.accept".into(),
            actor_id: "reviewer".into(),
            record_id: "task".into(),
            revision: 3,
            record_match: RecordMatch::Input,
            after_event: 5,
        };
        let id = "c".repeat(43);
        let event = json!({"kind":"action.accepted","instance_id":"instance",
            "protocol_digest":dependency.protocol_digest,"actor_id":"reviewer","source_key":"proof"});
        let mut original = json!({"workspace_id":"space","instance_id":"instance",
            "protocol_digest":dependency.protocol_digest,"actor_id":"reviewer","command_id":id,
            "action_id":"structure.action","body":{"action_id":"review.accept"},
            "exact_input_refs":[{"record_id":"task","revision":3}]});
        // The transport verifies signatures before these matching functions
        // run. This fixture exercises the match on the authenticated payload.
        let source = |intent: &Value| {
            let payload = peerwork_core::crypto::base64url(intent.to_string().as_bytes());
            json!({"proof":{"author_intent":format!("header.{payload}.signature"),"command_id":id}})
        };
        assert_eq!(
            dependency.replay_command("space", &event, &source(&original)),
            Some(id.clone())
        );
        original["exact_input_refs"][0]["revision"] = json!(2);
        assert_eq!(
            dependency.replay_command("space", &event, &source(&original)),
            None
        );
        original["exact_input_refs"][0]["revision"] = json!(3);
        original["body"]["action_id"] = json!("review.reject");
        assert_eq!(
            dependency.replay_command("space", &event, &source(&original)),
            None
        );
    }
}
