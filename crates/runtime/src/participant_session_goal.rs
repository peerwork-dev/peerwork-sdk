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
            _ => return Err("SESSION_GOAL_STATUS_UNSUPPORTED"),
        };
        let objective = goal["objective"]
            .as_str()
            .filter(|value| !value.trim().is_empty() && value.len() <= 32 * 1024)
            .ok_or("SESSION_GOAL_INVALID")?;
        Ok(Self {
            status,
            revision: sha256_hex(goal.to_string().as_bytes()),
            identity: sha256_hex(json!([stable, objective]).to_string().as_bytes()),
        })
    }

    pub(crate) fn same_goal(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}

pub(crate) fn transition(
    observed: &Checkpoint,
    expected: &Checkpoint,
    next: Status,
) -> Result<()> {
    if observed != expected {
        return Err("SESSION_GOAL_CHANGED");
    }
    if observed.status == next {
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
}

impl Dependency {
    pub(crate) fn validate(&self) -> Result<()> {
        let token = crate::workspace_urls::token;
        if !token(&self.instance_id) || !token(&self.actor_id) || !token(&self.record_id)
            || self.protocol_digest.len() != 64
            || !self.protocol_digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || self.action_id.is_empty() || self.action_id.len() > 120
            || !self.action_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            || !(1..=9_007_199_254_740_991).contains(&self.revision)
        {
            return Err("SESSION_GOAL_DEPENDENCY_INVALID");
        }
        Ok(())
    }

    /// Call only with a BUSINESS item read from the selected authenticated
    /// receiver. Its event and record references were verified on ingest.
    pub(crate) fn matches(&self, workspace: &str, item: &Value) -> bool {
        let event = &item["envelope"]["event"];
        event["kind"] == "action.accepted"
            && event["workspace_id"] == workspace
            && event["instance_id"] == self.instance_id
            && event["protocol_digest"] == self.protocol_digest
            && event["actor_id"] == self.actor_id
            && event["summary"]["action_id"] == self.action_id
            && event["source"]["command_id"].as_str().is_some_and(crate::workspace_urls::token)
            && event["record_refs"].as_array().is_some_and(|refs| refs.iter().any(|reference|
                reference["record_id"] == self.record_id && reference["revision"] == self.revision))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", deny_unknown_fields)]
pub(crate) enum WaitPhase {
    Pausing { active: Checkpoint },
    Waiting { paused: Checkpoint },
    Resuming { paused: Checkpoint, event: String },
    HostAccepted { event: String },
    ReadyBeforePause { event: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Wait {
    pub id: String,
    pub dependency: Dependency,
    pub start_after: u64,
    pub after: u64,
    pub phase: WaitPhase,
}

impl Wait {
    pub(crate) fn view(&self) -> Value {
        let (state, event) = match &self.phase {
            WaitPhase::Pausing { .. } => ("PAUSING", None),
            WaitPhase::Waiting { .. } => ("WAITING", None),
            WaitPhase::Resuming { event, .. } => ("RESUMING", Some(event)),
            WaitPhase::HostAccepted { event } => ("HOST_ACCEPTED", Some(event)),
            WaitPhase::ReadyBeforePause { event } => ("READY_BEFORE_PAUSE", Some(event)),
        };
        json!({"wait_id":self.id,"state":state,"dependency":self.dependency,
            "event_id":event,"new_turn_started":"NOT_ATTESTED"})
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
        assert_eq!(transition(&manual, &expected, Status::Active), Err("SESSION_GOAL_CHANGED"));
        let different = checkpoint("active", "other", 9);
        assert_eq!(read_back(&expected, different, Status::Active), Err("SESSION_GOAL_TRANSITION_UNCONFIRMED"));
    }

    #[test]
    fn goal_readback_verifies_the_native_transition() {
        let expected = checkpoint("paused", "first", 7);
        let resumed = checkpoint("active", "first", 8);
        assert_eq!(read_back(&expected, resumed.clone(), Status::Active), Ok(resumed));
    }

    #[test]
    fn approval_requires_the_exact_author_action_and_revision() {
        let dependency = Dependency {instance_id:"instance".into(), protocol_digest:"0".repeat(64),
            action_id:"review.accept".into(), actor_id:"reviewer".into(), record_id:"review".into(), revision:3};
        let item = json!({"envelope":{"event":{"kind":"action.accepted","workspace_id":"space",
            "instance_id":"instance","protocol_digest":dependency.protocol_digest,"actor_id":"reviewer",
            "summary":{"action_id":"review.accept"}, "source":{"command_id":"c".repeat(43)},
            "record_refs":[{"record_id":"review","revision":3}]}}});
        assert!(dependency.matches("space", &item));
        assert!(!dependency.matches("another", &item));
        for (path, value) in [
            ("/envelope/event/actor_id", json!("other")),
            ("/envelope/event/summary/action_id", json!("review.reject")),
            ("/envelope/event/record_refs/0/revision", json!(2)),
            ("/envelope/event/source/command_id", Value::Null),
        ] {
            let mut altered = item.clone();
            *altered.pointer_mut(path).unwrap() = value;
            assert!(!dependency.matches("space", &altered));
        }
    }
}
