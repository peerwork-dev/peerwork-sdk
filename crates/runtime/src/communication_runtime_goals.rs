//! Reconcile explicit Goal waits in the same resident process that receives
//! their evidence. The owner-private schedule contains bindings, not commands.
use super::*;
use crate::participant_connect::Connect;
use crate::{onboarding_project::Directory, onboarding_store::Store};

const STATE: &str = "goal-continuations.state";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Schedule {
    pub registry: PathBuf,
    pub caller: String,
    pub workspace: String,
    pub actor: String,
    pub origin: String,
    pub launch_id: String,
    pub wait_id: String,
}

impl Schedule {
    fn key(&self) -> String {
        peerwork_core::crypto::sha256_hex(
            json!([self.registry, self.launch_id])
                .to_string()
                .as_bytes(),
        )
    }
}

type Scheduled = BTreeMap<String, Schedule>;

fn open(directory: &Path) -> Result<(Store, Scheduled)> {
    let store = Store::anchored(Directory::open(directory)?, STATE, true)?;
    let jobs = match store.read_exact()? {
        None => Scheduled::new(),
        Some(data) if data.len() <= 64 * 1024 => {
            serde_json::from_slice(&data).map_err(|_| local("GOAL_SCHEDULE_INVALID"))?
        }
        Some(_) => return Err(local("GOAL_SCHEDULE_INVALID")),
    };
    Ok((store, jobs))
}

fn save(store: &Store, jobs: &Scheduled) -> Result<()> {
    store.write_exact(&serde_json::to_vec(jobs).map_err(|_| local("GOAL_SCHEDULE_INVALID"))?)
}

pub(crate) fn register(directory: &Path, schedule: Schedule) -> Result<()> {
    let (store, mut jobs) = open(directory)?;
    let key = schedule.key();
    if jobs.get(&key) == Some(&schedule) {
        return Ok(());
    }
    if jobs.len() >= 32 && !jobs.contains_key(&key) {
        return Err(local("GOAL_SCHEDULE_LIMIT"));
    }
    jobs.insert(key, schedule);
    save(&store, &jobs)
}

fn complete(directory: &Path, schedule: &Schedule) -> Result<()> {
    let (store, mut jobs) = open(directory)?;
    let key = schedule.key();
    if jobs.get(&key) == Some(schedule) {
        jobs.remove(&key);
        save(&store, &jobs)?;
    }
    Ok(())
}

impl Runtime {
    pub(super) async fn maintain_goals(self: Arc<Self>) {
        let mut backoff = BTreeMap::<String, (tokio::time::Instant, u32)>::new();
        loop {
            if self.cancel.is_cancelled() {
                return;
            }
            if self.directory.join(STATE).is_file() {
                if let Ok(jobs) = open(&self.directory).map(|(_, jobs)| jobs) {
                    backoff.retain(|key, _| jobs.contains_key(key));
                    for (key, schedule) in &jobs {
                        if self.cancel.is_cancelled() {
                            return;
                        }
                        if backoff
                            .get(key)
                            .is_some_and(|(until, _)| *until > tokio::time::Instant::now())
                        {
                            continue;
                        }
                        if !self.owners.values().any(|owner| {
                            owner.actor_id() == schedule.actor && owner.origin() == schedule.origin
                        }) {
                            let _ = complete(&self.directory, schedule);
                            continue;
                        }
                        let outcome = async {
                            Connect::open(&schedule.registry)?
                                .scheduled_goal(schedule, &self.directory)
                                .await
                        }
                        .await;
                        match outcome {
                            Ok(finished) => {
                                backoff.remove(key);
                                if finished {
                                    let _ = complete(&self.directory, schedule);
                                }
                            }
                            Err(_) => {
                                let failures =
                                    backoff.get(key).map_or(1, |(_, count)| (*count + 1).min(5));
                                backoff.insert(
                                    key.clone(),
                                    (
                                        tokio::time::Instant::now()
                                            + Duration::from_secs(1u64 << failures),
                                        failures,
                                    ),
                                );
                            }
                        }
                    }
                }
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(2)) => (),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_completion_cannot_remove_a_replaced_schedule() {
        let root = crate::test_support::protected_test_dir();
        let first = Schedule {
            registry: root.path().join("registry"),
            caller: "builder".into(),
            workspace: "space".into(),
            actor: "actor".into(),
            origin: "https://example.invalid".into(),
            launch_id: "launch".into(),
            wait_id: "first".into(),
        };
        register(root.path(), first.clone()).unwrap();
        register(root.path(), first.clone()).unwrap();
        let second = Schedule {
            wait_id: "second".into(),
            ..first.clone()
        };
        register(root.path(), second.clone()).unwrap();
        complete(root.path(), &first).unwrap();
        {
            let (_lock, saved) = open(root.path()).unwrap();
            assert_eq!(
                saved.values().cloned().collect::<Vec<_>>(),
                vec![second.clone()]
            );
        }
        complete(root.path(), &second).unwrap();
        assert!(open(root.path()).unwrap().1.is_empty());
    }
}
