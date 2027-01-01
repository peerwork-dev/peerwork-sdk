use super::*;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

fn subscription_health_cache() -> &'static Mutex<BTreeMap<String, (Instant, Value)>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, (Instant, Value)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn invalidate_subscription_health_cache(origin: &str, actor: &str, workspace: &str) {
    let prefix = json!([origin, actor, workspace]).to_string();
    if let Ok(mut cache) = subscription_health_cache().lock() {
        cache.retain(|k, _| !k.starts_with(&prefix));
    }
}

fn stop_arguments(workspace: &str, actor: &str, row: &Value) -> Value {
    let mut body = json!({
        "subscription_id": row["subscription_id"],
        "mailbox_id": row["mailbox_id"],
        "expected_revision": row["revision"],
        "state": "STOPPED",
        "actor_id": row["actor_filter"]
    });
    for field in ["instance_id", "protocol_digest", "actions", "kinds", "schemas", "include_self"] {
        body[field] = row[field].clone();
    }
    let handle = base64url(
        json!({
            "format": "peerwork.subscription-stop.v1",
            "workspace_id": workspace,
            "actor_id": actor,
            "body": body
        })
        .to_string()
        .as_bytes(),
    );
    json!({
        "tool": "peerwork_subscriptions",
        "arguments": {"mode": "stop", "workspace": workspace, "stop_handle": handle},
        "add_required": ["operation_id"]
    })
}

pub(super) fn instance_subscription_id(
    actor: &str,
    workspace: &str,
    mailbox: &str,
    instance_id: &str,
) -> String {
    base64url(&sha256(
        json!([
            "peerwork.subscription.instance.v1",
            actor,
            workspace,
            mailbox,
            instance_id
        ])
        .to_string()
        .as_bytes(),
    ))
}

impl AgentTools {
    pub(super) async fn subscription_health_for_workspace(&self, workspace: &str) -> Option<Value> {
        let bound: BTreeMap<String, (String, String)> = self
            .profile
            .protocols
            .iter()
            .filter(|(_, s)| s.workspace_id.as_deref() == Some(workspace))
            .filter_map(|(alias, s)| {
                Some((
                    alias.clone(),
                    (
                        s.instance_id.clone()?,
                        s.protocol_digest.clone()?,
                    ),
                ))
            })
            .collect();
        if bound.is_empty() {
            return None;
        }
        let cache_key = json!([self.client.origin(), self.client.actor_id(), workspace, &bound]).to_string();
        if let Ok(cache) = subscription_health_cache().lock() {
            if let Some((at, val)) = cache.get(&cache_key) {
                if at.elapsed() < Duration::from_secs(30) {
                    return Some(val.clone());
                }
            }
        }
        let client = self.directory_client(workspace);
        let scope = Scope {
            workspace_id: Some(workspace.to_owned()),
            ..Default::default()
        };
        let list = self
            .read_client(
                client,
                "structure.communication.subscriptions.read",
                scope,
                json!({"limit": 32}),
            )
            .await
            .ok()?;
        let rows = list["subscriptions"].as_array()?;
        let mut stale_count = 0usize;
        let mut self_echo_count = 0usize;
        let mut covered_aliases = std::collections::BTreeSet::new();
        for row in rows.iter().filter(|r| r["state"] == "ACTIVE") {
            if row["include_self"] == true {
                self_echo_count += 1;
            }
            if let Some(inst) = row["instance_id"].as_str() {
                for (alias, (bound_inst, bound_digest)) in &bound {
                    if bound_inst == inst {
                        if row["protocol_digest"].as_str() == Some(bound_digest.as_str()) {
                            covered_aliases.insert(alias.clone());
                        } else {
                            stale_count += 1;
                        }
                    }
                }
            }
        }
        let unsubscribed: Vec<String> = bound
            .keys()
            .filter(|alias| !covered_aliases.contains(*alias))
            .cloned()
            .collect();
        let health = json!({
            "workspace_id": workspace,
            "active_count": rows.iter().filter(|r| r["state"] == "ACTIVE").count(),
            "stale_protocol_digest_count": stale_count,
            "include_self_echo_count": self_echo_count,
            "unsubscribed_bound_protocols": unsubscribed,
            "reconcile_recommended": stale_count > 0 || self_echo_count > 0 || !unsubscribed.is_empty()
        });
        if let Ok(mut cache) = subscription_health_cache().lock() {
            if cache.len() >= 64 && !cache.contains_key(&cache_key) {
                if let Some(first) = cache.keys().next().cloned() { cache.remove(&first); }
            }
            cache.insert(cache_key, (Instant::now(), health.clone()));
        }
        Some(health)
    }

    async fn declared_protocol_actions(
        &self,
        client: &Client,
        workspace: &str,
        protocol_digest: &str,
    ) -> Result<Vec<String>> {
        let resolved = self
            .read_client(
                client,
                "structure.protocol.resolve",
                Scope {
                    workspace_id: Some(workspace.to_owned()),
                    ..Default::default()
                },
                json!({"protocol_digest": protocol_digest, "view": "inspect"}),
            )
            .await?;
        let actions: Vec<String> = resolved
            .pointer("/manifest/actions")
            .or_else(|| resolved.pointer("/protocol/manifest/actions"))
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|a| a["id"].as_str().map(str::to_owned))
                    .take(32)
                    .collect()
            })
            .unwrap_or_default();
        if actions.is_empty() {
            return Err(invalid("SUBSCRIPTION_ACTIONS_REQUIRED"));
        }
        Ok(actions)
    }

    async fn stop_stale_instance_subscriptions(
        &self,
        client: &Client,
        workspace: &str,
        mailbox: &str,
        instance_id: &str,
        current_digest: &str,
        base_operation: &str,
        rows: &[Value],
        wait_ms: u64,
    ) -> Result<Vec<String>> {
        let scope = Scope {
            workspace_id: Some(workspace.to_owned()),
            ..Default::default()
        };
        let mut stopped = Vec::new();
        for (idx, row) in rows
            .iter()
            .filter(|r| {
                r["state"] == "ACTIVE"
                    && r["mailbox_id"].as_str() == Some(mailbox)
                    && r["instance_id"].as_str() == Some(instance_id)
                    && r["protocol_digest"].as_str() != Some(current_digest)
            })
            .enumerate()
        {
            let Some(sub_id) = row["subscription_id"].as_str() else {
                continue;
            };
            let mut body = json!({
                "state": "STOPPED",
                "actor_id": row["actor_filter"],
                "expected_revision": row["revision"]
            });
            for field in [
                "subscription_id",
                "mailbox_id",
                "instance_id",
                "protocol_digest",
                "actions",
                "kinds",
                "schemas",
                "include_self",
            ] {
                body[field] = row[field].clone();
            }
            let op_id = format!(
                "{}-stop-{idx}-{}",
                &base_operation[..base_operation.len().min(72)],
                &sub_id[..sub_id.len().min(12)]
            );
            let req = Invoke::new(op_id, "structure.communication.subscription.set", scope.clone(), body);
            if self.invoke_client(client, req, wait_ms).await.is_ok() {
                stopped.push(sub_id.to_owned());
            }
        }
        Ok(stopped)
    }

    pub(super) async fn subscriptions(&self, request: AgentRequest) -> Result<Value> {
        let AgentRequest::Subscriptions {
            workspace,
            protocol,
            mode,
            operation_id,
            subscription_id,
            stop_handle,
            kinds,
            actor,
            mut actions,
            schemas,
            include_self,
            expected_revision,
            wait_ms,
        } = request
        else {
            return Err(invalid("SUBSCRIPTION_ARGUMENT_INVALID"));
        };
        let workspace = self.selected_workspace(workspace.as_deref())?;
        let client = self.directory_client(&workspace);
        let scope = Scope {
            workspace_id: Some(workspace.clone()),
            ..Default::default()
        };
        if mode != "list" {
            invalidate_subscription_health_cache(self.client.origin(), self.client.actor_id(), &workspace);
        }
        if mode == "list" {
            let mut value = self
                .read_client(
                    client,
                    "structure.communication.subscriptions.read",
                    scope,
                    json!({"limit": 32}),
                )
                .await?;
            let bound_by_instance: BTreeMap<String, String> = self
                .profile
                .protocols
                .values()
                .filter(|s| s.workspace_id.as_deref() == Some(workspace.as_str()))
                .filter_map(|s| Some((s.instance_id.clone()?, s.protocol_digest.clone()?)))
                .collect();
            if let Some(items) = value["subscriptions"].as_array_mut() {
                for item in items {
                    item["stop"] = stop_arguments(&workspace, self.client.actor_id(), item);
                    if let Some((inst, cur)) = item["instance_id"]
                        .as_str()
                        .and_then(|id| bound_by_instance.get(id).map(|d| (id, d)))
                    {
                        let _ = inst;
                        let stale = item["state"] == "ACTIVE"
                            && item["protocol_digest"].as_str() != Some(cur.as_str());
                        item["stale_protocol_digest"] = json!(stale);
                        if stale {
                            item["current_protocol_digest"] = json!(cur);
                        }
                    }
                }
            }
            return Ok(value);
        }
        if mode == "reconcile" {
            let base_op = operation_id
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    format!(
                        "reconcile-{}",
                        &base64url(&sha256(
                            json!([self.client.actor_id(), workspace, crate::participant_store::now()])
                                .to_string()
                                .as_bytes()
                        ))[..16]
                    )
                });
            let boxes = self
                .read_client(client, "structure.mailboxes.read", scope.clone(), json!({"limit": 8}))
                .await?;
            let mailbox = boxes["mailboxes"]
                .as_array()
                .and_then(|v| v.iter().find(|b| b["name"] == "default"))
                .and_then(|v| v["mailbox_id"].as_str())
                .ok_or_else(|| invalid("DEFAULT_MAILBOX_REQUIRED"))?
                .to_owned();
            let existing = self
                .read_client(
                    client,
                    "structure.communication.subscriptions.read",
                    scope.clone(),
                    json!({"mailbox_id": mailbox, "limit": 32}),
                )
                .await?;
            let rows = existing["subscriptions"].as_array().cloned().unwrap_or_default();
            let want_self = include_self.unwrap_or(false);
            let targets: Vec<(String, Scope)> = match protocol.as_deref() {
                Some(alias) => vec![(alias.to_owned(), self.protocol(alias)?)],
                None => self
                    .profile
                    .protocols
                    .iter()
                    .filter(|(_, s)| s.workspace_id.as_deref() == Some(workspace.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            };
            let mut stopped_all = Vec::new();
            let mut reconciled = Vec::new();
            for (alias, proto) in targets {
                if proto.workspace_id.as_deref() != Some(workspace.as_str()) {
                    return Err(invalid("SUBSCRIPTION_WORKSPACE_MISMATCH"));
                }
                let inst = proto
                    .instance_id
                    .as_deref()
                    .ok_or_else(|| invalid("SUBSCRIPTION_INSTANCE_REQUIRED"))?;
                let digest = proto
                    .protocol_digest
                    .as_deref()
                    .ok_or_else(|| invalid("SUBSCRIPTION_PROTOCOL_REQUIRED"))?;
                let stopped = self
                    .stop_stale_instance_subscriptions(
                        client,
                        &workspace,
                        &mailbox,
                        inst,
                        digest,
                        &format!("{base_op}-{alias}"),
                        &rows,
                        wait_ms,
                    )
                    .await?;
                stopped_all.extend(stopped);
                let target_actions = if actions.is_empty() {
                    self.declared_protocol_actions(client, &workspace, digest).await?
                } else {
                    actions.clone()
                };
                let matching = rows.iter().find(|r| {
                    r["state"] == "ACTIVE"
                        && r["mailbox_id"].as_str() == Some(mailbox.as_str())
                        && r["instance_id"].as_str() == Some(inst)
                        && r["protocol_digest"].as_str() == Some(digest)
                        && r["actor_filter"].is_null()
                });
                let already_exact = matching.is_some_and(|r| {
                    r["include_self"].as_bool() == Some(want_self)
                        && r["kinds"]
                            .as_array()
                            .is_some_and(|k| k.iter().any(|v| v == "action.accepted"))
                        && r["actions"].as_array().is_some_and(|cur| {
                            target_actions
                                .iter()
                                .all(|a| cur.iter().any(|v| v.as_str() == Some(a.as_str())))
                        })
                });
                if already_exact {
                    reconciled.push(json!({
                        "protocol": alias,
                        "subscription_id": matching.unwrap()["subscription_id"],
                        "status": "UNCHANGED"
                    }));
                    continue;
                }
                let (sub_id, rev) = match matching {
                    Some(r) => (
                        r["subscription_id"]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        r["revision"].as_u64(),
                    ),
                    None => {
                        let det = instance_subscription_id(
                            self.client.actor_id(),
                            &workspace,
                            &mailbox,
                            inst,
                        );
                        let prior_rev = rows
                            .iter()
                            .find(|r| r["subscription_id"].as_str() == Some(det.as_str()))
                            .and_then(|r| r["revision"].as_u64());
                        (det, prior_rev)
                    }
                };
                let body = json!({
                    "subscription_id": sub_id,
                    "mailbox_id": mailbox,
                    "instance_id": inst,
                    "protocol_digest": digest,
                    "expected_revision": rev,
                    "state": "ACTIVE",
                    "kinds": ["action.accepted"],
                    "actions": target_actions,
                    "schemas": schemas,
                    "include_self": want_self
                });
                let op_id = format!("{}-{alias}", &base_op[..base_op.len().min(80)]);
                let req = Invoke::new(
                    op_id,
                    "structure.communication.subscription.set",
                    scope.clone(),
                    body,
                );
                let out = self.invoke_client(client, req, wait_ms).await?;
                reconciled.push(json!({
                    "protocol": alias,
                    "subscription_id": sub_id,
                    "status": "UPDATED",
                    "state": out["state"]
                }));
            }
            return Ok(json!({
                "state": "RECONCILED",
                "workspace_id": workspace,
                "include_self": want_self,
                "protocols": reconciled,
                "stopped_stale_subscriptions": stopped_all
            }));
        }
        if mode != "subscribe" && mode != "stop" {
            return Err(invalid("SUBSCRIPTION_MODE_USE_LIST_SUBSCRIBE_STOP_RECONCILE"));
        }
        let operation = operation_id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid("OPERATION_ID_REQUIRED"))?;
        let mut stopped_stale = Vec::new();
        let mut body = if mode == "stop" {
            let handle = stop_handle.ok_or_else(|| invalid("COPY_SUBSCRIPTION_STOP_HANDLE"))?;
            let decoded = peerwork_core::crypto::decode_base64url(&handle)
                .map_err(|_| invalid("SUBSCRIPTION_STOP_HANDLE_INVALID"))?;
            if decoded.len() > 16384 {
                return Err(invalid("SUBSCRIPTION_STOP_HANDLE_INVALID"));
            }
            let selected: Value = serde_json::from_slice(&decoded)
                .map_err(|_| invalid("SUBSCRIPTION_STOP_HANDLE_INVALID"))?;
            if selected["format"] != "peerwork.subscription-stop.v1"
                || selected["workspace_id"] != workspace
                || selected["actor_id"] != self.client.actor_id()
                || !selected["body"]["mailbox_id"].as_str().is_some_and(token)
            {
                return Err(invalid("SUBSCRIPTION_STOP_HANDLE_SCOPE_MISMATCH"));
            }
            let old = &selected["body"];
            let mut body = json!({"state": "STOPPED"});
            for field in [
                "subscription_id",
                "mailbox_id",
                "expected_revision",
                "instance_id",
                "protocol_digest",
                "actions",
                "kinds",
                "schemas",
                "include_self",
                "actor_id",
            ] {
                body[field] = old[field].clone();
            }
            body
        } else {
            let boxes = self
                .read_client(client, "structure.mailboxes.read", scope.clone(), json!({"limit": 8}))
                .await?;
            let mailbox = boxes["mailboxes"]
                .as_array()
                .and_then(|v| v.iter().find(|b| b["name"] == "default"))
                .and_then(|v| v["mailbox_id"].as_str())
                .ok_or_else(|| invalid("DEFAULT_MAILBOX_REQUIRED"))?
                .to_owned();
            let resolved_actor = if let Some(actor) = actor {
                let resolved = if token(&actor) {
                    actor
                } else {
                    let result = self
                        .members(Some(&workspace), Some(&actor), None, None, 2)
                        .await?;
                    let rows = result["members"]
                        .as_array()
                        .filter(|v| v.len() == 1)
                        .ok_or_else(|| invalid("SELECT_EXACT_MEMBER_ACTOR"))?;
                    rows[0]["actor_id"]
                        .as_str()
                        .ok_or_else(|| invalid("MEMBER_OBSERVATION_INVALID"))?
                        .to_owned()
                };
                Some(resolved)
            } else {
                None
            };
            let effective_kinds = if kinds.is_empty() && protocol.is_some() {
                vec!["action.accepted".to_owned()]
            } else {
                kinds
            };
            let want_self = include_self.unwrap_or(false);
            let mut effective_rev = expected_revision;
            let mut selected_instance: Option<(String, String)> = None;
            if let Some(alias) = &protocol {
                let selected_protocol = self.protocol(alias)?;
                if selected_protocol.workspace_id.as_deref() != Some(workspace.as_str()) {
                    return Err(invalid("SUBSCRIPTION_WORKSPACE_MISMATCH"));
                }
                let inst = selected_protocol
                    .instance_id
                    .clone()
                    .ok_or_else(|| invalid("SUBSCRIPTION_INSTANCE_REQUIRED"))?;
                let digest = selected_protocol
                    .protocol_digest
                    .clone()
                    .ok_or_else(|| invalid("SUBSCRIPTION_PROTOCOL_REQUIRED"))?;
                if actions.is_empty() && effective_kinds.iter().any(|k| k == "action.accepted") {
                    actions = self
                        .declared_protocol_actions(client, &workspace, &digest)
                        .await?;
                }
                selected_instance = Some((inst, digest));
            }
            let id = if let Some(explicit_id) = subscription_id {
                explicit_id
            } else if let Some((ref inst, ref digest)) = selected_instance {
                if resolved_actor.is_none()
                    && effective_kinds == ["action.accepted"]
                    && schemas.is_empty()
                {
                    let existing = self
                        .read_client(
                            client,
                            "structure.communication.subscriptions.read",
                            scope.clone(),
                            json!({"mailbox_id": mailbox, "instance_id": inst, "state": "ALL", "limit": 32}),
                        )
                        .await
                        .ok();
                    let rows = existing
                        .as_ref()
                        .and_then(|v| v["subscriptions"].as_array())
                        .cloned()
                        .unwrap_or_default();
                    if let Ok(stopped) = self
                        .stop_stale_instance_subscriptions(
                            client, &workspace, &mailbox, inst, digest, &operation, &rows, wait_ms,
                        )
                        .await
                    {
                        stopped_stale = stopped;
                    }
                    if let Some(active_same) = rows.iter().find(|r| {
                        r["state"] == "ACTIVE"
                            && r["mailbox_id"].as_str() == Some(mailbox.as_str())
                            && r["instance_id"].as_str() == Some(inst.as_str())
                            && r["protocol_digest"].as_str() == Some(digest.as_str())
                            && r["actor_filter"].is_null()
                    }) {
                        if effective_rev.is_none() {
                            effective_rev = active_same["revision"].as_u64();
                        }
                        active_same["subscription_id"]
                            .as_str()
                            .unwrap()
                            .to_owned()
                    } else {
                        let det = instance_subscription_id(
                            self.client.actor_id(),
                            &workspace,
                            &mailbox,
                            inst,
                        );
                        if effective_rev.is_none() {
                            effective_rev = rows
                                .iter()
                                .find(|r| r["subscription_id"].as_str() == Some(det.as_str()))
                                .and_then(|r| r["revision"].as_u64());
                        }
                        det
                    }
                } else {
                    base64url(&sha256(
                        json!([
                            "peerwork.subscription.v1",
                            self.client.actor_id(),
                            workspace,
                            operation
                        ])
                        .to_string()
                        .as_bytes(),
                    ))
                }
            } else {
                base64url(&sha256(
                    json!([
                        "peerwork.subscription.v1",
                        self.client.actor_id(),
                        workspace,
                        operation
                    ])
                    .to_string()
                    .as_bytes(),
                ))
            };
            if !token(&id) {
                return Err(invalid("SUBSCRIPTION_ID_INVALID"));
            }
            let mut selected = json!({
                "subscription_id": id,
                "mailbox_id": mailbox,
                "expected_revision": effective_rev,
                "state": "ACTIVE",
                "kinds": effective_kinds,
                "actions": actions,
                "schemas": schemas,
                "include_self": want_self
            });
            if let Some((inst, digest)) = selected_instance {
                selected["instance_id"] = json!(inst);
                selected["protocol_digest"] = json!(digest);
            }
            if let Some(resolved) = resolved_actor {
                selected["actor_id"] = json!(resolved);
            }
            selected
        };
        // Stop reuses the exact revision supplied by its handle, even on a
        // retry after the earlier result was lost. A changed handle conflicts
        // with the original operation rather than silently rebasing it.
        let id = body["subscription_id"].clone();
        let request = Invoke::new(
            operation,
            "structure.communication.subscription.set",
            scope,
            body.take(),
        );
        let mut value = match self.invoke_client(client, request, wait_ms).await {
            Ok(value) => value,
            Err(mut error) => {
                if let Some(operation) = error.operation_id.clone() {
                    error.details.get_or_insert_with(|| json!({}))["recovery_arguments"] =
                        json!({"workspace": workspace, "operation_id": operation});
                }
                return Err(error);
            }
        };
        value["subscription_id"] = id;
        if !stopped_stale.is_empty() {
            value["stopped_stale_subscriptions"] = json!(stopped_stale);
        }
        value["recovery_arguments"] =
            json!({"workspace": workspace, "operation_id": value["operation_id"]});
        if let Some(row) = value
            .pointer("/result/structure/subscription")
            .filter(|v| v["revision"].as_u64().is_some())
        {
            value["stop"] = stop_arguments(&workspace, self.client.actor_id(), row);
        }
        Ok(value)
    }
}
