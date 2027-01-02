//! Aliases are addressing conveniences, not grants. An exact instance in a
//! selected Space uses the existing client and current service resolution.
use super::*;
use std::{collections::BTreeMap, sync::{Mutex, OnceLock}};

fn resolved_instance_cache() -> &'static Mutex<BTreeMap<String, String>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn cached_resolved_instance(key: &str) -> Option<String> {
    resolved_instance_cache().lock().ok()?.get(key).cloned()
}

fn remember_resolved_instance(key: &str, digest: &str) {
    if let Ok(mut c) = resolved_instance_cache().lock() {
        if c.len() >= 128 && !c.contains_key(key) {
            if let Some(first) = c.keys().next().cloned() {
                c.remove(&first);
            }
        }
        c.insert(key.to_owned(), digest.to_owned());
    }
}

impl AgentTools {
    pub(super) async fn select_instance(&self, selector: &str, request: &AgentRequest) -> Result<Self> {
        let (workspace, instance) = match selector.split_once('/') {
            Some((workspace, instance)) if token(instance) => (self.selected_workspace(Some(workspace))?, instance),
            None if token(selector) => (self.selected_workspace(None)?, selector),
            _ => return Err(invalid("PROTOCOL_ALIAS_UNKNOWN_USE_ALIAS_OR_WORKSPACE_INSTANCE")),
        };
        let mut selected = self.clone();
        // Reusing an alias's explicit delegate must not evade its limits by
        // spelling the same instance as an ID instead.
        let existing: Vec<_> = self.profile.protocols.iter().filter(|(_, scope)|
            scope.workspace_id.as_deref() == Some(&workspace) && scope.instance_id.as_deref() == Some(instance)).collect();
        if existing.len() > 1 {
            let mut bindings=std::collections::BTreeSet::new();
            for (alias, _) in &existing {
                let client=self.protocol_client(alias)?;
                let binding=self.observed_binding(client).await?;
                bindings.insert(binding);
            }
            if bindings.len()>1 {return Err(invalid("SELECT_PROTOCOL_ALIAS_FOR_CONFIGURED_INSTANCE"));}
        }
        let (scope, client) = if let Some((alias, scope)) = existing.first() {
            ((*scope).clone(), self.protocol_client(alias)?.clone())
        } else {
            // A metadata route may be broader than the selected sender. It
            // resolves the instance but never becomes an action credential.
            let client = &self.client;
            // Cross-binding workspace record reads and default-execution reads
            // never sign a pre-resolved protocol_digest, so avoid an extra
            // structure.instance.resolve round trip on every page.
            let needs_protocol_digest = !matches!(
                request,
                AgentRequest::Read { view, execution_context_id, record_id, .. }
                    if execution_context_id.is_some()
                        || record_id.is_some()
                        || matches!(view.as_str(), "records" | "instance" | "summary" | "revision")
            );
            if !needs_protocol_digest {
                (Scope { workspace_id: Some(workspace), instance_id: Some(instance.into()), protocol_digest: None }, client.clone())
            } else {
                let original_id = match request {
                    AgentRequest::Act { operation_id, .. } | AgentRequest::Status { operation_id, .. } | AgentRequest::Recover { operation_id, .. } => Some(operation_id),
                    _ => None,
                };
                if let Some(id) = original_id {
                    selected.profile.protocols.insert(selector.into(), Scope { workspace_id: Some(workspace.clone()), instance_id: Some(instance.into()), ..Default::default() });
                    selected.protocol_clients.insert(selector.into(), client.clone());
                    if let Some((_, scope, _, _)) = selected.original_protocol_operation(selector, id).await? {
                        let scope=scope.clone();selected.profile.protocols.insert(selector.into(), scope);return Ok(selected);
                    }
                    if !matches!(request, AgentRequest::Act { .. }) {return Err(invalid("OPERATION_NOT_FOUND"));}
                }
                let cache_key = serde_json::json!([self.client.origin(), self.client.actor_id(), &workspace, instance]).to_string();
                let cached = if matches!(request, AgentRequest::Read { .. } | AgentRequest::Protocol { .. } | AgentRequest::Act { .. }) {
                    cached_resolved_instance(&cache_key)
                } else {
                    None
                };
                let digest = if let Some(digest) = cached {
                    digest
                } else {
                    let observed = self.read_client(self.directory_client(&workspace), "structure.instance.resolve", Scope { workspace_id: Some(workspace.clone()), ..Default::default() }, serde_json::json!({"instance_id":instance,"view":"ROUTING"})).await?;
                    let digest = observed["default_binding"]["protocol_digest"].as_str()
                        .or_else(|| observed["instance"]["protocol_digest"].as_str())
                        .ok_or_else(|| invalid("PROTOCOL_RESOLUTION_FAILED"))?
                        .to_owned();
                    remember_resolved_instance(&cache_key, &digest);
                    digest
                };
                (Scope { workspace_id: Some(workspace), instance_id: Some(instance.into()), protocol_digest: Some(digest) }, client.clone())
            }
        };
        selected.profile.protocols.insert(selector.into(), scope);
        selected.protocol_clients.insert(selector.into(), client);
        Ok(selected)
    }
}
