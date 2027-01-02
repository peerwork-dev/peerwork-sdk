//! Control just the selected delivery destination on a live Runtime.
//! No launch, update, setup, activation, profile refresh or registry writes.
use super::*;
use crate::communication_notifications::destination;
use crate::communication_runtime::{canonical_binding, validate_binding};

struct Selection<'a> {
    directory: &'a Path,
    participant: &'a str,
    workspace: &'a str,
    alias: &'a str,
    decision: Option<&'a str>,
}

fn parse(args: &[String]) -> Result<Selection<'_>> {
    let invalid = || local("EXACT_LIVE_DELIVERY_SELECTION_REQUIRED");
    let [a, directory, b, participant, c, workspace, command, first, second, tail @ ..] = args
    else {
        return Err(invalid());
    };
    let (action, alias) = match command.as_str() {
        "delivery-live" => (first, second),
        "--scope" => (second, first), // Standalone utility.
        _ => return Err(invalid()),
    };
    let directory = Path::new(directory);
    if a != "--local"
        || b != "--participant"
        || c != "--workspace"
        || !directory.is_absolute()
        || !identifier(participant)
        || !token(workspace)
        || alias.is_empty()
    {
        return Err(invalid());
    }
    let decision = match (action.as_str(), tail) {
        ("inspect", []) => None,
        ("resume", [flag, id])
            if flag == "--decision-id"
                && id.len() == 64
                && id.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Some(id.as_str())
        }
        _ => return Err(invalid()),
    };
    Ok(Selection {
        directory,
        participant,
        workspace,
        alias,
        decision,
    })
}

fn unique_watch(items: &[WatchOptions], scope: &MailScope) -> Result<WatchOptions> {
    let mut selected = items.iter().filter(|w| {
        w.workspace_id == scope.workspace_id
            && w.mailbox_id == scope.mailbox_id
            && w.membership_id == scope.membership_id
    });
    let watch = selected
        .next()
        .ok_or_else(|| local("RESIDENT_BINDING_NOT_FOUND"))?;
    if selected.next().is_some() {
        return Err(local("AMBIGUOUS_RECEIVER_BINDING"));
    }
    // Runtime controls are per destination. A scoped request can otherwise
    // affect other watches sharing the destination.
    if items
        .iter()
        .filter(|w| destination(w) == destination(watch))
        .count()
        != 1
    {
        return Err(local("SHARED_DELIVERY_DESTINATION"));
    }
    watch.validate()?;
    Ok(watch.clone())
}

async fn status(client: &RuntimeClient, watch: &WatchOptions, binding: &Value) -> Result<Value> {
    let value = client
        .call(json!({"method":"delivery","mode":"status","options":watch}))
        .await?;
    checked_status(&value, watch, binding)
}

fn checked_status(value: &Value, watch: &WatchOptions, binding: &Value) -> Result<Value> {
    let invalid = || local("LIVE_DELIVERY_STATUS_UNCONFIRMED");
    let [item] = value["destinations"]
        .as_array()
        .ok_or_else(invalid)?
        .as_slice()
    else {
        return Err(invalid());
    };
    let [observed] = value["observations"]
        .as_array()
        .ok_or_else(invalid)?
        .as_slice()
    else {
        return Err(invalid());
    };
    if item["destination_digest"] != destination(watch)
        || observed["binding"] != json!(watch)
        || item["revision"].as_u64().is_none()
        || observed["notification"]["revision"] != item["revision"]
        || !matches!(value["sdk_version"].as_str(), Some("1.0.6" | "1.0.7" | "1.0.8" | "1.0.9" | "1.0.10" | "1.0.11" | "1.0.12" | "1.0.13" | "1.0.14" | "1.0.15" | "1.0.16"))
        || value["actor_id"] != binding["actor_id"]
        || value["origin"] != binding["origin"]
        || [
            "client_name",
            "client_generation",
            "namespace",
            "engine_digest",
            "state_binding",
        ]
        .iter()
        .any(|field| observed["receiving_binding"][*field] != binding[*field])
    {
        return Err(invalid());
    }
    if watch.host_destination.is_some()
        && observed["host"]["state"] == "UNKNOWN"
        && observed["target"].is_null()
    {
        return Err(local("ORIGINAL_HOST_DESTINATION_UNCONFIRMED"));
    }
    let target = sha256_hex(
        json!([observed["target"], observed["receiving_binding"]])
            .to_string()
            .as_bytes(),
    );
    let state = item.get("control_state").unwrap_or(&item["state"]);
    if !matches!(state.as_str(), Some("RUNNING" | "PAUSED" | "VERIFYING")) {
        return Err(invalid());
    }
    Ok(json!({"control_state":state,"revision":item["revision"],
        "target_fingerprint":target,"runtime_version":value["sdk_version"],"destination_digest":destination(watch),
        "delivery_state":item["state"],"enforcement":item["enforcement"]["state"]}))
}

async fn review(s: &Selection<'_>, submitted: &mut bool) -> Result<Value> {
    let registry = Connect::inspect(s.directory)?;
    let original = registry.original_client(s.participant).await?;
    registry.verify_registered(s.participant, &original).await?;
    let registered = registry
        .registry
        .verified_bindings
        .get(s.participant)
        .ok_or_else(|| local("ORIGINAL_BINDING_VERIFICATION_REQUIRED"))?;
    let profile = registry
        .profile_for_scope(Some(s.participant), Some(s.workspace))?
        .ok_or_else(|| local("ACTIVE_PROFILE_REQUIRED"))?;
    profile.validate()?;
    let scope = profile
        .scopes
        .get(s.alias)
        .filter(|scope| scope.workspace_id == s.workspace)
        .ok_or_else(|| local("WORKSPACE_RECEIVE_SCOPE_REQUIRED"))?;
    let path = profile
        .receive_endpoint_path
        .as_ref()
        .unwrap_or(&profile.endpoint_path);
    let live = RuntimeClient::connect(
        path.clone(),
        &profile.expected_origin,
        &profile.expected_actor,
    )
    .await?;
    let binding = live.call(json!({"method":"binding"})).await?;
    validate_binding(&binding, &profile.expected_origin, &profile.expected_actor)?;
    // Receiver and setup clients may have separate namespaces on the same engine.
    for field in ["actor_id", "origin", "state_binding", "engine_digest"] {
        if binding[field] != registered[field] {
            return Err(local("ORIGINAL_RUNTIME_BINDING_CHANGED"));
        }
    }
    let pinned = canonical_binding(&binding);
    let client = RuntimeClient::connect_bound(
        path.clone(),
        &profile.expected_origin,
        &profile.expected_actor,
        pinned.clone(),
    )
    .await?;
    let watches: Vec<WatchOptions> =
        serde_json::from_value(client.call(json!({"method":"bindings"})).await?)
            .map_err(|_| local("BINDINGS_RESPONSE_INVALID"))?;
    let watch = unique_watch(&watches, scope)?;
    let before = status(&client, &watch, &binding).await?;
    let directory = registry.inspection_directory();
    let id = sha256_hex(
        json!([
            "peerwork.live-delivery-resume.v1",
            directory.identity()?,
            s.participant,
            s.workspace,
            s.alias,
            registered,
            profile,
            pinned,
            watch,
            before["runtime_version"],
            before["target_fingerprint"],
            before["revision"],
            before["control_state"]
        ])
        .to_string()
        .as_bytes(),
    );
    let mut result = json!({"actor_id":profile.expected_actor,"workspace_id":s.workspace,
        "mailbox_id":scope.mailbox_id,"membership_id":scope.membership_id,
        "client_generation":binding["client_generation"],"before":before,
        "operation":"LIVE_DELIVERY_ONLY","startup_performed":false,"update_performed":false});
    if before["control_state"] == "VERIFYING" {
        result["state"] = json!("VERIFYING");
        return Ok(result);
    }
    if before["control_state"] == "RUNNING" {
        result["state"] = json!("ALREADY_RUNNING");
        return Ok(result);
    }
    let Some(reviewed) = s.decision else {
        result["state"] = json!("RESUME_CONFIRMATION_REQUIRED");
        result["decision_id"] = json!(id);
        return Ok(result);
    };
    if reviewed != id {
        return Err(local("DELIVERY_DECISION_CHANGED_REINSPECT"));
    }
    let current = Connect::inspect_opened(directory)?;
    if current.registry.verified_bindings.get(s.participant) != Some(registered)
        || current.registry.participants.get(s.participant)
            != registry.registry.participants.get(s.participant)
        || json!(current.profile_for_scope(Some(s.participant), Some(s.workspace))?)
            != json!(profile)
    {
        return Err(local("ORIGINAL_PROFILE_SOURCE_CHANGED"));
    }
    original.verify_current().await?;
    let check: Vec<WatchOptions> =
        serde_json::from_value(client.call(json!({"method":"bindings"})).await?)
            .map_err(|_| local("BINDINGS_RESPONSE_INVALID"))?;
    if unique_watch(&check, scope)? != watch || status(&client, &watch, &binding).await? != before {
        return Err(local("DELIVERY_DECISION_CHANGED_REINSPECT"));
    }
    *submitted = true;
    let response = client
        .call(json!({"method":"delivery","mode":"resume","options":watch}))
        .await?;
    let after = status(&client, &watch, &binding).await?;
    // Resume installs a probe. Its admission and acknowledgement each
    // advance the revision and can precede our status readback.
    let receipt = &response["destinations"][0];
    let expected = before["revision"].as_u64().and_then(|v| v.checked_add(1));
    result["resume_revision"] = receipt["revision"].clone();
    result["state"] = if receipt["destination_digest"] == destination(&watch)
        && receipt["state"] == "VERIFYING"
        && receipt["self_test_requested"] == true
        && expected.is_some()
        && receipt["revision"].as_u64() == expected
        && after["revision"].as_u64() >= expected
        && after["runtime_version"] == before["runtime_version"]
        && after["target_fingerprint"] == before["target_fingerprint"]
    {
        match after["control_state"].as_str() {
            Some("VERIFYING") => json!("RESUME_VERIFYING"),
            Some("RUNNING") => json!("DELIVERY_RESUMED"),
            _ => json!("RESUME_UNCONFIRMED"),
        }
    } else {
        json!("RESUME_UNCONFIRMED")
    };
    result["after"] = after;
    result["receiver_readiness"] = json!("VERIFY_SEPARATELY");
    Ok(result)
}

/// Parse the CLI or standalone utility's fixed selection. Keep error output free of
/// raw endpoint data. A lost response requires status inspection before retry.
pub fn run(args: &[String]) -> Value {
    let mut submitted = false;
    let outcome: Result<Value> = (|| {
        let s = parse(args)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| local("EXECUTOR_FAILED"))?;
        runtime.block_on(review(&s, &mut submitted))
    })();
    match outcome {
        Ok(result) => result,
        Err(error) => json!({"state":"FAILED","code":error.code,
            "resume_effect":if submitted {"UNKNOWN_INSPECT_AGAIN"} else {"NOT_SUBMITTED"}}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_an_explicit_reviewed_resume_is_accepted() {
        let mut args = [
            "--local",
            "/original",
            "--participant",
            "worker",
            "--workspace",
            "workspace",
            "--scope",
            "workspace",
            "inspect",
        ]
        .map(str::to_owned)
        .to_vec();
        args[5] = "W".repeat(43);
        assert!(parse(&args).unwrap().decision.is_none());
        args[8] = "resume".into();
        assert!(parse(&args).is_err());
        args.extend(["--decision-id".into(), "a".repeat(64)]);
        assert!(parse(&args).unwrap().decision.is_some());
        args.push("--apply".into());
        assert!(parse(&args).is_err());
    }

    #[test]
    fn status_requires_a_supported_receiver_and_matching_binding_and_revision() {
        let watch = WatchOptions {
            workspace_id: "W".repeat(43),
            membership_id: "M".repeat(43),
            mailbox_id: "B".repeat(43),
            consumer_id: "primary".into(),
            host_destination: None,
        };
        let binding = json!({"actor_id":"actor","origin":"origin","namespace":"receiver",
            "client_generation":2,"client_name":"local","state_binding":"state","engine_digest":"engine"});
        let mut status = json!({"actor_id":"actor","origin":"origin",
            "destinations":[{"destination_digest":destination(&watch),"revision":19,"control_state":"PAUSED"}],
            "observations":[{"binding":watch,"receiving_binding":binding,"notification":{"revision":19}}]});
        for version in ["1.0.5", "1.0.17", "1.1.0"] {
            status["sdk_version"] = json!(version);
            assert!(checked_status(&status, &watch, &binding).is_err());
        }
        for version in ["1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.0.10", "1.0.11", "1.0.12", "1.0.13", "1.0.14", "1.0.15", "1.0.16"] {
            status["sdk_version"] = json!(version);
            assert_eq!(
                checked_status(&status, &watch, &binding).unwrap()["runtime_version"],
                version
            );
        }
        let mut changed = binding.clone();
        changed["client_generation"] = json!(3);
        assert!(checked_status(&status, &watch, &changed).is_err());
        status["observations"][0]["notification"]["revision"] = json!(20);
        assert!(checked_status(&status, &watch, &binding).is_err());
    }

    #[test]
    fn different_mailboxes_on_one_destination_are_never_resumed_together() {
        let scope = MailScope {
            workspace_id: "W".repeat(43),
            membership_id: "M".repeat(43),
            mailbox_id: "B".repeat(43),
        };
        let a = WatchOptions {
            workspace_id: scope.workspace_id.clone(),
            membership_id: scope.membership_id.clone(),
            mailbox_id: scope.mailbox_id.clone(),
            consumer_id: "primary".into(),
            host_destination: Some("a".repeat(64)),
        };
        let mut b = a.clone();
        b.mailbox_id = "C".repeat(43);
        assert!(unique_watch(&[b.clone()], &scope).is_err());
        assert!(unique_watch(&[a.clone(), a.clone()], &scope).is_err());
        assert_eq!(
            unique_watch(&[a.clone(), b.clone()], &scope)
                .unwrap_err()
                .code,
            "SHARED_DELIVERY_DESTINATION"
        );
        b.host_destination = Some("b".repeat(64));
        assert_eq!(unique_watch(&[a.clone(), b], &scope).unwrap(), a);
    }
}
