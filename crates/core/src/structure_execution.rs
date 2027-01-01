//! Transport/assurance identifiers only. Business evaluation belongs to the
//! backend; these identifiers never enable local workspace replay.

pub const PROFILE: &str = "backend-structure-v1";
pub const RECORD_CONTENT_MEDIA_TYPE: &str = "application/vnd.peerwork.record-content-source.v1+json";
pub const RECORD_PAGE_VALIDATOR: &str = "application/json; pw-page=";
pub fn is_record_page_read(action: &str) -> bool {
    matches!(action, "structure.instance.records.read" | "structure.records.read")
}
/// Whole results that can be verified against a fresh signed receipt.
/// Record pages have their own negotiation for author proofs.
pub const RESULT_VALIDATOR: &str = "application/json; pw-result=";
pub fn is_conditional_result_read(action: &str) -> bool {
    matches!(action, "structure.instance.get" | "structure.instance.resolve"
        | "structure.protocol.resolve" | "structure.conversation.messages.read"
        | "structure.grant.get" | "structure.record.get" | "structure.conversation.deliveries.read"
        | "structure.members.read" | "structure.communication.subscriptions.read")
}
pub const PROTOCOL_UPGRADE_FEATURE: &str = "protocol-instance-upgrade-v1";
pub const ACTION_REVISION_DIAGNOSTICS_FEATURE: &str = "action-revision-diagnostics-v1";
pub const ACTION_RECORD_CONCURRENCY_FEATURE: &str = "action-record-concurrency-v1";

/// Historical Owner checkpoint evidence is authenticated on reads, but is
/// never a supported online mutation or a locally resumable transport intent.
pub fn is_owner_checkpoint_evidence(action:&str)->bool {
    matches!(action,"structure.checkpoint.begin"|"structure.checkpoint.instance"|"structure.checkpoint.records"|"structure.checkpoint.relations")
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum StructureOperationKind { Mutation, Read, Control }

pub const STRUCTURE_MUTATIONS: &[&str] = &[
    "structure.access.authorize",
    "structure.access.end",
    "structure.action",
    "structure.adopt",
    "structure.communication.grant.set",
    "structure.communication.subscription.set",
    "structure.conversation.post",
    "structure.conversation.pin.set",
    "structure.conversation.retention.set",
    "structure.conversation.retention.hold",
    "structure.content-key.deliver",
    "structure.content-key.history.deliver",
    "structure.content-key.set",
    "structure.delivery.route.claim",
    "structure.delivery.route.close",
    "structure.grant.revoke",
    "structure.grant.set",
    "structure.invitation.issue",
    "structure.invitation.redeem",
    "structure.invitation.revoke",
    "structure.mailbox.claim",
    "structure.mailbox.close",
    "structure.mailbox.create",
    "structure.maintenance.cancel",
    "structure.maintenance.rebuild",
    "structure.member.set",
    "structure.member.name.set",
    "structure.member.availability.set",
    "structure.message.send",
    "structure.message.withdraw",
    "structure.migration.commit",
    "structure.migration.open",
    "structure.migration.source.ack",
    "structure.migration.source.request",
    "structure.protocol.bind",
    "structure.protocol.register",
    "structure.protocol.upgrade",
    "structure.publication.entry.set",
    "structure.publication.entry.withdraw",
    "structure.publication.policy.set",
    "structure.publication.set",
    "structure.record.withdraw",
    "structure.workspace.collaboration.set",
    "structure.workspace.create",
    "structure.workspace.delete",
];

pub const STRUCTURE_READS: &[&str] = &[
    "structure.access.approval.get",
    "structure.communication.event.get",
    "structure.communication.grant.get",
    "structure.communication.stream.get",
    "structure.communication.subscriptions.read",
    "structure.conversation.get",
    "structure.conversation.messages.read",
    "structure.conversation.deliveries.read",
    "structure.conversation.retention.get",
    "structure.content-key.delivery.get",
    "structure.content-key.get",
    "structure.content-key.history.get",
    "structure.content-key.history.jobs.read",
    "structure.content-keys.read",
    "structure.delivery.inbox.read",
    "structure.delivery.receipt.get",
    "structure.delivery.route.get",
    "structure.delivery.routes.read",
    "structure.delivery.stream.get",
    "structure.events.read",
    "structure.grant.get",
    "structure.instance.get",
    "structure.instance.resolve",
    "structure.instances.read",
    "structure.instance.records.read",
    "structure.mailbox.get",
    "structure.mailbox.inbox.read",
    "structure.mailboxes.read",
    "structure.maintenance.get",
    "structure.members.read",
    "structure.message.get",
    "structure.message.receipts.read",
    "structure.migration.get",
    "structure.migration.info",
    "structure.migration.source.get",
    "structure.migration.source.read",
    "structure.migration.upload.get",
    "structure.operation.get",
    "structure.operations.read",
    "structure.protocol.resolve",
    "structure.protocol.resource.get",
    "structure.publication.policy.get",
    "structure.publication.prepare.get",
    "structure.record.get",
    "structure.record.relations.read",
    "structure.records.read",
    "structure.stats.read",
    "structure.workspace.deletion.get",
    "structure.workspace.deletions.read",
    "structure.workspace.get",
];

pub const STRUCTURE_CONTROLS: &[&str] = &[
    "structure.delivery.ack",
    "structure.delivery.pulse",
    "structure.mailbox.ack",
    "structure.mailbox.report",
    "structure.mailbox.pulse",
];

pub fn operation_kind(action:&str)->Option<StructureOperationKind>{
    if STRUCTURE_MUTATIONS.contains(&action){Some(StructureOperationKind::Mutation)}
    else if STRUCTURE_READS.contains(&action){Some(StructureOperationKind::Read)}
    else if STRUCTURE_CONTROLS.contains(&action){Some(StructureOperationKind::Control)}else{None}
}
pub fn is_structure_mutation(action:&str)->bool{operation_kind(action)==Some(StructureOperationKind::Mutation)}
pub fn is_structure_action(action:&str)->bool{operation_kind(action).is_some()}

/// These operations bind the selected instance in the authenticated command,
/// or in an explicit instance selector. Workspace-wide reads/administration
/// cannot acquire an instance boundary merely by adding header fields.
pub fn is_instance_scoped(action:&str)->bool{
    matches!(action,"structure.action"|"structure.instance.get"|"structure.instance.resolve"|
        "structure.protocol.resolve"|"structure.protocol.resource.get"|
        "structure.record.get"|"structure.record.relations.read"|"structure.record.withdraw"|"structure.records.read"|
        "structure.publication.prepare.get"|"structure.grant.get"|"structure.grant.set"|"structure.grant.revoke"|
        "structure.maintenance.get"|"structure.maintenance.rebuild"|"structure.maintenance.cancel"|
        "structure.events.read"|"structure.stats.read"|"structure.instance.records.read")||action.starts_with("structure.delivery.")&&is_structure_action(action)
}
pub fn has_body_instance_selector(action:&str)->bool{
    matches!(action,"structure.instance.resolve"|"structure.protocol.resolve"|"structure.protocol.resource.get")
}

#[cfg(test)]
mod delivery_contract_tests {
    use super::*;
    #[test]
    fn delivery_control_has_a_finite_surface_and_no_heartbeat_mutation_log() {
        for action in ["structure.delivery.route.claim", "structure.delivery.route.close", "structure.delivery.route.get", "structure.delivery.routes.read", "structure.delivery.inbox.read", "structure.delivery.receipt.get", "structure.delivery.stream.get", "structure.delivery.pulse", "structure.delivery.ack"] {
            assert!(is_structure_action(action));
        }
        assert!(!is_structure_mutation("structure.delivery.pulse"));
        assert!(!is_structure_mutation("structure.delivery.ack"));
        assert!(is_structure_mutation("structure.delivery.route.claim"));
        assert!(!is_structure_action("structure.delivery.arbitrary"));
    }
}

/// Native mail is workspace-scoped; SOURCE references and stream scopes carry
/// additional explicit selectors that local capabilities must inspect.
pub fn is_communication_action(action:&str)->bool{
    (action.starts_with("structure.communication.")||action.starts_with("structure.mailbox.")
    ||action=="structure.mailboxes.read"||action.starts_with("structure.message.")||action.starts_with("structure.conversation."))&&is_structure_action(action)
}
