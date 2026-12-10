//! Invitation RSVP dispatch (`AnswerRoute`), capability enforcement, audit
//! recording, and outbox event emission helpers for [`ScopedCalendar`].

use chrono::Utc;
use core_model::{
    AuditEntry, AuditId, CalendarId, CorvusError, EventSeqId, PermissionSet, PolicyLayerKind,
    SendMode,
};
use engine::{GuardrailGate, SchedulingPayload, SendMailRequest, SendOptions};
use mime_context::outbound::OutboundAttachment;
use storage_core::NewOutboxEvent;

use crate::invitations::{RsvpAnswerRoute, build_imip_reply, resolve_answer_route};
use crate::service::{InvitationResponseOutcome, RespondInvitationRequest, ScopedCalendar};

impl ScopedCalendar {
    /// Responds to an [`core_model::Invitation`] using explicit [`RsvpAnswerRoute`] routing:
    /// - `NativeCalendarApi`: mints `VerifiedOutbound<SchedulingPayload>` via `GuardrailGate` -> `CalendarDriver::send_scheduling`
    /// - `ImipEmailReply`: synthesizes RFC 6047 `METHOD:REPLY` and dispatches via `ScopedMail::send_message` (`GuardrailGate` -> `VerifiedOutbound<RawMimePayload>`)
    /// - `NativeAndImip`: executes both native scheduling and guarded iMIP email reply
    /// - `LocalOnly`: updates local storage only with zero outbound transmission
    pub async fn respond_to_invitation(
        &self,
        req: RespondInvitationRequest,
    ) -> Result<InvitationResponseOutcome, CorvusError> {
        let inv_id_str = req.invitation_id.to_string();
        self.require(
            PermissionSet::CALENDAR_WRITE,
            "calendar.invitation.respond",
            "invitation",
            Some(&inv_id_str),
        )
        .await?;

        let mut invitation = self
            .workspace
            .storage()
            .calendar
            .get_invitation(req.invitation_id)
            .await?
            .filter(|i| i.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "invitation",
                id: inv_id_str.clone(),
            })?;

        let driver = self.calendar_driver();
        let driver_caps = driver.as_ref().map(|d| d.capabilities());
        let route = if req.local_only {
            RsvpAnswerRoute::LocalOnly
        } else {
            req.route_override.unwrap_or_else(|| {
                resolve_answer_route(
                    invitation.answer_route,
                    driver_caps,
                    &self.effective,
                    self.workspace.principal().send_mode,
                    req.local_only,
                )
            })
        };

        // Verify caller-supplied calendar_id belongs to this scoped account (prevent IDOR).
        if let Some(cal_id) = req.calendar_id {
            let _ = self.require_owned_calendar(cal_id).await?;
        }

        // Preflight mail send authorization on NativeAndImip so a denied mail send never
        // leaves a half-applied native RSVP dispatched upstream.
        if route == RsvpAnswerRoute::NativeAndImip {
            self.require(
                PermissionSet::MAIL_SEND,
                "calendar.invitation.respond.imip",
                "invitation",
                Some(&inv_id_str),
            )
            .await?;
            if self.workspace.principal().send_mode == SendMode::Disabled {
                return Err(CorvusError::PolicyDenied {
                    layer: PolicyLayerKind::Guardrail,
                    code: "policy.send_disabled".to_owned(),
                    required_capability: Some("mail:send".to_owned()),
                    detail: "outbound iMIP RSVP blocked because principal send_mode is Disabled"
                        .to_owned(),
                    remediation: Some(
                        "Use LocalOnly or enable send_mode for outbound iMIP replies.".to_owned(),
                    ),
                });
            }
        }

        let now = Utc::now();
        let reply = build_imip_reply(
            &invitation,
            &req.responder,
            req.part_stat,
            req.comment.as_deref(),
            now,
        );

        let mut native_scheduling_sent = false;
        let mut imip_mail_outcome = None;

        if matches!(
            route,
            RsvpAnswerRoute::NativeCalendarApi | RsvpAnswerRoute::NativeAndImip
        ) {
            let drv = driver.ok_or_else(|| CorvusError::Validation {
                code: "calendar.no_driver".to_owned(),
                detail: "NativeCalendarApi route requires a registered CalendarDriver".to_owned(),
            })?;
            let cal_id = req.calendar_id.unwrap_or_else(CalendarId::new_v7);
            let payload = SchedulingPayload {
                calendar_id: cal_id,
                method: "REPLY".to_owned(),
                recipients: vec![invitation.organizer.address.clone()],
                ics_content: reply.reply_ics.clone(),
            };
            let witness = GuardrailGate::verify_scheduling_outbound(
                self.workspace.storage(),
                self.workspace.principal(),
                self.account.id,
                &self.effective,
                payload,
            )
            .await?;
            drv.send_scheduling(&self.driver_ctx(), witness).await?;
            native_scheduling_sent = true;
        }

        if matches!(
            route,
            RsvpAnswerRoute::ImipEmailReply | RsvpAnswerRoute::NativeAndImip
        ) {
            let scoped_mail = self.workspace.mail(self.account.id).await?;
            let send_req = SendMailRequest {
                from: Some(core_model::EmailAddress {
                    name: req.responder.name.clone(),
                    address: req.responder.email.clone(),
                }),
                to: vec![reply.to.clone()],
                cc: Vec::new(),
                bcc: Vec::new(),
                reply_to: Vec::new(),
                subject: reply.subject.clone(),
                body_markdown: reply.body_text.clone(),
                body_html: None,
                attachments: vec![OutboundAttachment {
                    filename: "invite.ics".to_owned(),
                    mime_type: "text/calendar".to_owned(),
                    bytes: reply.reply_ics.as_bytes().to_vec(),
                }],
                reply_context: None,
                reply_target_safety: None,
                draft_id: None,
                options: SendOptions {
                    idempotency_key: Some(format!(
                        "imip-rsvp:{}:{}:{:?}",
                        invitation.id, reply.sequence, req.part_stat
                    )),
                    undo_send_secs: Some(0),
                    ..SendOptions::default()
                },
            };
            let mail_out = scoped_mail.send_message(send_req).await?;
            imip_mail_outcome = Some(mail_out);
        }

        invitation.part_stat = req.part_stat;
        invitation.sequence = reply.sequence;
        invitation.responded_at = Some(now);
        self.workspace
            .storage()
            .calendar
            .upsert_invitation(&invitation)
            .await?;

        if let Some(evt_id) = invitation.calendar_event_id
            && let Some(mut ev) = self
                .workspace
                .storage()
                .calendar
                .get_event(evt_id)
                .await?
                .filter(|e| e.account_id == self.account.id)
        {
            if let Some(att) = ev
                .attendees
                .iter_mut()
                .find(|a| a.email.eq_ignore_ascii_case(&req.responder.email))
            {
                att.part_stat = req.part_stat;
            } else {
                let mut added = req.responder;
                added.part_stat = req.part_stat;
                ev.attendees.push(added);
            }
            ev.updated_at = now;
            self.workspace.storage().calendar.upsert_event(&ev).await?;
        }

        self.record_audit(
            "calendar.invitation.respond",
            "invitation",
            Some(&inv_id_str),
            "calendar:write",
        )
        .await?;
        self.emit_event(
            "calendar.invitation.responded",
            "invitation",
            &inv_id_str,
            serde_json::json!({
                "invitation_id": invitation.id,
                "part_stat": invitation.part_stat,
                "route": route,
            }),
        )
        .await?;

        Ok(InvitationResponseOutcome {
            invitation,
            route_used: route,
            imip_mail_outcome,
            native_scheduling_sent,
        })
    }

    pub(crate) async fn require(
        &self,
        required: PermissionSet,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        if let Err(layer) = self.effective.require(required) {
            let cap_name = required.single_capability_name().map(ToOwned::to_owned);
            let entry = AuditEntry {
                id: AuditId::new_v7(),
                principal_id: self.workspace.principal().id,
                actor_kind: self.workspace.principal().actor_kind,
                account_id: Some(self.account.id),
                operation: operation.to_owned(),
                resource_kind: resource_kind.to_owned(),
                resource_id: resource_id.map(ToOwned::to_owned),
                allowed: false,
                violated_layer: Some(layer),
                required_capability: cap_name.clone(),
                undoable: false,
                undone_at: None,
                occurred_at: Utc::now(),
            };
            let _ = self
                .workspace
                .storage()
                .accounts
                .append_audit(&entry, None)
                .await;
            return Err(CorvusError::PolicyDenied {
                layer,
                code: "policy.calendar_capability_denied".to_owned(),
                required_capability: cap_name,
                detail: format!("operation '{operation}' denied by policy layer {layer:?}"),
                remediation: Some(
                    "Grant the required calendar capability on the blocking policy layer."
                        .to_owned(),
                ),
            });
        }
        Ok(())
    }

    pub(crate) async fn record_audit(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
        required_cap: &str,
    ) -> Result<(), CorvusError> {
        let entry = AuditEntry {
            id: AuditId::new_v7(),
            principal_id: self.workspace.principal().id,
            actor_kind: self.workspace.principal().actor_kind,
            account_id: Some(self.account.id),
            operation: operation.to_owned(),
            resource_kind: resource_kind.to_owned(),
            resource_id: resource_id.map(ToOwned::to_owned),
            allowed: true,
            violated_layer: None,
            required_capability: Some(required_cap.to_owned()),
            undoable: false,
            undone_at: None,
            occurred_at: Utc::now(),
        };
        self.workspace
            .storage()
            .accounts
            .append_audit(&entry, None)
            .await?;
        Ok(())
    }

    pub(crate) async fn emit_event(
        &self,
        event_type: &str,
        resource_kind: &str,
        resource_id: &str,
        payload_json: serde_json::Value,
    ) -> Result<(), CorvusError> {
        let _ = self
            .workspace
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: event_type.to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(self.account.id),
                resource_kind: resource_kind.to_owned(),
                resource_id: resource_id.to_owned(),
                payload_json,
                occurred_at: Utc::now(),
            })
            .await?;
        Ok(())
    }
}
