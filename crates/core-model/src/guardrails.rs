use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::errors::{PolicyLayerKind, ProblemDetailSpec};
use crate::permissions::{ActorKind, SendMode};
use crate::signals::AutoReplySafety;

/// Configurable outbound safety guardrails attached to a [`crate::Principal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailConfig {
    pub max_recipients: usize,
    pub max_sends_per_hour: u32,
    pub max_sends_per_day: u32,
    pub undo_send_secs: u32,
    pub require_idempotency_key: bool,
    pub recipient_domain_allowlist: Vec<String>,
    pub recipient_domain_blocklist: Vec<String>,
    pub allow_auto_reply_override: bool,
}

impl Default for GuardrailConfig {
    fn default() -> Self {
        Self {
            max_recipients: 50,
            max_sends_per_hour: 20,
            max_sends_per_day: 100,
            undo_send_secs: 0,
            require_idempotency_key: true,
            recipient_domain_allowlist: Vec::new(),
            recipient_domain_blocklist: Vec::new(),
            allow_auto_reply_override: false,
        }
    }
}

/// Pure input snapshot evaluated by [`evaluate_outbound_guardrails`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundCheckInput {
    pub actor_kind: ActorKind,
    pub send_mode: SendMode,
    pub recipients: Vec<String>,
    pub sends_last_hour: u32,
    pub sends_last_day: u32,
    pub idempotency_key_present: bool,
    pub reply_target_safety: Option<AutoReplySafety>,
    pub override_auto_reply_block: bool,
}

/// Disposition returned when outbound guardrails pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardrailOutcome {
    /// Outbound message may be queued/dispatched autonomously.
    Allowed { stamp_auto_submitted: bool },
    /// Outbound message must be parked in the headless approval queue.
    RequireApproval { stamp_auto_submitted: bool },
}

impl GuardrailOutcome {
    /// Returns whether the outbound message must carry `Auto-Submitted: auto-generated`.
    #[must_use]
    pub const fn stamp_auto_submitted(self) -> bool {
        match self {
            Self::Allowed {
                stamp_auto_submitted,
            }
            | Self::RequireApproval {
                stamp_auto_submitted,
            } => stamp_auto_submitted,
        }
    }
}

/// Sliding rate-limit window evaluated by L5 outbound guardrails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitWindow {
    Hourly,
    Daily,
}

impl fmt::Display for RateLimitWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hourly => f.write_str("hourly"),
            Self::Daily => f.write_str("daily"),
        }
    }
}

/// Specific L5 outbound guardrail failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GuardrailViolation {
    #[error("outbound sending is disabled for this principal")]
    SendDisabled,

    #[error("missing required Idempotency-Key header for outbound send")]
    MissingIdempotencyKey,

    #[error("outbound message must specify at least one recipient")]
    EmptyRecipients,

    #[error("recipient count {count} exceeds configured maximum {max}")]
    TooManyRecipients { count: usize, max: usize },

    #[error("invalid recipient email address '{recipient}'")]
    InvalidRecipientAddress { recipient: String },

    #[error("recipient '{recipient}' blocked by domain blocklist ('{domain}')")]
    RecipientDomainBlocked { recipient: String, domain: String },

    #[error("recipient '{recipient}' domain '{domain}' is not in recipient allowlist")]
    RecipientDomainNotAllowed { recipient: String, domain: String },

    #[error("outbound send rate exceeded for {window} window ({count}/{limit})")]
    SendRateExceeded {
        window: RateLimitWindow,
        count: u32,
        limit: u32,
    },

    #[error("RFC 3834 auto-reply loop prevention blocked reply: {reasons:?}")]
    AutoReplyBlocked { reasons: Vec<String> },
}

impl GuardrailViolation {
    /// Projects this guardrail violation into an RFC 9457 [`ProblemDetailSpec`].
    #[must_use]
    pub fn to_problem_detail(&self) -> ProblemDetailSpec {
        let (status, code, title, remediation) = match self {
            Self::SendDisabled => (
                403,
                "policy.send_disabled",
                "Outbound Sending Disabled",
                "Switch principal send_mode to approval_queue or autonomous.",
            ),
            Self::MissingIdempotencyKey => (
                400,
                "policy.guardrail_missing_idempotency_key",
                "Missing Idempotency Key",
                "Provide a unique Idempotency-Key header when sending mail.",
            ),
            Self::EmptyRecipients => (
                422,
                "policy.guardrail_empty_recipients",
                "No Recipients Specified",
                "Include at least one To, Cc, or Bcc recipient.",
            ),
            Self::TooManyRecipients { .. } => (
                422,
                "policy.guardrail_too_many_recipients",
                "Recipient Limit Exceeded",
                "Reduce the number of recipients or increase max_recipients.",
            ),
            Self::InvalidRecipientAddress { .. } => (
                422,
                "policy.guardrail_invalid_recipient",
                "Invalid Recipient Address",
                "Provide valid RFC 5322 email addresses for all recipients.",
            ),
            Self::RecipientDomainBlocked { .. } | Self::RecipientDomainNotAllowed { .. } => (
                403,
                "policy.guardrail_recipient_blocked",
                "Recipient Domain Blocked",
                "Update the principal recipient allowlist/blocklist policy.",
            ),
            Self::SendRateExceeded { .. } => (
                429,
                "policy.guardrail_send_rate_exceeded",
                "Outbound Send Rate Exceeded",
                "Wait for the sliding rate window to replenish before sending.",
            ),
            Self::AutoReplyBlocked { .. } => (
                403,
                "policy.guardrail_auto_reply_blocked",
                "Auto-Reply Loop Prevented",
                "Message is marked unsafe for automated replies per RFC 3834.",
            ),
        };

        ProblemDetailSpec {
            status,
            code: code.to_owned(),
            title: title.to_owned(),
            detail: self.to_string(),
            violated_layer: Some(PolicyLayerKind::Guardrail),
            required_capability: Some("mail:send".to_owned()),
            remediation: Some(remediation.to_owned()),
        }
    }
}

/// Evaluates all L5 outbound safety guardrails purely against the provided configuration
/// and message/rate snapshot.
pub fn evaluate_outbound_guardrails(
    config: &GuardrailConfig,
    input: &OutboundCheckInput,
) -> Result<GuardrailOutcome, GuardrailViolation> {
    let require_approval = match input.send_mode {
        SendMode::Disabled => return Err(GuardrailViolation::SendDisabled),
        SendMode::Autonomous => false,
        SendMode::ApprovalQueue => true,
    };

    if config.require_idempotency_key && !input.idempotency_key_present {
        return Err(GuardrailViolation::MissingIdempotencyKey);
    }

    if input.recipients.is_empty() {
        return Err(GuardrailViolation::EmptyRecipients);
    }

    if input.recipients.len() > config.max_recipients {
        return Err(GuardrailViolation::TooManyRecipients {
            count: input.recipients.len(),
            max: config.max_recipients,
        });
    }

    for recipient in &input.recipients {
        let domain = extract_normalized_domain(recipient).ok_or_else(|| {
            GuardrailViolation::InvalidRecipientAddress {
                recipient: recipient.clone(),
            }
        })?;

        if config
            .recipient_domain_blocklist
            .iter()
            .any(|pattern| domain_matches(&domain, pattern))
        {
            return Err(GuardrailViolation::RecipientDomainBlocked {
                recipient: recipient.clone(),
                domain,
            });
        }

        if !config.recipient_domain_allowlist.is_empty()
            && !config
                .recipient_domain_allowlist
                .iter()
                .any(|pattern| domain_matches(&domain, pattern))
        {
            return Err(GuardrailViolation::RecipientDomainNotAllowed {
                recipient: recipient.clone(),
                domain,
            });
        }
    }

    if input.sends_last_hour >= config.max_sends_per_hour {
        return Err(GuardrailViolation::SendRateExceeded {
            window: RateLimitWindow::Hourly,
            count: input.sends_last_hour,
            limit: config.max_sends_per_hour,
        });
    }

    if input.sends_last_day >= config.max_sends_per_day {
        return Err(GuardrailViolation::SendRateExceeded {
            window: RateLimitWindow::Daily,
            count: input.sends_last_day,
            limit: config.max_sends_per_day,
        });
    }

    if let Some(safety) = &input.reply_target_safety
        && !safety.allowed
        && !(config.allow_auto_reply_override && input.override_auto_reply_block)
    {
        return Err(GuardrailViolation::AutoReplyBlocked {
            reasons: safety.block_reasons.clone(),
        });
    }

    let stamp_auto_submitted = input.actor_kind != ActorKind::Human;
    if require_approval {
        Ok(GuardrailOutcome::RequireApproval {
            stamp_auto_submitted,
        })
    } else {
        Ok(GuardrailOutcome::Allowed {
            stamp_auto_submitted,
        })
    }
}

fn extract_normalized_domain(address: &str) -> Option<String> {
    let trimmed = address.trim();
    let addr_spec = match (trimmed.strip_prefix('<'), trimmed.strip_suffix('>')) {
        (Some(rest), Some(_)) => rest.strip_suffix('>')?.trim(),
        (None, None) => trimmed,
        // Reject unbalanced angle brackets.
        _ => return None,
    };

    let (local, raw_domain) = addr_spec.split_once('@')?;
    // Reject missing local part, multiple unquoted '@', whitespace, brackets, or control chars.
    if local.is_empty()
        || raw_domain.contains('@')
        || local.chars().any(is_invalid_addr_char)
        || raw_domain.chars().any(is_invalid_addr_char)
    {
        return None;
    }

    // Permit at most one optional trailing FQDN dot.
    let domain = raw_domain
        .strip_suffix('.')
        .unwrap_or(raw_domain)
        .to_ascii_lowercase();

    let mut label_count = 0usize;
    for label in domain.split('.') {
        if label.is_empty() {
            return None;
        }
        label_count += 1;
    }
    if label_count < 2 {
        return None;
    }

    Some(domain)
}

fn is_invalid_addr_char(c: char) -> bool {
    c.is_whitespace() || c.is_ascii_control() || matches!(c, '<' | '>')
}

fn domain_matches(domain: &str, pattern: &str) -> bool {
    let normalized = pattern
        .trim()
        .trim_start_matches('@')
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    if domain == normalized {
        return true;
    }
    domain
        .strip_suffix(&normalized)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::errors::CorvusError;

    fn base_input() -> OutboundCheckInput {
        OutboundCheckInput {
            actor_kind: ActorKind::Human,
            send_mode: SendMode::Autonomous,
            recipients: vec!["alice@example.com".to_owned()],
            sends_last_hour: 0,
            sends_last_day: 0,
            idempotency_key_present: true,
            reply_target_safety: None,
            override_auto_reply_block: false,
        }
    }

    #[test]
    fn autonomous_human_vs_ai_agent_auto_submitted_stamp() {
        let cfg = GuardrailConfig::default();

        let human = evaluate_outbound_guardrails(&cfg, &base_input()).unwrap();
        assert_eq!(
            human,
            GuardrailOutcome::Allowed {
                stamp_auto_submitted: false
            }
        );

        let mut agent_input = base_input();
        agent_input.actor_kind = ActorKind::AiAgent;
        agent_input.send_mode = SendMode::ApprovalQueue;
        let agent = evaluate_outbound_guardrails(&cfg, &agent_input).unwrap();
        assert_eq!(
            agent,
            GuardrailOutcome::RequireApproval {
                stamp_auto_submitted: true
            }
        );
    }

    #[test]
    fn disabled_send_mode_and_missing_idempotency_rejected() {
        let cfg = GuardrailConfig::default();

        let mut disabled = base_input();
        disabled.send_mode = SendMode::Disabled;
        assert_eq!(
            evaluate_outbound_guardrails(&cfg, &disabled),
            Err(GuardrailViolation::SendDisabled)
        );

        let mut missing_key = base_input();
        missing_key.idempotency_key_present = false;
        assert_eq!(
            evaluate_outbound_guardrails(&cfg, &missing_key),
            Err(GuardrailViolation::MissingIdempotencyKey)
        );
    }

    #[test]
    fn domain_blocklist_and_allowlist_enforce_exact_and_subdomain() {
        let cfg = GuardrailConfig {
            recipient_domain_allowlist: vec!["corp.example.com".to_owned()],
            recipient_domain_blocklist: vec!["blocked.corp.example.com".to_owned()],
            ..GuardrailConfig::default()
        };

        let mut ok = base_input();
        ok.recipients = vec!["team@eng.corp.example.com".to_owned()];
        assert!(evaluate_outbound_guardrails(&cfg, &ok).is_ok());

        let mut blocked = base_input();
        blocked.recipients = vec!["sink@mail.blocked.corp.example.com".to_owned()];
        assert!(matches!(
            evaluate_outbound_guardrails(&cfg, &blocked),
            Err(GuardrailViolation::RecipientDomainBlocked { .. })
        ));

        let mut disallowed = base_input();
        disallowed.recipients = vec!["outside@other.org".to_owned()];
        assert!(matches!(
            evaluate_outbound_guardrails(&cfg, &disallowed),
            Err(GuardrailViolation::RecipientDomainNotAllowed { .. })
        ));
    }

    #[test]
    fn max_recipients_and_rate_limits_enforced() {
        let cfg = GuardrailConfig {
            max_recipients: 2,
            max_sends_per_hour: 5,
            max_sends_per_day: 10,
            ..GuardrailConfig::default()
        };

        let mut too_many = base_input();
        too_many.recipients = vec![
            "a@example.com".to_owned(),
            "b@example.com".to_owned(),
            "c@example.com".to_owned(),
        ];
        assert_eq!(
            evaluate_outbound_guardrails(&cfg, &too_many),
            Err(GuardrailViolation::TooManyRecipients { count: 3, max: 2 })
        );

        let mut hourly = base_input();
        hourly.sends_last_hour = 5;
        assert_eq!(
            evaluate_outbound_guardrails(&cfg, &hourly),
            Err(GuardrailViolation::SendRateExceeded {
                window: RateLimitWindow::Hourly,
                count: 5,
                limit: 5,
            })
        );

        let mut daily = base_input();
        daily.sends_last_day = 10;
        assert_eq!(
            evaluate_outbound_guardrails(&cfg, &daily),
            Err(GuardrailViolation::SendRateExceeded {
                window: RateLimitWindow::Daily,
                count: 10,
                limit: 10,
            })
        );
    }

    #[test]
    fn rfc3834_auto_reply_safety_blocks_unless_policy_and_request_override() {
        let mut cfg = GuardrailConfig::default();
        let mut input = base_input();
        input.reply_target_safety = Some(AutoReplySafety {
            allowed: false,
            block_reasons: vec!["list_id_present".to_owned(), "auto_submitted".to_owned()],
            recommended_reply_target: None,
        });
        input.override_auto_reply_block = true;

        // Config disallows override -> still blocked.
        let err = evaluate_outbound_guardrails(&cfg, &input).unwrap_err();
        assert!(matches!(err, GuardrailViolation::AutoReplyBlocked { .. }));
        let problem = CorvusError::from(err).to_problem_detail();
        assert_eq!(problem.status, 403);
        assert_eq!(problem.code, "policy.guardrail_auto_reply_blocked");
        assert_eq!(problem.violated_layer, Some(PolicyLayerKind::Guardrail));

        // Config allows override + request sets override -> passes.
        cfg.allow_auto_reply_override = true;
        assert!(evaluate_outbound_guardrails(&cfg, &input).is_ok());
    }

    #[test]
    fn empty_and_malformed_recipients_are_rejected_and_angle_brackets_accepted() {
        let cfg = GuardrailConfig::default();

        let mut empty = base_input();
        empty.recipients.clear();
        assert_eq!(
            evaluate_outbound_guardrails(&cfg, &empty),
            Err(GuardrailViolation::EmptyRecipients)
        );

        for malformed in [
            "not-an-email",
            "<alice@example.com",
            "alice@example.com>",
            "alice@a@example.com",
            "alice@.example.com",
            "alice@example..com",
            "alice@example.com..",
            "alice\0@example.com",
        ] {
            let mut bad = base_input();
            bad.recipients = vec![malformed.to_owned()];
            assert!(
                matches!(
                    evaluate_outbound_guardrails(&cfg, &bad),
                    Err(GuardrailViolation::InvalidRecipientAddress { .. })
                ),
                "expected '{malformed}' to be rejected"
            );
        }

        let mut bracketed = base_input();
        bracketed.recipients = vec!["<Alice@Example.COM.>".to_owned()];
        assert!(evaluate_outbound_guardrails(&cfg, &bracketed).is_ok());
    }
}
