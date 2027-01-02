//! What a compose window offers: sender addresses, signatures, and templates.

use chrono::Utc;
use core_model::{
    CorvusError, EmailTemplate, IdentityVerificationState, PermissionSet, SenderIdentity, Signature,
};
use mime_context::dom_scrub::{CidRewriter, sanitize_email_html};
use mime_context::preflight::find_unfilled_placeholders;
use uuid::Uuid;

use crate::mail::ScopedMail;
use crate::workflows::is_plain_address;

/// Content of a [`Signature`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignatureInput {
    pub name: String,
    pub text_body: String,
    pub html_body: Option<String>,
    pub is_default_new: bool,
    pub is_default_reply: bool,
}

/// Content of a [`SenderIdentity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderIdentityInput {
    /// The sender address, or `*@domain` to cover every address of a domain.
    pub email: String,
    pub display_name: Option<String>,
    pub reply_to: Option<String>,
    pub auto_cc: Vec<String>,
    pub auto_bcc: Vec<String>,
    pub is_default: bool,
    pub delivery_enabled: bool,
    pub signature_id: Option<String>,
}

/// Content of an [`EmailTemplate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateInput {
    pub name: String,
    pub subject_template: String,
    pub body_markdown: String,
    pub body_html: Option<String>,
}

impl ScopedMail {
    pub async fn list_signatures(&self) -> Result<Vec<Signature>, CorvusError> {
        self.require_settings_read("mail.signatures.list", "signature")
            .await?;
        let mail_store = &self.engine.storage().mail;
        Ok(mail_store.list_signatures(self.account.id).await?)
    }

    /// Creates a signature, or replaces the one called `id`. A default signature takes that role
    /// from the previous one.
    pub async fn save_signature(
        &self,
        id: Option<&str>,
        input: SignatureInput,
    ) -> Result<Signature, CorvusError> {
        let operation = "mail.signatures.save";
        let kind = "signature";
        self.require(PermissionSet::MAIL_DRAFT_ANY, operation, kind, id)
            .await?;
        require_name(kind, &input.name)?;
        let mail_store = &self.engine.storage().mail;
        let existing = mail_store.list_signatures(self.account.id).await?;
        let id = existing_or_new_id(kind, "sig", id, existing.iter().map(|s| s.id.as_str()))?;

        for mut other in existing.into_iter().filter(|s| s.id != id) {
            let loses_new = input.is_default_new && other.is_default_new;
            let loses_reply = input.is_default_reply && other.is_default_reply;
            if loses_new || loses_reply {
                other.is_default_new &= !loses_new;
                other.is_default_reply &= !loses_reply;
                mail_store.upsert_signature(&other).await?;
            }
        }
        let signature = Signature {
            id,
            account_id: self.account.id,
            name: input.name,
            text_body: input.text_body,
            html_body: input.html_body.as_deref().map(sanitized),
            is_default_new: input.is_default_new,
            is_default_reply: input.is_default_reply,
            updated_at: Utc::now(),
        };
        mail_store.upsert_signature(&signature).await?;
        self.record_settings_change(operation, kind, &signature.id, "mail:draft:any")
            .await?;
        Ok(signature)
    }

    pub async fn delete_signature(&self, id: &str) -> Result<(), CorvusError> {
        let operation = "mail.signatures.delete";
        let kind = "signature";
        self.require(PermissionSet::MAIL_DRAFT_ANY, operation, kind, Some(id))
            .await?;
        let mail_store = &self.engine.storage().mail;
        let existing = mail_store.list_signatures(self.account.id).await?;
        require_listed(kind, id, existing.iter().map(|s| s.id.as_str()))?;
        mail_store.delete_signature(id).await?;
        self.record_settings_change(operation, kind, id, "mail:draft:any")
            .await
    }

    pub async fn list_sender_identities(&self) -> Result<Vec<SenderIdentity>, CorvusError> {
        self.require_settings_read("mail.identities.list", "sender_identity")
            .await?;
        let mail_store = &self.engine.storage().mail;
        Ok(mail_store.list_sender_identities(self.account.id).await?)
    }

    /// Creates a sender identity, or replaces the one called `id`. A default identity takes that
    /// role from the previous one.
    ///
    /// Needs `admin`, because automatic copies apply to mail that other people and agents send.
    pub async fn save_sender_identity(
        &self,
        id: Option<&str>,
        input: SenderIdentityInput,
    ) -> Result<SenderIdentity, CorvusError> {
        let operation = "mail.identities.save";
        let kind = "sender_identity";
        self.require(PermissionSet::ADMIN, operation, kind, id)
            .await?;
        let copies = input.auto_cc.iter().chain(&input.auto_bcc);
        for address in copies.chain(&input.reply_to).chain([&input.email]) {
            if !is_plain_address(address) {
                return Err(CorvusError::Validation {
                    code: "sender_identity.invalid_address".to_owned(),
                    detail: format!("'{address}' is not an email address"),
                });
            }
        }
        let is_wildcard = input.email.starts_with("*@");
        if is_wildcard && input.is_default {
            return Err(CorvusError::Validation {
                code: "sender_identity.wildcard_default".to_owned(),
                detail: "a whole domain cannot be the default sender".to_owned(),
            });
        }
        let mail_store = &self.engine.storage().mail;
        if let Some(signature_id) = &input.signature_id {
            let signatures = mail_store.list_signatures(self.account.id).await?;
            require_listed(
                "signature",
                signature_id,
                signatures.iter().map(|s| s.id.as_str()),
            )?;
        }
        let existing = mail_store.list_sender_identities(self.account.id).await?;
        let id = existing_or_new_id(kind, "idn", id, existing.iter().map(|i| i.id.as_str()))?;
        let verification_state = existing
            .iter()
            .find(|identity| identity.id == id && identity.email == input.email)
            .map_or(IdentityVerificationState::Unverified, |identity| {
                identity.verification_state
            });

        for mut other in existing.into_iter().filter(|i| i.id != id) {
            if input.is_default && other.is_default {
                other.is_default = false;
                mail_store.upsert_sender_identity(&other).await?;
            }
        }
        let identity = SenderIdentity {
            id,
            account_id: self.account.id,
            is_wildcard,
            email: input.email,
            display_name: input.display_name,
            reply_to: input.reply_to,
            auto_cc: input.auto_cc,
            auto_bcc: input.auto_bcc,
            is_default: input.is_default,
            verification_state,
            delivery_enabled: input.delivery_enabled,
            signature_id: input.signature_id,
        };
        mail_store.upsert_sender_identity(&identity).await?;
        self.record_settings_change(operation, kind, &identity.id, "admin")
            .await?;
        Ok(identity)
    }

    pub async fn delete_sender_identity(&self, id: &str) -> Result<(), CorvusError> {
        let operation = "mail.identities.delete";
        let kind = "sender_identity";
        self.require(PermissionSet::ADMIN, operation, kind, Some(id))
            .await?;
        let mail_store = &self.engine.storage().mail;
        let existing = mail_store.list_sender_identities(self.account.id).await?;
        require_listed(kind, id, existing.iter().map(|i| i.id.as_str()))?;
        mail_store.delete_sender_identity(id).await?;
        self.record_settings_change(operation, kind, id, "admin")
            .await
    }

    pub async fn list_templates(&self) -> Result<Vec<EmailTemplate>, CorvusError> {
        self.require_settings_read("mail.templates.list", "template")
            .await?;
        let mail_store = &self.engine.storage().mail;
        Ok(mail_store.list_templates(Some(self.account.id)).await?)
    }

    /// Creates a template, or replaces the one called `id`.
    pub async fn save_template(
        &self,
        id: Option<&str>,
        input: TemplateInput,
    ) -> Result<EmailTemplate, CorvusError> {
        let operation = "mail.templates.save";
        let kind = "template";
        self.require(PermissionSet::MAIL_DRAFT_ANY, operation, kind, id)
            .await?;
        require_name(kind, &input.name)?;
        let mail_store = &self.engine.storage().mail;
        let existing = mail_store.list_templates(Some(self.account.id)).await?;
        let id = existing_or_new_id(kind, "tpl", id, existing.iter().map(|t| t.id.as_str()))?;

        let mut placeholders = find_unfilled_placeholders(&format!(
            "{}\n{}",
            input.subject_template, input.body_markdown
        ));
        placeholders.sort();
        placeholders.dedup();
        let now = Utc::now();
        let template = EmailTemplate {
            created_at: existing
                .iter()
                .find(|t| t.id == id)
                .map_or(now, |t| t.created_at),
            id,
            account_id: Some(self.account.id),
            name: input.name,
            subject_template: input.subject_template,
            body_markdown: input.body_markdown,
            body_html: input.body_html.as_deref().map(sanitized),
            placeholders,
            updated_at: now,
        };
        mail_store.upsert_template(&template).await?;
        self.record_settings_change(operation, kind, &template.id, "mail:draft:any")
            .await?;
        Ok(template)
    }

    pub async fn delete_template(&self, id: &str) -> Result<(), CorvusError> {
        let operation = "mail.templates.delete";
        let kind = "template";
        self.require(PermissionSet::MAIL_DRAFT_ANY, operation, kind, Some(id))
            .await?;
        let mail_store = &self.engine.storage().mail;
        let existing = mail_store.list_templates(Some(self.account.id)).await?;
        require_listed(kind, id, existing.iter().map(|t| t.id.as_str()))?;
        mail_store.delete_template(id).await?;
        self.record_settings_change(operation, kind, id, "mail:draft:any")
            .await
    }

    async fn require_settings_read(&self, operation: &str, kind: &str) -> Result<(), CorvusError> {
        self.require(PermissionSet::MAIL_READ, operation, kind, None)
            .await
    }

    async fn record_settings_change(
        &self,
        operation: &str,
        kind: &str,
        id: &str,
        capability: &str,
    ) -> Result<(), CorvusError> {
        self.record_allowed_audit(operation, kind, Some(id), Some(capability), None)
            .await?;
        Ok(())
    }
}

/// Cleans HTML that someone else, such as an agent, may have written before a mail app shows it.
fn sanitized(html: &str) -> String {
    sanitize_email_html(html, &CidRewriter::default())
}

fn require_name(kind: &'static str, name: &str) -> Result<(), CorvusError> {
    if name.trim().is_empty() {
        return Err(CorvusError::Validation {
            code: format!("{kind}.empty_name"),
            detail: format!("{kind} name must not be empty"),
        });
    }
    Ok(())
}

fn require_listed<'a>(
    kind: &'static str,
    id: &str,
    mut listed: impl Iterator<Item = &'a str>,
) -> Result<(), CorvusError> {
    if listed.any(|other| other == id) {
        return Ok(());
    }
    Err(CorvusError::NotFound {
        resource: kind,
        id: id.to_owned(),
    })
}

/// Checks that `id` exists, or makes up a new one when there is none.
fn existing_or_new_id<'a>(
    kind: &'static str,
    prefix: &str,
    id: Option<&str>,
    listed: impl Iterator<Item = &'a str>,
) -> Result<String, CorvusError> {
    match id {
        Some(id) => require_listed(kind, id, listed).map(|()| id.to_owned()),
        None => Ok(format!("{prefix}_{}", Uuid::now_v7())),
    }
}
