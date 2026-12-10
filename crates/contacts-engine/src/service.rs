//! [`ScopedContacts`] — policy-enforcing contacts orchestrator over
//! [`storage_core::StorageBundle`] and [`engine::ContactsDriver`].
//!
//! Enforces:
//! - Four-layer permission intersection (`CONTACTS_READ` / `CONTACTS_WRITE`).
//! - Strict [`core_model::ResourceScope`] isolation (out-of-scope accounts and
//!   cross-account address books/contacts return `CorvusError::NotFound`).
//! - Append-only [`AuditEntry`] recording for allowed and denied operations.
//! - Transactional [`storage_core::NewOutboxEvent`] emission.

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, AuditEntry, AuditId, ConnectedAccount, ContactId,
    CorvusError, EffectivePermissions, EventSeqId, Page, PageCursor, PermissionSet,
    PolicyLayerKind, Principal, SavedContact,
};
use engine::{CorvusEngine, DriverCtx, DriverError, ScopedWorkspace, SyncBatch};
use serde::{Deserialize, Serialize};
use storage_core::NewOutboxEvent;

/// Request payload for creating a new [`AddressBook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAddressBookInput {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub read_only: bool,
    pub is_primary: bool,
}

/// Pre-resolved caller-scoped contacts handle bound to a single visible [`ConnectedAccount`].
#[derive(Clone)]
pub struct ScopedContacts {
    pub(crate) engine: CorvusEngine,
    pub(crate) principal: Principal,
    pub(crate) account: ConnectedAccount,
    pub(crate) effective: EffectivePermissions,
}

impl ScopedContacts {
    /// Opens a [`ScopedContacts`] handle via [`ScopedWorkspace::resolve_account_permissions`],
    /// enforcing active principal status and `ResourceScope` account visibility.
    pub async fn open(
        workspace: &ScopedWorkspace,
        account_id: AccountId,
    ) -> Result<Self, CorvusError> {
        let (account, effective) = workspace.resolve_account_permissions(account_id).await?;
        Ok(Self {
            engine: workspace.engine().clone(),
            principal: workspace.principal().clone(),
            account,
            effective,
        })
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account.id
    }

    #[must_use]
    pub const fn effective_permissions(&self) -> EffectivePermissions {
        self.effective
    }

    // ---------------------------------------------------------------------
    // Address Books
    // ---------------------------------------------------------------------

    pub async fn list_address_books(&self) -> Result<Vec<AddressBook>, CorvusError> {
        self.require_read("contacts.address_books.list", "address_book", None)
            .await?;
        let books = self
            .engine
            .storage()
            .contacts
            .list_address_books(self.account.id)
            .await?;
        Ok(books)
    }

    pub async fn create_address_book(
        &self,
        input: CreateAddressBookInput,
    ) -> Result<AddressBook, CorvusError> {
        self.require_write("contacts.address_books.create", "address_book", None)
            .await?;
        let name = input.name.trim();
        if name.is_empty() {
            return Err(CorvusError::Validation {
                code: "contacts.empty_book_name".to_owned(),
                detail: "address book name must not be empty".to_owned(),
            });
        }
        let now = Utc::now();
        let book = AddressBook {
            id: AddressBookId::new_v7(),
            account_id: self.account.id,
            name: name.to_owned(),
            description: input.description,
            read_only: input.read_only,
            is_primary: input.is_primary,
            sync_enabled: true,
            created_at: now,
            updated_at: now,
        };
        self.engine
            .storage()
            .contacts
            .upsert_address_book(&book)
            .await?;
        self.record_allowed_audit(
            "contacts.address_books.create",
            "address_book",
            Some(&book.id.to_string()),
            PermissionSet::CONTACTS_WRITE,
            now,
        )
        .await?;
        Ok(book)
    }

    pub async fn delete_address_book(&self, id: AddressBookId) -> Result<bool, CorvusError> {
        self.require_write(
            "contacts.address_books.delete",
            "address_book",
            Some(&id.to_string()),
        )
        .await?;
        let _ = self.load_owned_book(id).await?;
        let deleted = self
            .engine
            .storage()
            .contacts
            .delete_address_book(id)
            .await?;
        self.record_allowed_audit(
            "contacts.address_books.delete",
            "address_book",
            Some(&id.to_string()),
            PermissionSet::CONTACTS_WRITE,
            Utc::now(),
        )
        .await?;
        Ok(deleted)
    }

    // ---------------------------------------------------------------------
    // Saved Contacts CRUD & Driver Sync
    // ---------------------------------------------------------------------

    pub async fn list_contacts(
        &self,
        address_book_id: AddressBookId,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> Result<Page<SavedContact>, CorvusError> {
        self.require_read(
            "contacts.list",
            "address_book",
            Some(&address_book_id.to_string()),
        )
        .await?;
        let _ = self.load_owned_book(address_book_id).await?;
        let page = self
            .engine
            .storage()
            .contacts
            .list_contacts(address_book_id, limit, cursor)
            .await?;
        Ok(page)
    }

    pub async fn get_contact(&self, id: ContactId) -> Result<SavedContact, CorvusError> {
        self.require_read("contacts.get", "contact", Some(&id.to_string()))
            .await?;
        self.load_owned_contact(id).await
    }

    pub async fn create_contact(
        &self,
        mut contact: SavedContact,
        book_remote_id: Option<&str>,
    ) -> Result<SavedContact, CorvusError> {
        self.require_write("contacts.create", "contact", None)
            .await?;
        let _ = self.load_writable_book(contact.address_book_id).await?;

        let now = Utc::now();
        contact.account_id = self.account.id;
        contact.created_at = now;
        contact.updated_at = now;

        if let Some(driver) = self.engine.drivers().contacts_driver(self.account.id)
            && let Some(remote_book) = book_remote_id
        {
            let ctx = DriverCtx::new(self.account.id, self.engine.runtime().clone());
            let (_remote_id, etag) = driver.upsert_contact(&ctx, remote_book, &contact).await?;
            contact.etag = etag;
        }

        self.engine
            .storage()
            .contacts
            .upsert_contact(&contact)
            .await?;

        self.record_allowed_audit(
            "contacts.create",
            "contact",
            Some(&contact.id.to_string()),
            PermissionSet::CONTACTS_WRITE,
            now,
        )
        .await?;
        self.emit_event(
            "contact.created",
            "contact",
            &contact.id.to_string(),
            serde_json::json!({ "contact_id": contact.id, "full_name": contact.full_name }),
            now,
        )
        .await?;
        Ok(contact)
    }

    pub async fn update_contact(
        &self,
        mut contact: SavedContact,
        book_remote_id: Option<&str>,
    ) -> Result<SavedContact, CorvusError> {
        self.require_write("contacts.update", "contact", Some(&contact.id.to_string()))
            .await?;
        let existing = self.load_owned_contact(contact.id).await?;
        let _ = self.load_writable_book(existing.address_book_id).await?;
        if contact.address_book_id != existing.address_book_id {
            let _ = self.load_writable_book(contact.address_book_id).await?;
        }

        let now = Utc::now();
        contact.account_id = self.account.id;
        contact.created_at = existing.created_at;
        contact.updated_at = now;

        if let Some(driver) = self.engine.drivers().contacts_driver(self.account.id)
            && let Some(remote_book) = book_remote_id
        {
            let ctx = DriverCtx::new(self.account.id, self.engine.runtime().clone());
            match driver.upsert_contact(&ctx, remote_book, &contact).await {
                Ok((_remote_id, etag)) => {
                    contact.etag = etag;
                    contact.has_conflict = false;
                }
                Err(DriverError::PreconditionFailed { detail }) => {
                    return Err(CorvusError::Conflict {
                        code: "contacts.etag_precondition_failed".to_owned(),
                        detail,
                    });
                }
                Err(err) => return Err(err.into()),
            }
        }

        self.engine
            .storage()
            .contacts
            .upsert_contact(&contact)
            .await?;

        self.record_allowed_audit(
            "contacts.update",
            "contact",
            Some(&contact.id.to_string()),
            PermissionSet::CONTACTS_WRITE,
            now,
        )
        .await?;
        self.emit_event(
            "contact.updated",
            "contact",
            &contact.id.to_string(),
            serde_json::json!({ "contact_id": contact.id, "etag": contact.etag }),
            now,
        )
        .await?;
        Ok(contact)
    }

    pub async fn delete_contact(
        &self,
        id: ContactId,
        book_remote_id: Option<&str>,
        contact_remote_id: Option<&str>,
    ) -> Result<bool, CorvusError> {
        self.require_write("contacts.delete", "contact", Some(&id.to_string()))
            .await?;
        let existing = self.load_owned_contact(id).await?;
        let _ = self.load_writable_book(existing.address_book_id).await?;

        if let Some(driver) = self.engine.drivers().contacts_driver(self.account.id)
            && let (Some(remote_book), Some(remote_contact)) = (book_remote_id, contact_remote_id)
        {
            let ctx = DriverCtx::new(self.account.id, self.engine.runtime().clone());
            driver
                .delete_contact(&ctx, remote_book, remote_contact)
                .await?;
        }

        let deleted = self.engine.storage().contacts.delete_contact(id).await?;
        let now = Utc::now();
        self.record_allowed_audit(
            "contacts.delete",
            "contact",
            Some(&id.to_string()),
            PermissionSet::CONTACTS_WRITE,
            now,
        )
        .await?;
        self.emit_event(
            "contact.deleted",
            "contact",
            &id.to_string(),
            serde_json::json!({ "contact_id": id }),
            now,
        )
        .await?;
        Ok(deleted)
    }

    pub async fn sync_address_books(&self) -> Result<Vec<AddressBook>, CorvusError> {
        self.require_read("contacts.sync_address_books", "account", None)
            .await?;
        let Some(driver) = self.engine.drivers().contacts_driver(self.account.id) else {
            return Err(CorvusError::Validation {
                code: "contacts.no_driver".to_owned(),
                detail: format!(
                    "no contacts driver registered for account '{}'",
                    self.account.id
                ),
            });
        };
        let ctx = DriverCtx::new(self.account.id, self.engine.runtime().clone());
        let mut books = driver.sync_address_books(&ctx).await?;
        for book in &mut books {
            book.account_id = self.account.id;
            self.engine
                .storage()
                .contacts
                .upsert_address_book(book)
                .await?;
        }
        Ok(books)
    }

    pub async fn sync_contacts(
        &self,
        book_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> Result<SyncBatch, CorvusError> {
        self.require_read("contacts.sync", "address_book", Some(book_remote_id))
            .await?;
        let Some(driver) = self.engine.drivers().contacts_driver(self.account.id) else {
            return Err(CorvusError::Validation {
                code: "contacts.no_driver".to_owned(),
                detail: format!(
                    "no contacts driver registered for account '{}'",
                    self.account.id
                ),
            });
        };
        let ctx = DriverCtx::new(self.account.id, self.engine.runtime().clone());
        let batch = driver
            .sync_contacts(&ctx, book_remote_id, checkpoint)
            .await?;
        Ok(batch)
    }

    // ---------------------------------------------------------------------
    // Internal Policy, Ownership & Audit Guards
    // ---------------------------------------------------------------------

    pub(crate) async fn load_owned_book(
        &self,
        id: AddressBookId,
    ) -> Result<AddressBook, CorvusError> {
        let book = self
            .engine
            .storage()
            .contacts
            .get_address_book(id)
            .await?
            .filter(|b| b.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "address_book",
                id: id.to_string(),
            })?;
        Ok(book)
    }

    pub(crate) async fn load_writable_book(
        &self,
        id: AddressBookId,
    ) -> Result<AddressBook, CorvusError> {
        let book = self.load_owned_book(id).await?;
        if book.read_only {
            return Err(CorvusError::Conflict {
                code: "contacts.address_book_read_only".to_owned(),
                detail: format!("address book '{}' is read-only", book.id),
            });
        }
        Ok(book)
    }

    pub(crate) async fn load_owned_contact(
        &self,
        id: ContactId,
    ) -> Result<SavedContact, CorvusError> {
        let contact = self
            .engine
            .storage()
            .contacts
            .get_contact(id)
            .await?
            .filter(|c| c.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "contact",
                id: id.to_string(),
            })?;
        Ok(contact)
    }

    pub(crate) async fn require_read(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        self.require_perm(
            PermissionSet::CONTACTS_READ,
            operation,
            resource_kind,
            resource_id,
        )
        .await
    }

    pub(crate) async fn require_write(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        self.require_perm(
            PermissionSet::CONTACTS_WRITE,
            operation,
            resource_kind,
            resource_id,
        )
        .await
    }

    async fn require_perm(
        &self,
        required: PermissionSet,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        if !self.principal.is_active(Utc::now()) {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.principal_inactive".to_owned(),
                required_capability: None,
                detail: "caller principal is revoked or expired".to_owned(),
                remediation: Some("Authenticate with an active principal token.".to_owned()),
            });
        }
        if !self.principal.scope.is_account_visible(self.account.id) {
            return Err(CorvusError::NotFound {
                resource: "account",
                id: self.account.id.to_string(),
            });
        }
        if let Err(layer) = self.effective.require(required) {
            let cap_name = required.single_capability_name().map(ToOwned::to_owned);
            let entry = AuditEntry {
                id: AuditId::new_v7(),
                principal_id: self.principal.id,
                actor_kind: self.principal.actor_kind,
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
            self.engine
                .storage()
                .accounts
                .append_audit(&entry, None)
                .await?;
            return Err(CorvusError::PolicyDenied {
                layer,
                code: policy_code_for_layer(layer).to_owned(),
                required_capability: cap_name,
                detail: format!("operation '{operation}' requires capability"),
                remediation: Some(
                    "Grant the required contacts capability on the blocking policy layer."
                        .to_owned(),
                ),
            });
        }
        Ok(())
    }

    pub(crate) async fn record_allowed_audit(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
        required: PermissionSet,
        occurred_at: DateTime<Utc>,
    ) -> Result<(), CorvusError> {
        let entry = AuditEntry {
            id: AuditId::new_v7(),
            principal_id: self.principal.id,
            actor_kind: self.principal.actor_kind,
            account_id: Some(self.account.id),
            operation: operation.to_owned(),
            resource_kind: resource_kind.to_owned(),
            resource_id: resource_id.map(ToOwned::to_owned),
            allowed: true,
            violated_layer: None,
            required_capability: required.single_capability_name().map(ToOwned::to_owned),
            undoable: false,
            undone_at: None,
            occurred_at,
        };
        self.engine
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
        occurred_at: DateTime<Utc>,
    ) -> Result<(), CorvusError> {
        let _ = self
            .engine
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
                occurred_at,
            })
            .await?;
        Ok(())
    }
}

const fn policy_code_for_layer(layer: PolicyLayerKind) -> &'static str {
    match layer {
        PolicyLayerKind::Instance => "policy.instance_capability_disabled",
        PolicyLayerKind::Account => "policy.account_capability_disabled",
        PolicyLayerKind::ProviderGrant => "policy.provider_grant_insufficient",
        PolicyLayerKind::Principal => "policy.principal_capability_disabled",
        PolicyLayerKind::Guardrail => "policy.guardrail_denied",
    }
}
