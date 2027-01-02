//! Container and label CRUD on [`ScopedMail`].

use std::collections::HashMap;

use chrono::Utc;
use core_model::{
    Container, ContainerId, ContainerKind, CorvusError, Label, LabelId, PermissionSet,
};
use storage_core::{ContainerCounts, LocatorKind, LocatorRecord};

use crate::drivers::{ContainerCreateInput, ContainerUpdateInput};
use crate::mail::ScopedMail;

impl ScopedMail {
    pub async fn list_containers(&self) -> Result<Vec<Container>, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.containers.list",
            "container",
            None,
        )
        .await?;
        let mail_store = &self.engine.storage().mail;
        let mut containers = mail_store.list_containers(self.account.id).await?;
        containers.retain(|c| {
            !self.principal.scope.denied_containers.contains(&c.id)
                && (c.is_virtual() || self.principal.scope.is_container_visible(c.id))
        });
        // Count what is stored here. Providers report other numbers, and Gmail reports none.
        let counts: HashMap<ContainerId, ContainerCounts> = mail_store
            .count_container_messages(self.account.id)
            .await?
            .into_iter()
            .map(|counts| (counts.container_id, counts))
            .collect();
        for container in &mut containers {
            let counts = counts.get(&container.id);
            container.total_messages = counts.map_or(0, |c| c.total);
            container.unread_messages = counts.map_or(0, |c| c.unread);
        }
        Ok(containers)
    }

    pub async fn create_container(
        &self,
        input: ContainerCreateInput,
    ) -> Result<Container, CorvusError> {
        self.require(
            PermissionSet::MAIL_CONTAINERS_WRITE,
            "mail.containers.create",
            "container",
            None,
        )
        .await?;

        if input.name.trim().is_empty() {
            return Err(CorvusError::Validation {
                code: "container.empty_name".to_owned(),
                detail: "container name must not be empty".to_owned(),
            });
        }

        let container = if let Some(driver) = self.mail_driver() {
            let mut created = driver.create_container(&self.driver_ctx(), &input).await?;
            created.account_id = self.account.id;
            created
        } else {
            Container {
                id: ContainerId::new_v7(),
                account_id: self.account.id,
                parent_id: None,
                name: input.name.clone(),
                full_path: input.name.clone(),
                kind: ContainerKind::Folder,
                role: input.role,
                role_override: None,
                is_exclusive: true,
                is_selectable: true,
                sync_enabled: true,
                visible: true,
                oldest_first: false,
                color: input.color,
                total_messages: 0,
                unread_messages: 0,
            }
        };

        let mail_store = &self.engine.storage().mail;
        mail_store.upsert_container(&container).await?;
        mail_store
            .upsert_locator(&LocatorRecord {
                account_id: self.account.id,
                kind: LocatorKind::Container,
                entity_id: container.id.to_string(),
                remote_id: container.full_path.clone(),
                secondary_key: None,
                etag_or_modseq: None,
                updated_at: Utc::now(),
            })
            .await?;

        self.record_allowed_audit(
            "mail.containers.create",
            "container",
            Some(&container.id.to_string()),
            Some("mail:containers:write"),
            None,
        )
        .await?;
        Ok(container)
    }

    pub async fn update_container(
        &self,
        container_id: ContainerId,
        input: ContainerUpdateInput,
    ) -> Result<Container, CorvusError> {
        self.require(
            PermissionSet::MAIL_CONTAINERS_WRITE,
            "mail.containers.update",
            "container",
            Some(&container_id.to_string()),
        )
        .await?;

        if !self.principal.scope.is_container_visible(container_id) {
            return Err(CorvusError::NotFound {
                resource: "container",
                id: container_id.to_string(),
            });
        }

        let mail_store = &self.engine.storage().mail;
        let mut container = mail_store
            .get_container(container_id)
            .await?
            .filter(|c| c.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "container",
                id: container_id.to_string(),
            })?;

        if let Some(name) = &input.name {
            if name.trim().is_empty() {
                return Err(CorvusError::Validation {
                    code: "container.empty_name".to_owned(),
                    detail: "container name must not be empty".to_owned(),
                });
            }
            container.name = name.clone();
        }
        if let Some(role_override) = input.role_override {
            container.role_override = role_override;
        }
        if let Some(visible) = input.visible {
            container.visible = visible;
        }
        if let Some(sync_enabled) = input.sync_enabled {
            container.sync_enabled = sync_enabled;
        }
        if let Some(oldest_first) = input.oldest_first {
            container.oldest_first = oldest_first;
        }
        if let Some(color) = &input.color {
            container.color = color.clone();
        }

        if let Some(driver) = self.mail_driver()
            && let Some(loc) = mail_store
                .get_locator_by_entity(
                    self.account.id,
                    LocatorKind::Container,
                    &container_id.to_string(),
                )
                .await?
        {
            let _ = driver
                .update_container(&self.driver_ctx(), &loc.remote_id, &input)
                .await?;
        }

        mail_store.upsert_container(&container).await?;
        self.record_allowed_audit(
            "mail.containers.update",
            "container",
            Some(&container_id.to_string()),
            Some("mail:containers:write"),
            None,
        )
        .await?;
        Ok(container)
    }

    pub async fn delete_container(&self, container_id: ContainerId) -> Result<bool, CorvusError> {
        self.require(
            PermissionSet::MAIL_CONTAINERS_WRITE,
            "mail.containers.delete",
            "container",
            Some(&container_id.to_string()),
        )
        .await?;

        if !self.principal.scope.is_container_visible(container_id) {
            return Err(CorvusError::NotFound {
                resource: "container",
                id: container_id.to_string(),
            });
        }

        let mail_store = &self.engine.storage().mail;
        let exists = mail_store
            .get_container(container_id)
            .await?
            .is_some_and(|c| c.account_id == self.account.id);
        if !exists {
            return Err(CorvusError::NotFound {
                resource: "container",
                id: container_id.to_string(),
            });
        }

        if let Some(driver) = self.mail_driver()
            && let Some(loc) = mail_store
                .get_locator_by_entity(
                    self.account.id,
                    LocatorKind::Container,
                    &container_id.to_string(),
                )
                .await?
        {
            driver
                .delete_container(&self.driver_ctx(), &loc.remote_id)
                .await?;
        }

        let deleted = mail_store.delete_container(container_id).await?;
        self.record_allowed_audit(
            "mail.containers.delete",
            "container",
            Some(&container_id.to_string()),
            Some("mail:containers:write"),
            None,
        )
        .await?;
        Ok(deleted)
    }

    pub async fn list_labels(&self) -> Result<Vec<Label>, CorvusError> {
        self.require(PermissionSet::MAIL_READ, "mail.labels.list", "label", None)
            .await?;
        let labels = self
            .engine
            .storage()
            .mail
            .list_labels(self.account.id)
            .await?;
        Ok(labels
            .into_iter()
            .filter(|l| {
                l.container_id
                    .is_none_or(|cid| self.principal.scope.is_container_visible(cid))
            })
            .collect())
    }

    pub async fn create_label(
        &self,
        name: String,
        color: Option<String>,
        container_id: Option<ContainerId>,
    ) -> Result<Label, CorvusError> {
        self.require(
            PermissionSet::MAIL_LABEL,
            "mail.labels.create",
            "label",
            None,
        )
        .await?;

        if name.trim().is_empty() {
            return Err(empty_label_name());
        }

        if let Some(cid) = container_id {
            if !self.principal.scope.is_container_visible(cid) {
                return Err(CorvusError::NotFound {
                    resource: "container",
                    id: cid.to_string(),
                });
            }
            let exists = self
                .engine
                .storage()
                .mail
                .get_container(cid)
                .await?
                .is_some_and(|c| c.account_id == self.account.id);
            if !exists {
                return Err(CorvusError::NotFound {
                    resource: "container",
                    id: cid.to_string(),
                });
            }
        }

        let label = Label {
            id: LabelId::new_v7(),
            account_id: self.account.id,
            name,
            color,
            container_id,
        };
        self.engine.storage().mail.upsert_label(&label).await?;
        Ok(label)
    }

    /// Renames or recolors a label. `None` leaves a field as it is.
    pub async fn update_label(
        &self,
        label_id: LabelId,
        name: Option<String>,
        color: Option<String>,
    ) -> Result<Label, CorvusError> {
        let mut label = self.writable_label(label_id, "mail.labels.update").await?;
        if let Some(name) = name {
            if name.trim().is_empty() {
                return Err(empty_label_name());
            }
            label.name = name;
        }
        if color.is_some() {
            label.color = color;
        }
        self.engine.storage().mail.upsert_label(&label).await?;
        Ok(label)
    }

    pub async fn delete_label(&self, label_id: LabelId) -> Result<bool, CorvusError> {
        let label = self.writable_label(label_id, "mail.labels.delete").await?;
        Ok(self.engine.storage().mail.delete_label(label.id).await?)
    }

    async fn writable_label(
        &self,
        label_id: LabelId,
        operation: &str,
    ) -> Result<Label, CorvusError> {
        self.require(
            PermissionSet::MAIL_LABEL,
            operation,
            "label",
            Some(&label_id.to_string()),
        )
        .await?;
        self.engine
            .storage()
            .mail
            .list_labels(self.account.id)
            .await?
            .into_iter()
            .find(|label| {
                label.id == label_id
                    && label
                        .container_id
                        .is_none_or(|cid| self.principal.scope.is_container_visible(cid))
            })
            .ok_or_else(|| CorvusError::NotFound {
                resource: "label",
                id: label_id.to_string(),
            })
    }
}

fn empty_label_name() -> CorvusError {
    CorvusError::Validation {
        code: "label.empty_name".to_owned(),
        detail: "label name must not be empty".to_owned(),
    }
}
