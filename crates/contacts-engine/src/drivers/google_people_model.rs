//! Google People API v1 wire DTOs and bidirectional [`SavedContact`] mapper.

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBookId, ContactId, ContactValueKind, ContactValueLine, SavedContact,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConnectionsResponse {
    #[serde(default)]
    pub connections: Vec<GooglePerson>,
    pub next_page_token: Option<String>,
    pub next_sync_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OtherContactsResponse {
    #[serde(default)]
    pub other_contacts: Vec<GooglePerson>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContactGroupsResponse {
    #[serde(default)]
    pub contact_groups: Vec<GoogleContactGroupWire>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleContactGroupWire {
    pub resource_name: String,
    pub name: Option<String>,
    pub formatted_name: Option<String>,
    pub group_type: Option<String>,
    pub member_count: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GooglePerson {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<GoogleName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nicknames: Vec<GoogleValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email_addresses: Vec<GoogleTypedValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub phone_numbers: Vec<GoogleTypedValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<GoogleAddress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<GoogleTypedValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub organizations: Vec<GoogleOrganization>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub biographies: Vec<GoogleValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memberships: Vec<GoogleMembership>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<GooglePersonMetadata>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GooglePersonMetadata {
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleFieldMeta {
    #[serde(default)]
    pub primary: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleName {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleValue {
    pub value: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleTypedValue {
    pub value: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<GoogleFieldMeta>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleAddress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted_value: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<GoogleFieldMeta>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleOrganization {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleMembership {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_group_membership: Option<GoogleContactGroupMembership>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleContactGroupMembership {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_group_resource_name: Option<String>,
}

pub(crate) fn person_to_saved_contact(
    p: &GooglePerson,
    account_id: AccountId,
    address_book_id: AddressBookId,
    now: DateTime<Utc>,
) -> SavedContact {
    let first_name = p.names.first();
    let given_name = first_name.and_then(|n| n.given_name.clone());
    let family_name = first_name.and_then(|n| n.family_name.clone());
    let full_name = first_name
        .and_then(|n| n.display_name.clone())
        .or_else(|| match (&given_name, &family_name) {
            (Some(g), Some(f)) => Some(format!("{g} {f}")),
            (Some(g), None) => Some(g.clone()),
            (None, Some(f)) => Some(f.clone()),
            (None, None) => None,
        })
        .unwrap_or_default();

    let mut values = Vec::new();
    for e in &p.email_addresses {
        values.push(ContactValueLine {
            kind: ContactValueKind::Email,
            label: e.kind_type.clone(),
            value: e.value.clone(),
            is_primary: e.metadata.as_ref().is_some_and(|m| m.primary),
        });
    }
    for ph in &p.phone_numbers {
        values.push(ContactValueLine {
            kind: ContactValueKind::Phone,
            label: ph.kind_type.clone(),
            value: ph.value.clone(),
            is_primary: ph.metadata.as_ref().is_some_and(|m| m.primary),
        });
    }
    for a in &p.addresses {
        if let Some(formatted) = &a.formatted_value {
            values.push(ContactValueLine {
                kind: ContactValueKind::Address,
                label: a.kind_type.clone(),
                value: formatted.clone(),
                is_primary: a.metadata.as_ref().is_some_and(|m| m.primary),
            });
        }
    }
    for u in &p.urls {
        values.push(ContactValueLine {
            kind: ContactValueKind::Url,
            label: u.kind_type.clone(),
            value: u.value.clone(),
            is_primary: u.metadata.as_ref().is_some_and(|m| m.primary),
        });
    }

    let groups: Vec<String> = p
        .memberships
        .iter()
        .filter_map(|m| m.contact_group_membership.as_ref())
        .filter_map(|gm| gm.contact_group_resource_name.clone())
        .collect();

    SavedContact {
        id: ContactId::new_v7(),
        address_book_id,
        account_id,
        uid: p.resource_name.clone(),
        full_name,
        given_name,
        family_name,
        nickname: p.nicknames.first().map(|n| n.value.clone()),
        organization: p.organizations.first().and_then(|o| o.name.clone()),
        title: p.organizations.first().and_then(|o| o.title.clone()),
        notes: p.biographies.first().map(|b| b.value.clone()),
        values,
        groups,
        photo_blob_sha256: None,
        etag: p.etag.clone(),
        has_conflict: false,
        created_at: now,
        updated_at: now,
    }
}

pub(crate) fn saved_contact_to_person(c: &SavedContact) -> GooglePerson {
    let mut person = GooglePerson {
        etag: c.etag.clone(),
        names: vec![GoogleName {
            display_name: (!c.full_name.is_empty()).then(|| c.full_name.clone()),
            given_name: c.given_name.clone(),
            family_name: c.family_name.clone(),
        }],
        ..GooglePerson::default()
    };

    if let Some(nick) = &c.nickname {
        person.nicknames.push(GoogleValue {
            value: nick.clone(),
        });
    }
    if c.organization.is_some() || c.title.is_some() {
        person.organizations.push(GoogleOrganization {
            name: c.organization.clone(),
            title: c.title.clone(),
        });
    }
    if let Some(notes) = &c.notes {
        person.biographies.push(GoogleValue {
            value: notes.clone(),
        });
    }

    for v in &c.values {
        match v.kind {
            ContactValueKind::Email => person.email_addresses.push(GoogleTypedValue {
                value: v.value.clone(),
                kind_type: v.label.clone(),
                metadata: None,
            }),
            ContactValueKind::Phone => person.phone_numbers.push(GoogleTypedValue {
                value: v.value.clone(),
                kind_type: v.label.clone(),
                metadata: None,
            }),
            ContactValueKind::Address => person.addresses.push(GoogleAddress {
                formatted_value: Some(v.value.clone()),
                kind_type: v.label.clone(),
                metadata: None,
            }),
            ContactValueKind::Url => person.urls.push(GoogleTypedValue {
                value: v.value.clone(),
                kind_type: v.label.clone(),
                metadata: None,
            }),
            _ => {}
        }
    }

    person
}
