//! Microsoft Graph Contacts wire DTOs and bidirectional [`SavedContact`] mapper.

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBookId, ContactId, ContactValueKind, ContactValueLine, SavedContact,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
pub(crate) struct GraphFolderPage {
    #[serde(default)]
    pub value: Vec<GraphFolderWire>,
    #[serde(rename = "@odata.nextLink")]
    pub next_link: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphFolderWire {
    pub id: String,
    pub display_name: String,
    pub parent_folder_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GraphContactDeltaPage {
    #[serde(default)]
    pub value: Vec<GraphContactWire>,
    #[serde(rename = "@odata.nextLink")]
    pub next_link: Option<String>,
    #[serde(rename = "@odata.deltaLink")]
    pub delta_link: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphContactWire {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(rename = "@odata.etag", skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nick_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub personal_notes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email_addresses: Vec<GraphEmailAddress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub business_phones: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub home_phones: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mobile_phone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    #[serde(rename = "@removed", skip_serializing_if = "Option::is_none")]
    pub removed: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct GraphEmailAddress {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

pub(crate) fn graph_to_saved_contact(
    g: &GraphContactWire,
    account_id: AccountId,
    address_book_id: AddressBookId,
    now: DateTime<Utc>,
) -> SavedContact {
    let mut values = Vec::new();
    for (idx, em) in g.email_addresses.iter().enumerate() {
        values.push(ContactValueLine {
            kind: ContactValueKind::Email,
            label: Some("work".to_owned()),
            value: em.address.clone(),
            is_primary: idx == 0,
        });
    }
    if let Some(mob) = g.mobile_phone.as_deref().filter(|s| !s.is_empty()) {
        values.push(ContactValueLine {
            kind: ContactValueKind::Phone,
            label: Some("cell".to_owned()),
            value: mob.to_owned(),
            is_primary: true,
        });
    }
    for ph in &g.business_phones {
        if !ph.is_empty() {
            values.push(ContactValueLine {
                kind: ContactValueKind::Phone,
                label: Some("work".to_owned()),
                value: ph.clone(),
                is_primary: false,
            });
        }
    }
    for ph in &g.home_phones {
        if !ph.is_empty() {
            values.push(ContactValueLine {
                kind: ContactValueKind::Phone,
                label: Some("home".to_owned()),
                value: ph.clone(),
                is_primary: false,
            });
        }
    }

    let full_name = g
        .display_name
        .clone()
        .or_else(|| match (&g.given_name, &g.surname) {
            (Some(gv), Some(sn)) => Some(format!("{gv} {sn}")),
            (Some(gv), None) => Some(gv.clone()),
            (None, Some(sn)) => Some(sn.clone()),
            (None, None) => None,
        })
        .unwrap_or_default();

    SavedContact {
        id: ContactId::new_v7(),
        address_book_id,
        account_id,
        uid: g.id.clone(),
        full_name,
        given_name: g.given_name.clone(),
        family_name: g.surname.clone(),
        nickname: g.nick_name.clone(),
        organization: g.company_name.clone(),
        title: g.job_title.clone(),
        notes: g.personal_notes.clone(),
        values,
        groups: g.categories.clone(),
        photo_blob_sha256: None,
        etag: g.etag.clone().or_else(|| g.change_key.clone()),
        has_conflict: false,
        created_at: now,
        updated_at: now,
    }
}

pub(crate) fn saved_contact_to_graph(c: &SavedContact) -> GraphContactWire {
    let mut email_addresses = Vec::new();
    let mut business_phones = Vec::new();
    let mut home_phones = Vec::new();
    let mut mobile_phone = None;

    for v in &c.values {
        match v.kind {
            ContactValueKind::Email => email_addresses.push(GraphEmailAddress {
                address: v.value.clone(),
                name: (!c.full_name.is_empty()).then(|| c.full_name.clone()),
            }),
            ContactValueKind::Phone => {
                let lbl = v.label.as_deref().unwrap_or("").to_ascii_lowercase();
                if lbl.contains("cell") || lbl.contains("mobile") {
                    if mobile_phone.is_none() {
                        mobile_phone = Some(v.value.clone());
                    } else {
                        business_phones.push(v.value.clone());
                    }
                } else if lbl.contains("home") {
                    home_phones.push(v.value.clone());
                } else {
                    business_phones.push(v.value.clone());
                }
            }
            _ => {}
        }
    }

    GraphContactWire {
        id: String::new(),
        etag: None,
        change_key: None,
        display_name: (!c.full_name.is_empty()).then(|| c.full_name.clone()),
        given_name: c.given_name.clone(),
        surname: c.family_name.clone(),
        nick_name: c.nickname.clone(),
        company_name: c.organization.clone(),
        job_title: c.title.clone(),
        personal_notes: c.notes.clone(),
        email_addresses,
        business_phones,
        home_phones,
        mobile_phone,
        categories: c.groups.clone(),
        removed: None,
    }
}
