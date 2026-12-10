//! RFC 9553 JSContact data model and bidirectional [`SavedContact`] mapper.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBookId, ContactId, ContactValueKind, ContactValueLine, SavedContact,
};
use serde::{Deserialize, Serialize};

/// RFC 9553 JSContact `Card` wire object (`@type: "Card"`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsContactCard {
    #[serde(rename = "@type", default = "default_card_type")]
    pub card_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default)]
    pub uid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<JsName>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nicknames: BTreeMap<String, JsNickname>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub organizations: BTreeMap<String, JsOrganization>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub titles: BTreeMap<String, JsTitle>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub emails: BTreeMap<String, JsEmail>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub phones: BTreeMap<String, JsPhone>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub addresses: BTreeMap<String, JsAddress>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub links: BTreeMap<String, JsLink>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub online_services: BTreeMap<String, JsOnlineService>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub notes: BTreeMap<String, JsNote>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub categories: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub address_book_ids: BTreeMap<String, bool>,
}

fn default_card_type() -> String {
    "Card".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsName {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<JsNameComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsNameComponent {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsNickname {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsOrganization {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsTitle {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsEmail {
    pub address: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contexts: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pref: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsPhone {
    pub number: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contexts: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pref: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsAddress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contexts: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pref: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsLink {
    pub uri: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contexts: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pref: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsOnlineService {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsNote {
    pub note: String,
}

/// Converts an RFC 9553 [`JsContactCard`] into a canonical [`SavedContact`].
#[must_use]
pub fn jscontact_to_saved_contact(
    card: &JsContactCard,
    account_id: AccountId,
    address_book_id: AddressBookId,
    state_etag: Option<String>,
    now: DateTime<Utc>,
) -> SavedContact {
    let mut given_name = None;
    let mut family_name = None;
    if let Some(name) = &card.name {
        for comp in &name.components {
            match comp.kind.as_str() {
                "given" if given_name.is_none() => given_name = Some(comp.value.clone()),
                "surname" if family_name.is_none() => family_name = Some(comp.value.clone()),
                _ => {}
            }
        }
    }
    let full_name = card
        .name
        .as_ref()
        .and_then(|n| n.full.clone())
        .or_else(|| match (&given_name, &family_name) {
            (Some(g), Some(f)) => Some(format!("{g} {f}")),
            (Some(g), None) => Some(g.clone()),
            (None, Some(f)) => Some(f.clone()),
            (None, None) => None,
        })
        .unwrap_or_default();

    let mut values = Vec::new();
    for em in card.emails.values() {
        values.push(ContactValueLine {
            kind: ContactValueKind::Email,
            label: first_context_label(&em.contexts),
            value: em.address.clone(),
            is_primary: em.pref == Some(1),
        });
    }
    for ph in card.phones.values() {
        values.push(ContactValueLine {
            kind: ContactValueKind::Phone,
            label: first_context_label(&ph.contexts),
            value: ph.number.clone(),
            is_primary: ph.pref == Some(1),
        });
    }
    for adr in card.addresses.values() {
        if let Some(full) = &adr.full {
            values.push(ContactValueLine {
                kind: ContactValueKind::Address,
                label: first_context_label(&adr.contexts),
                value: full.clone(),
                is_primary: adr.pref == Some(1),
            });
        }
    }
    for link in card.links.values() {
        values.push(ContactValueLine {
            kind: ContactValueKind::Url,
            label: first_context_label(&link.contexts),
            value: link.uri.clone(),
            is_primary: link.pref == Some(1),
        });
    }
    for svc in card.online_services.values() {
        if let Some(val) = svc.uri.clone().or_else(|| svc.user.clone()) {
            values.push(ContactValueLine {
                kind: ContactValueKind::Im,
                label: svc.service.clone(),
                value: val,
                is_primary: false,
            });
        }
    }

    let groups: Vec<String> = card
        .categories
        .iter()
        .filter(|&(_, &v)| v)
        .map(|(k, _)| k.clone())
        .collect();

    SavedContact {
        id: ContactId::new_v7(),
        address_book_id,
        account_id,
        uid: if card.uid.is_empty() {
            card.id.clone().unwrap_or_default()
        } else {
            card.uid.clone()
        },
        full_name,
        given_name,
        family_name,
        nickname: card.nicknames.values().next().map(|n| n.name.clone()),
        organization: card
            .organizations
            .values()
            .next()
            .and_then(|o| o.name.clone()),
        title: card.titles.values().next().map(|t| t.name.clone()),
        notes: card.notes.values().next().map(|n| n.note.clone()),
        values,
        groups,
        photo_blob_sha256: None,
        etag: state_etag,
        has_conflict: false,
        created_at: now,
        updated_at: now,
    }
}

/// Converts a canonical [`SavedContact`] into an RFC 9553 [`JsContactCard`].
#[must_use]
pub fn saved_contact_to_jscontact(
    contact: &SavedContact,
    book_remote_id: Option<&str>,
) -> JsContactCard {
    let mut components = Vec::new();
    if let Some(g) = &contact.given_name {
        components.push(JsNameComponent {
            kind: "given".to_owned(),
            value: g.clone(),
        });
    }
    if let Some(f) = &contact.family_name {
        components.push(JsNameComponent {
            kind: "surname".to_owned(),
            value: f.clone(),
        });
    }

    let mut card = JsContactCard {
        card_type: "Card".to_owned(),
        id: None,
        uid: contact.uid.clone(),
        kind: Some("individual".to_owned()),
        name: Some(JsName {
            full: (!contact.full_name.is_empty()).then(|| contact.full_name.clone()),
            components,
        }),
        ..JsContactCard::default()
    };

    if let Some(nick) = &contact.nickname {
        card.nicknames
            .insert("n1".to_owned(), JsNickname { name: nick.clone() });
    }
    if let Some(org) = &contact.organization {
        card.organizations.insert(
            "o1".to_owned(),
            JsOrganization {
                name: Some(org.clone()),
            },
        );
    }
    if let Some(title) = &contact.title {
        card.titles.insert(
            "t1".to_owned(),
            JsTitle {
                name: title.clone(),
            },
        );
    }
    if let Some(note) = &contact.notes {
        card.notes
            .insert("nt1".to_owned(), JsNote { note: note.clone() });
    }
    for g in &contact.groups {
        card.categories.insert(g.clone(), true);
    }
    if let Some(book) = book_remote_id.filter(|s| !s.is_empty()) {
        card.address_book_ids.insert(book.to_owned(), true);
    }

    for (idx, v) in contact.values.iter().enumerate() {
        let key = format!("v{}", idx + 1);
        let contexts = label_to_contexts(v.label.as_deref());
        let pref = v.is_primary.then_some(1);
        match v.kind {
            ContactValueKind::Email => {
                card.emails.insert(
                    key,
                    JsEmail {
                        address: v.value.clone(),
                        contexts,
                        pref,
                    },
                );
            }
            ContactValueKind::Phone => {
                card.phones.insert(
                    key,
                    JsPhone {
                        number: v.value.clone(),
                        contexts,
                        pref,
                    },
                );
            }
            ContactValueKind::Address => {
                card.addresses.insert(
                    key,
                    JsAddress {
                        full: Some(v.value.clone()),
                        contexts,
                        pref,
                    },
                );
            }
            ContactValueKind::Url => {
                card.links.insert(
                    key,
                    JsLink {
                        uri: v.value.clone(),
                        contexts,
                        pref,
                    },
                );
            }
            ContactValueKind::Im | ContactValueKind::Social | ContactValueKind::Custom => {
                card.online_services.insert(
                    key,
                    JsOnlineService {
                        service: v.label.clone(),
                        uri: Some(v.value.clone()),
                        user: None,
                    },
                );
            }
        }
    }

    card
}

fn first_context_label(contexts: &BTreeMap<String, bool>) -> Option<String> {
    contexts
        .iter()
        .find_map(|(k, &enabled)| enabled.then(|| k.clone()))
}

fn label_to_contexts(label: Option<&str>) -> BTreeMap<String, bool> {
    let mut map = BTreeMap::new();
    if let Some(l) = label.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert(l.to_ascii_lowercase(), true);
    }
    map
}
