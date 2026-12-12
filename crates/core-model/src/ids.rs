use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;
use uuid::Uuid;

/// Error returned when parsing a prefixed UUIDv7 domain identifier fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdParseError {
    #[error("missing prefix separator '_' in identifier (expected prefix '{expected}_')")]
    MissingSeparator { expected: &'static str },

    #[error("invalid identifier prefix: expected '{expected}', got '{actual}'")]
    InvalidPrefix {
        expected: &'static str,
        actual: String,
    },

    #[error("invalid UUID payload for prefix '{expected}': {detail}")]
    InvalidUuid {
        expected: &'static str,
        detail: String,
    },
}

fn parse_prefixed_uuid(expected: &'static str, s: &str) -> Result<Uuid, IdParseError> {
    let (prefix, rest) = s
        .split_once('_')
        .ok_or(IdParseError::MissingSeparator { expected })?;

    if prefix != expected {
        return Err(IdParseError::InvalidPrefix {
            expected,
            actual: prefix.to_owned(),
        });
    }

    Uuid::parse_str(rest).map_err(|err| IdParseError::InvalidUuid {
        expected,
        detail: err.to_string(),
    })
}

fn deserialize_prefixed_uuid<'de, D>(
    expected: &'static str,
    deserializer: D,
) -> Result<Uuid, D::Error>
where
    D: Deserializer<'de>,
{
    struct PrefixedUuidVisitor(&'static str);

    impl de::Visitor<'_> for PrefixedUuidVisitor {
        type Value = Uuid;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                formatter,
                "a prefixed UUID string starting with '{}_'",
                self.0
            )
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            parse_prefixed_uuid(self.0, v).map_err(E::custom)
        }
    }

    deserializer.deserialize_str(PrefixedUuidVisitor(expected))
}

macro_rules! define_prefixed_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// Canonical public prefix (without trailing underscore).
            pub const PREFIX: &'static str = $prefix;

            /// Generates a new time-ordered UUIDv7 identifier.
            #[must_use]
            pub fn new_v7() -> Self {
                Self(Uuid::now_v7())
            }

            /// Wraps an existing UUID without altering its value.
            #[must_use]
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// Returns the underlying UUID value.
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}_{}", Self::PREFIX, self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                parse_prefixed_uuid(Self::PREFIX, s).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                deserialize_prefixed_uuid(Self::PREFIX, deserializer).map(Self)
            }
        }
    };
}

define_prefixed_id!(
    /// Identifier for a [`crate::ConnectedAccount`].
    AccountId,
    "acc"
);
define_prefixed_id!(
    /// Identifier for an [`crate::EndpointBinding`].
    BindingId,
    "bnd"
);
define_prefixed_id!(
    /// Identifier for a [`crate::Profile`].
    ProfileId,
    "prf"
);
define_prefixed_id!(
    /// Identifier for a standalone [`crate::MtaRelay`].
    MtaId,
    "mta"
);
define_prefixed_id!(
    /// Identifier for a mail [`crate::Container`].
    ContainerId,
    "mbx"
);
define_prefixed_id!(
    /// Identifier for a user [`crate::Label`].
    LabelId,
    "lbl"
);
define_prefixed_id!(
    /// Identifier for a mail [`crate::Thread`].
    ThreadId,
    "thd"
);
define_prefixed_id!(
    /// Identifier for a canonical [`crate::Message`].
    MessageId,
    "msg"
);
define_prefixed_id!(
    /// Identifier for a mutable [`crate::Draft`].
    DraftId,
    "dft"
);
define_prefixed_id!(
    /// Identifier for an [`crate::AttachmentMeta`].
    AttachmentId,
    "att"
);
define_prefixed_id!(
    /// Identifier for a cross-account [`crate::TransferJob`].
    TransferId,
    "xfr"
);
define_prefixed_id!(
    /// Identifier for a [`crate::Calendar`].
    CalendarId,
    "cal"
);
define_prefixed_id!(
    /// Identifier for a [`crate::CalendarEvent`].
    EventId,
    "cev"
);
define_prefixed_id!(
    /// Identifier for an iTIP/iMIP [`crate::Invitation`].
    InvitationId,
    "inv"
);
define_prefixed_id!(
    /// Identifier for an [`crate::AddressBook`].
    AddressBookId,
    "abk"
);
define_prefixed_id!(
    /// Identifier for a [`crate::SavedContact`].
    ContactId,
    "ctc"
);
define_prefixed_id!(
    /// Identifier for a [`crate::LearnedContact`].
    LearnedContactId,
    "lct"
);
define_prefixed_id!(
    /// Identifier for a [`crate::FileSpace`].
    FileSpaceId,
    "spc"
);
define_prefixed_id!(
    /// Identifier for a [`crate::FileNode`].
    FileNodeId,
    "fil"
);
define_prefixed_id!(
    /// Identifier for a [`crate::MailRule`].
    RuleId,
    "rul"
);
define_prefixed_id!(
    /// Identifier for an authenticated [`crate::Principal`].
    PrincipalId,
    "tok"
);
define_prefixed_id!(
    /// Identifier for an outbound [`crate::ApprovalRequest`].
    ApprovalId,
    "apr"
);
define_prefixed_id!(
    /// Identifier for a webhook subscription.
    WebhookId,
    "whk"
);
define_prefixed_id!(
    /// Identifier for an outbox event record.
    EventSeqId,
    "evt"
);
define_prefixed_id!(
    /// Identifier for an [`crate::AuditEntry`].
    AuditId,
    "aud"
);
define_prefixed_id!(
    /// Identifier for an [`crate::AgentMailbox`].
    AgentMailboxId,
    "amx"
);
define_prefixed_id!(
    /// Identifier for an [`crate::AgentChannel`].
    AgentChannelId,
    "ach"
);
define_prefixed_id!(
    /// Identifier for an agent mail thread.
    AgentThreadId,
    "ath"
);
define_prefixed_id!(
    /// Identifier for an [`crate::AgentMessage`].
    AgentMessageId,
    "ams"
);
define_prefixed_id!(
    /// Identifier for an [`crate::AgentDelivery`].
    AgentDeliveryId,
    "adl"
);
define_prefixed_id!(
    /// Identifier for a correlated agent task or A2A task.
    AgentTaskId,
    "atk"
);

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_id_roundtrip_and_serde() {
        let id = AccountId::new_v7();
        let rendered = id.to_string();
        assert!(rendered.starts_with("acc_"));
        let parsed: AccountId = rendered.parse().unwrap();
        assert_eq!(parsed, id);
        assert_eq!(AccountId::from_uuid(id.as_uuid()), id);

        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{rendered}\""));
        let from_json: AccountId = serde_json::from_str(&json).unwrap();
        assert_eq!(from_json, id);
    }

    #[test]
    fn rejects_wrong_prefix_and_invalid_uuid() {
        let msg = MessageId::new_v7().to_string();
        let err = msg.parse::<AccountId>().unwrap_err();
        assert_eq!(
            err,
            IdParseError::InvalidPrefix {
                expected: "acc",
                actual: "msg".to_owned(),
            }
        );

        let missing = "no-separator".parse::<DraftId>().unwrap_err();
        assert_eq!(missing, IdParseError::MissingSeparator { expected: "dft" });

        let bad_uuid = "tok_not-a-uuid".parse::<PrincipalId>().unwrap_err();
        assert!(matches!(
            bad_uuid,
            IdParseError::InvalidUuid {
                expected: "tok",
                ..
            }
        ));
    }

    #[test]
    fn all_31_prefixes_are_distinct_and_parseable() {
        let samples = vec![
            AccountId::new_v7().to_string(),
            BindingId::new_v7().to_string(),
            ProfileId::new_v7().to_string(),
            MtaId::new_v7().to_string(),
            ContainerId::new_v7().to_string(),
            LabelId::new_v7().to_string(),
            ThreadId::new_v7().to_string(),
            MessageId::new_v7().to_string(),
            DraftId::new_v7().to_string(),
            AttachmentId::new_v7().to_string(),
            TransferId::new_v7().to_string(),
            CalendarId::new_v7().to_string(),
            EventId::new_v7().to_string(),
            InvitationId::new_v7().to_string(),
            AddressBookId::new_v7().to_string(),
            ContactId::new_v7().to_string(),
            LearnedContactId::new_v7().to_string(),
            FileSpaceId::new_v7().to_string(),
            FileNodeId::new_v7().to_string(),
            RuleId::new_v7().to_string(),
            PrincipalId::new_v7().to_string(),
            ApprovalId::new_v7().to_string(),
            WebhookId::new_v7().to_string(),
            EventSeqId::new_v7().to_string(),
            AuditId::new_v7().to_string(),
            AgentMailboxId::new_v7().to_string(),
            AgentChannelId::new_v7().to_string(),
            AgentThreadId::new_v7().to_string(),
            AgentMessageId::new_v7().to_string(),
            AgentDeliveryId::new_v7().to_string(),
            AgentTaskId::new_v7().to_string(),
        ];

        assert_eq!(samples.len(), 31);
        let prefixes: std::collections::BTreeSet<&str> = samples
            .iter()
            .map(|s| s.split_once('_').unwrap().0)
            .collect();
        assert_eq!(prefixes.len(), 31);
    }
}
