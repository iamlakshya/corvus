//! Unified error type for `crates/contacts-engine`.

use core_model::CorvusError;
use engine::DriverError;
use thiserror::Error;

/// Canonical error returned by `contacts-engine` codecs, patchers, importers, and helpers.
#[derive(Debug, Error)]
pub enum ContactsError {
    #[error("invalid vCard input: {detail}")]
    InvalidVcard { detail: String },

    #[error("vCard stream exceeded safety limit ({kind}): {actual} > {limit}")]
    LimitExceeded {
        kind: &'static str,
        limit: usize,
        actual: usize,
    },

    #[error("contact photo processing failed: {detail}")]
    PhotoProcessing { detail: String },

    #[error("contact conflict: {detail}")]
    Conflict { detail: String },

    #[error("invalid contacts input: {detail}")]
    InvalidInput { detail: String },

    #[error("contacts driver error: {0}")]
    Driver(#[from] DriverError),

    #[error("domain error: {0}")]
    Corvus(#[from] CorvusError),
}

impl From<ContactsError> for CorvusError {
    fn from(err: ContactsError) -> Self {
        match err {
            ContactsError::InvalidVcard { detail } | ContactsError::InvalidInput { detail } => {
                Self::Validation {
                    code: "contacts.invalid_input".to_owned(),
                    detail,
                }
            }
            ContactsError::LimitExceeded {
                kind,
                limit,
                actual,
            } => Self::Validation {
                code: "contacts.limit_exceeded".to_owned(),
                detail: format!("{kind} exceeded limit ({actual} > {limit})"),
            },
            ContactsError::PhotoProcessing { detail } => Self::Validation {
                code: "contacts.invalid_photo".to_owned(),
                detail,
            },
            ContactsError::Conflict { detail } => Self::Conflict {
                code: "contacts.conflict".to_owned(),
                detail,
            },
            ContactsError::Driver(d) => d.into(),
            ContactsError::Corvus(c) => c,
        }
    }
}

impl From<ContactsError> for DriverError {
    fn from(err: ContactsError) -> Self {
        match err {
            ContactsError::Driver(d) => d,
            ContactsError::Conflict { detail } => Self::Conflict { detail },
            other => Self::InvalidInput {
                detail: other.to_string(),
            },
        }
    }
}
