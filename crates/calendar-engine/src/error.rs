//! Canonical errors produced by `calendar-engine` parsers, expanders,
//! surgical patchers, and scheduling coordinators.

use core_model::CorvusError;
use engine::DriverError;
use thiserror::Error;

/// Domain error for iCalendar/JSCalendar parsing, recurrence expansion,
/// surgical patching, reminder evaluation, and iMIP/iTIP processing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CalendarError {
    #[error("invalid iCalendar payload: {detail}")]
    InvalidIcal { detail: String },

    #[error("invalid JSCalendar payload: {detail}")]
    InvalidJsCalendar { detail: String },

    #[error("invalid RRULE expression '{rule}': {detail}")]
    InvalidRRule { rule: String, detail: String },

    #[error("recurrence expansion exceeded safety bound: {detail}")]
    ExpansionLimitExceeded { detail: String },

    #[error("invalid GlobalObjectId: {detail}")]
    InvalidGlobalObjectId { detail: String },

    #[error("surgical patch target not found: {detail}")]
    PatchTargetNotFound { detail: String },

    #[error("calendar conflict: {detail}")]
    Conflict { detail: String },

    #[error("invalid iMIP/iTIP invitation: {detail}")]
    InvalidInvitation { detail: String },
}

/// Convenience result alias for `calendar-engine` codec and domain helpers.
pub type CalendarResult<T> = Result<T, CalendarError>;

impl From<CalendarError> for CorvusError {
    fn from(err: CalendarError) -> Self {
        match err {
            CalendarError::Conflict { detail } => Self::Conflict {
                code: "calendar.conflict".to_owned(),
                detail,
            },
            CalendarError::PatchTargetNotFound { detail } => Self::NotFound {
                resource: "calendar_event",
                id: detail,
            },
            other => Self::Validation {
                code: "calendar.invalid_payload".to_owned(),
                detail: other.to_string(),
            },
        }
    }
}

impl From<CalendarError> for DriverError {
    fn from(err: CalendarError) -> Self {
        match err {
            CalendarError::Conflict { detail } => Self::Conflict { detail },
            CalendarError::PatchTargetNotFound { detail } => Self::NotFound {
                resource: "calendar_event",
                id: detail,
            },
            other => Self::InvalidInput {
                detail: other.to_string(),
            },
        }
    }
}
