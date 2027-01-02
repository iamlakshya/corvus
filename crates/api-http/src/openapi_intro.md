Read, organize, search, and send mail from your own copy of it.

**Authentication.** Send `Authorization: Bearer cvk_...` with every request. A token can be limited
to some accounts, folders, and actions. `GET /v1/capabilities` lists what yours may do.

**Errors.** Failed requests return `application/problem+json`. Branch on `error_code`, which stays
the same between releases. `retryable` says whether trying again can help, and `429` responses carry
`Retry-After`.

**Paging.** Lists return `next_cursor` while there is more. Pass it back as `cursor`.

**Undo.** Changes to messages return an `audit_id`. Undo one with `POST /v1/audit/{id}/undo`, or
several with `POST /v1/audit/undo`, for 7 days.

**Sending.** Add an `Idempotency-Key` header to every send, so that a retry cannot send twice.

**Live updates.** Read `GET /v1/events/cursor`, load your data, then follow `GET /v1/events/stream`
from that position.
