# Build a Mail App on Corvus

Corvus keeps a synced copy of your mail and serves it over HTTP. This guide goes through a mail app screen by screen and names the endpoints each screen needs.

Every field is described in the [OpenAPI 3.1 schema](../openapi/openapi.v1.json). A running Corvus also serves it at `/openapi.json`, with a browsable version at `/docs`. Errors, paging, and webhooks are covered in the [HTTP API reference](api.md).

**Contents:** [Token](#1-get-a-token) · [Start-up](#2-start-up) · [Sidebar](#3-sidebar) · [Inbox](#4-inbox-and-lists) · [Conversation](#5-conversation) · [Actions](#6-actions-and-undo) · [Search](#7-search) · [Compose](#8-compose-and-send) · [Snooze and reminders](#9-snooze-reminders-and-blocking) · [Live updates](#10-live-updates) · [Sync state](#11-sync-state-and-expired-logins) · [Errors](#12-errors-worth-handling) · [Limits](#13-what-corvus-does-not-do-yet)

---

## 1. Get a token

Give the app its own token, so you can limit or revoke it without touching anything else. Creating one needs an admin token, and `admin` switched on in the [instance policy](permissions.md).

```bash
curl -sS -X POST "$CORVUS_URL/v1/principals" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "name": "mail-app",
    "actor_kind": "human",
    "policy": {"preset": "standard"},
    "send_mode": "autonomous",
    "guardrails": {"undo_send_secs": 10, "max_sends_per_hour": 100, "max_sends_per_day": 500}
  }'
```

The response contains `bearer_token`, which is shown only this once.

- Use `"preset": "read_only"` for an app that only shows mail.
- The default limits, 20 sends an hour and 100 a day, suit an agent. Raise them for a person, as above.
- `undo_send_secs` holds every message this long, so that the app can offer "Undo send".
- **Keep the token on your app's server.** Anyone who has it can read the mail, and the browser cannot keep a secret.

A login that Google granted read-only caps every token. Changes then fail with `403` and `"violated_layer": "provider_grant"`.

## 2. Start-up

Read the event position **first**, so that nothing which happens while you load is missed.

| Step | Request | Use |
| :--- | :--- | :--- |
| 1 | `GET /v1/events/cursor` | Keep `latest_seq` for step 5 |
| 2 | `GET /v1/capabilities` | `accounts[].capabilities` says which buttons to show |
| 3 | `GET /v1/accounts` | Names, addresses, and IDs of the mailboxes |
| 4 | `GET /v1/accounts/{acc}/containers` and `GET /v1/threads?role=inbox` | Sidebar and first screen |
| 5 | `GET /v1/events/stream?after_seq={latest_seq}` | Keep everything current, see [Live updates](#10-live-updates) |

The examples below use these variables:

```bash
export CORVUS_URL="http://127.0.0.1:8080"
export CORVUS_TOKEN="cvk_..."
export ACCOUNT_ID="acc_..."
api() { curl -sS -H "Authorization: Bearer $CORVUS_TOKEN" -H "Content-Type: application/json" "$@"; }
```

## 3. Sidebar

| Request | Needs | Purpose |
| :--- | :--- | :--- |
| `GET /v1/accounts/{acc}/containers` | `mail:read` | Folders and provider labels, with message and unread counts |
| `POST /v1/accounts/{acc}/containers` | `mail:containers:write` | Create one |
| `PATCH /v1/accounts/{acc}/containers/{id}` | `mail:containers:write` | Rename, recolor, hide, or set its role |
| `DELETE /v1/accounts/{acc}/containers/{id}` | `mail:containers:write` | Delete it. Its messages stay |
| `GET /v1/saved-searches` | `mail:read` | Smart folders, see [Search](#7-search) |

- `role` tells you what a folder is for (`inbox`, `sent`, `trash`, `junk`, ...). Names differ by provider and language, so never match on them.
- **Gmail labels are containers.** One message can be in several.
- `/v1/accounts/{acc}/labels` holds labels that exist only in Corvus. Gmail never sees them.
- Counts cover the mail stored in Corvus, so they grow while an import runs.

## 4. Inbox and lists

| Request | Purpose |
| :--- | :--- |
| `GET /v1/threads?role=inbox` | One inbox for every account |
| `GET /v1/threads?account_ids=acc_1,acc_2&unread_only=true` | Some accounts, unread only |
| `GET /v1/accounts/{acc}/threads?container_id=mbx_...` | Conversations in one folder |
| `GET /v1/accounts/{acc}/messages?starred_only=true` | Single messages. Also takes `unread_only`, `received_after`, `received_before`, `thread_id`, and `container_id` |

All need `mail:read`, list the newest first, and return up to 200 items per page (`limit`, default 50).

```bash
api "$CORVUS_URL/v1/threads?role=inbox&limit=20"
```

```json
{
  "items": [
    {
      "id": "thd_...", "account_id": "acc_...",
      "subject": "Q4 API rollout timeline",
      "snippet": "Awesome, I reserved the 10:00 UTC canary slot...",
      "participants": [{"name": "Maya Chen", "address": "maya@acme.dev"}],
      "keywords": ["$seen", "$answered"],
      "message_count": 3, "unread_count": 1, "has_attachments": false,
      "last_message_at": "2027-01-02T12:57:59Z"
    }
  ],
  "next_cursor": "eyJr..."
}
```

- Load the next page by adding `&cursor=` and the `next_cursor` you got. Stop when there is none.
- A page can hold fewer items than `limit` and still have a `next_cursor`, because hidden mail is filtered out afterwards.
- A conversation is starred if `keywords` contains `$flagged`, and unread if `unread_count` is above zero.

## 5. Conversation

| Request | Purpose |
| :--- | :--- |
| `GET /v1/accounts/{acc}/threads/{id}/messages` | Every message with its full body, oldest first |
| `GET /v1/accounts/{acc}/messages/{id}/content` | The body of one message |
| `GET /v1/accounts/{acc}/attachments/{id}` | Download a file |
| `GET /v1/accounts/{acc}/messages/{id}/source` | The original message with all headers, fetched from the provider |
| `GET /v1/accounts/{acc}/threads/{id}/context` | The conversation without quoted text, for agents and summaries |

All need `mail:read`.

```bash
api "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/threads/$THREAD_ID/messages"
```

Each item has a `message` (people, subject, dates, `keywords`) and a `content`:

| Field of `content` | Meaning |
| :--- | :--- |
| `html` | Cleaned HTML. Absent for plain-text mail |
| `text` | Plain text, always present |
| `attachments` | Files. Those with `"inline": true` are images shown in the text |
| `sender_check` | `passed`, `suspicious`, `failed`, or `unknown`. Warn the reader about `failed` |
| `unsubscribe` | How to leave the mailing list |
| `verification_code` | A one-time login code found in the message |

### Show HTML safely

- Put it in an `<iframe sandbox>`. Corvus removes scripts and CSS that could cover your page, and the sandbox protects you if something gets through.
- Block remote images with a Content Security Policy until the reader allows them. Loading one tells the sender that the message was opened.
- Replace each `cid:` image URL with the attachment that has the same `content_id`.

### Unsubscribe

Corvus only reports what the sender offers. Try these in order:

1. `one_click_url`: send a `POST` with the body `List-Unsubscribe=One-Click` from your server.
2. `url`: open it in the browser.
3. `mailto`: send a message to that address.

## 6. Actions and undo

| Action | One message: `POST /v1/accounts/{acc}/messages/{id}/...` | Many: `action` in `.../messages/bulk` | Needs |
| :--- | :--- | :--- | :--- |
| Read, unread | `read` with `{"read": true}` | `mark_read`, `mark_unread` | `mail:mark` |
| Star | `star` with `{"starred": true}` | `star`, `unstar` | `mail:mark` |
| Archive | `archive` | `archive` | `mail:move` |
| Trash | `trash` | `trash` | `mail:trash` |
| Spam | `spam` | `spam` | `mail:move` |
| Back to the inbox | `inbox` | `move_to_inbox` | `mail:move` |
| Move, or change Gmail labels | `containers` with `{"add": [], "remove": []}` | `modify_containers` with `add_container_ids` and `remove_container_ids` | `mail:move` |

`inbox` covers "Move to inbox", "Not spam", and "Restore from trash".

Use the bulk endpoint for whole conversations. It changes up to 200 messages, and skips those in a thread that are already as you want them:

```bash
api -X POST "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/messages/bulk" \
  -d '{"action": "archive", "thread_ids": ["'"$THREAD_ID"'"]}'
```

```json
{
  "changed": [{"audit_id": "aud_...", "undoable": true, "message": {"id": "msg_..."}}],
  "failed": []
}
```

To offer **Undo**, keep the `audit_id`s and send them back within 7 days:

```bash
api -X POST "$CORVUS_URL/v1/audit/undo" -d '{"audit_ids": ["'"$AUDIT_ID"'"]}'
```

Other actions:

| Request | Needs | Purpose |
| :--- | :--- | :--- |
| `POST /v1/accounts/{acc}/messages/mark-all-read` | `mail:mark` | Empties a folder's unread count. Repeat while `has_more` is `true` |
| `DELETE /v1/accounts/{acc}/messages/{id}/purge` | `mail:purge` | Deletes forever. **Cannot be undone**, and is off by default |

## 7. Search

```bash
curl -sS -G -H "Authorization: Bearer $CORVUS_TOKEN" "$CORVUS_URL/v1/search" \
  --data-urlencode "q=rollout from:maya" --data-urlencode "limit=20"
```

Gmail-style filters work: `from:`, `to:`, `subject:`, `has:attachment`, `is:unread`, `is:starred`, `before:`, `after:`, and `newer_than:30d`. Add `account_id` to search one account, and `include_spam_trash=true` to search everywhere.

Results are ranked best first. `next_cursor` gets the next page, up to 1,000 results.

| Request | Purpose |
| :--- | :--- |
| `POST /v1/saved-searches` | Save a search: `{"name": "Invoices", "query": "invoice has:attachment"}` |
| `GET /v1/saved-searches/{id}/results` | Run it |
| `DELETE /v1/saved-searches/{id}` | Delete it |

All need `mail:read`.

## 8. Compose and send

Work on a **draft**. It survives a closed tab, holds attachments, and is kept if the send is taken back.

### Start the draft

| Situation | Request | Needs |
| :--- | :--- | :--- |
| New message | `POST /v1/accounts/{acc}/drafts` | `mail:draft:own` |
| Reply, reply to all, or forward | `POST /v1/accounts/{acc}/messages/{id}/draft` with `{"kind": "reply"}`, `"reply_all"`, or `"forward"` | `mail:draft:own` |

The second one fills in recipients, subject, and quoted text. A forward also carries the original files.

```bash
api -X POST "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/messages/$MESSAGE_ID/draft" -d '{"kind": "reply_all"}'
```

### Fill it in

| Request | Purpose |
| :--- | :--- |
| `GET /v1/contacts/suggest?q=ma` | Suggest recipients, learned from your mail. Needs `mail:read` |
| `GET /v1/accounts/{acc}/identities` | Addresses for the "From" menu. Changing them needs `admin` |
| `GET /v1/accounts/{acc}/signatures` | Signatures. Changing them needs `mail:draft:any` |
| `GET /v1/accounts/{acc}/templates` | Templates, with the `placeholders` to fill in. Changing them needs `mail:draft:any` |
| `POST /v1/accounts/{acc}/drafts/{id}/attachments?filename=...` | Attach the request body as a file, up to 15 MiB per draft |

Save with `PATCH`, sending only what changed:

```bash
api -X PATCH "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/drafts/$DRAFT_ID" \
  -d '{"expected_version": 1, "body_markdown": "Yes, 10:00 works."}'
```

- Pass the draft's last `version` as `expected_version`. If an agent or another tab changed the draft meanwhile, you get `409 draft.version_conflict` instead of overwriting their work.
- `body_markdown` goes out as plain text, exactly as written. For formatting, also send `body_html`.
- Your app adds the signature. Corvus only stores it.
- Treat `body_html` of a draft like received mail when you show it, because an agent may have written it.

### Check and send

`POST /v1/accounts/{acc}/messages/preflight` warns about an empty subject, a forgotten attachment, or a template placeholder left in the text.

```bash
api -X POST "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/drafts/$DRAFT_ID/send" \
  -H "Idempotency-Key: $(uuidgen)" -d '{"undo_send_secs": 10}'
```

Use one `Idempotency-Key` per click on "Send", and the same one when you retry that click. A retry then returns the first result instead of sending twice. For "Send later", pass `send_at` instead of `undo_send_secs`.

| `status` | What to do |
| :--- | :--- |
| `sent` | Done |
| `scheduled` | Show "Undo" or "Scheduled" until `run_at`. Keep `automation_id` |
| `approval_required` | A person must approve it under `/v1/approvals` |
| `maybe_sent` | The connection broke. Ask the user to check the Sent folder, and do not retry |

### Take it back, or see what is waiting

| Request | Needs | Purpose |
| :--- | :--- | :--- |
| `GET /v1/accounts/{acc}/scheduled-sends` | `mail:read` | Mail that is waiting, failed, or uncertain |
| `DELETE /v1/accounts/{acc}/scheduled-sends/{automation_id}` | `mail:send` | Take it back, or dismiss a failed one |

`"deleted": false` means it was too late. To send the draft again, use a new `Idempotency-Key`.

## 9. Snooze, reminders, and blocking

| Request | Purpose |
| :--- | :--- |
| `POST /v1/accounts/{acc}/threads/{id}/snooze` | Hide a conversation until `snooze_until`. It comes back early if someone answers |
| `DELETE /v1/accounts/{acc}/threads/{id}/snooze` | Bring it back now |
| `GET /v1/accounts/{acc}/snoozes` | Everything snoozed |
| `POST /v1/accounts/{acc}/messages/{id}/reminder` | Remind me at `remind_at` unless someone answers first |
| `DELETE /v1/accounts/{acc}/messages/{id}/reminder` | Cancel it |
| `GET /v1/accounts/{acc}/reminders` | Reminders still waiting |
| `GET`, `POST /v1/accounts/{acc}/blocked-senders` | New mail from these addresses goes to the trash |
| `DELETE /v1/accounts/{acc}/blocked-senders/{address}` | Unblock |

Lists need `mail:read`, and changes need `workflows:write`.

- Snoozing happens only in Corvus. Gmail still shows the conversation in its inbox.
- Blocking moves mail at the provider, so it has no effect with a read-only login.
- A due reminder arrives as the event `reply_reminder.triggered`. Show the notification yourself.

## 10. Live updates

```bash
curl -sS -N -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/v1/events/stream?after_seq=$LATEST_SEQ"
```

This is a [Server-Sent Events](https://developer.mozilla.org/docs/Web/API/Server-sent_events) stream, and needs `events:read`. After a dropped connection, reconnect with the last `id` you saw in the `Last-Event-ID` header. **Without a position, Corvus replays its whole history**, one event for every message it ever synced.

| Event | What changed | Reload |
| :--- | :--- | :--- |
| `message.received` | New mail. `data.payload` has `message_id` and `thread_id` | The thread, its list, and the counts |
| `message.updated` | Read, starred, moved, or labeled, here or at the provider | The message |
| `message.purged` | Deleted for good | Remove it |
| `message.sent`, `outbox.scheduled`, `outbox.cancelled`, `outbox.failed`, `outbox.maybe_sent` | Outgoing mail | Scheduled sends |
| `draft.created`, `draft.updated`, `draft.deleted` | A draft, perhaps by an agent | The draft |
| `thread.snoozed`, `thread.unsnoozed` | A conversation left or returned | The inbox |
| `reply_reminder.triggered` | Nobody answered in time | Notify the user |
| `approval.requested` | An agent wants to send something | The approval list |
| `audit.undone` | A change was undone | The open list |
| `account.reauthorization_required`, `account.reauthorized` | The login expired, or works again | The sync state |

[Webhooks](api.md#standard-webhooks-v1) carry the same events, but only to public HTTPS addresses. An app on your own network should use the stream.

## 11. Sync state and expired logins

```bash
api "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/sync"
```

```json
{"account_id": "acc_...", "phase": "importing", "stored_messages": 3240, "last_success_at": "2027-01-02T12:20:41Z"}
```

| `phase` | Show |
| :--- | :--- |
| `waiting` | "Starting" |
| `importing` | "Importing, 3,240 messages so far". Everything imported already works |
| `up_to_date` | Nothing |
| `failing` | A quiet warning with `last_error`. Corvus keeps trying |
| `reauthorization_required` | "Connect this account again". Mail has stopped arriving |

`POST` to the same address checks for new mail now. Needs `mail:read`.

## 12. Errors worth handling

| Status | `error_code` | Meaning |
| :--- | :--- | :--- |
| 400 | `request.invalid_cursor` | Load the list again from the first page |
| 403 | `policy.*` | The token, or the login at the provider, does not allow this. `violated_layer` says which |
| 404 | `resource.not_found` | It is gone, or the token may not see it |
| 409 | `draft.version_conflict` | Someone else edited the draft. Reload and merge |
| 409 | `scheduled_send.in_progress` | Too late to take it back |
| 409 | `account.reauthorization_required` | Ask the user to connect the account again |
| 422 | `attachment.too_large` | The draft's files exceed 15 MiB in total |
| 429 | `rate_limit.exceeded` | The mail provider wants a pause. Wait for `Retry-After` |
| 429 | `policy.guardrail_send_rate_exceeded` | The token's own sending limit is reached |

Show `request_id` in error reports. The server log has the same one.

## 13. What Corvus does not do yet

- **Drafts made in Gmail** appear as messages with the keyword `$draft`, not in the draft list. Gmail's copy of a Corvus draft has only the subject and text, without recipients or files.
- **`sender_check`, `unsubscribe`, `verification_code`, and `category`** are filled in for mail synced by Corvus 0.1.5 or later. Older mail gets them if it changes at the provider.
- **Recipient suggestions** come from mail. There is no address book to edit.
- **Not available:** filter rules, out-of-office replies, answering calendar invitations, and moving mail between accounts.
