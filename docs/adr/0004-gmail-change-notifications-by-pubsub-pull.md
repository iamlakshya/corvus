# Gmail Change Notifications by Pub/Sub Pull

- **Status:** Accepted. Pull is not implemented yet. HTTP push is deferred.
- **Date:** 2027-01-01

## Context

Gmail does not call webhooks directly. `users.watch` publishes to a Google Cloud Pub/Sub topic, and Pub/Sub delivers each notification either by pull (the subscriber connects to Google) or by HTTP push (Google calls a public HTTPS URL). A notification carries only the email address and a history ID, so Corvus still fetches the change with `history.list`.

Until now `corvusd` asked Gmail for changes every 2 seconds per account, and a received notification changed nothing. Corvus also often runs on a private network that Google cannot reach.

## Decision

- **Pull is how Corvus will receive notifications.** The worker will hold an outgoing connection to a Pub/Sub subscription, record a wakeup for the account (`SyncSupervisor::notify_wakeup`), and renew `users.watch` daily, because Google ends a watch after 7 days.
- **A scheduled sync stays as the safety net**, because Google may delay or drop notifications. It runs every `CORVUS_MAIL_SYNC_INTERVAL_SECS` (30 seconds today). Once pull works, 15 minutes is enough for accounts that receive notifications.
- **HTTP push is deferred**, not removed. `POST /v1/accounts/{acc}/gmail/pubsub` accepts a push envelope and wakes the sync, but only with a Corvus bearer token.

## Considered Options

- **Polling only:** Needs no Google Cloud setup, but new mail waits for the next poll, and a short interval wastes requests and database writes.
- **HTTP push:** Needs no Google credential on the server, but needs a public HTTPS endpoint on the host that stores the mail.
- **Pull (chosen):** As fast as push, with nothing exposed to the internet. Needs a Google credential that can read the one subscription.

## Consequences

- Pull needs a topic and a subscription in the Google Cloud project that owns the OAuth client, and billing enabled on that project.
- Before HTTP push can be supported, Corvus must verify the signed token that Google sends with each call, and `users.watch` must renew itself.
- Any component can request a sync by recording a wakeup. Workers look for wakeups every `CORVUS_WORKER_INTERVAL_MS`, including those recorded by another process through PostgreSQL.
