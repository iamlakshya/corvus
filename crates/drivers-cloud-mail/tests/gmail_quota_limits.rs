#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Imports a mailbox from a mock Gmail that enforces Google's published per-user quota
//! (<https://developers.google.com/workspace/gmail/api/guides/quotas>).

mod common;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use core_model::AccountId;
use drivers_cloud_mail::{GmailConfig, GmailRestDriver, GmailSyncCursor, GmailSyncMode};
use engine::{AccountDrivers, DriverCtx, DriverRegistry, MailDriver, SyncSupervisor};
use runtime_net::QuotaBucketConfig;

use common::stub_storage::MinimalInMemoryStorage;
use common::{
    MockHttpServer, MockResponse, RecordedRequest, make_http_client, make_runtime,
    make_token_broker,
};

const GOOGLE_UNITS_PER_MINUTE: u64 = 6_000;
/// The mock's minute lasts 6 seconds and the driver's refill rate is scaled to match.
const TIME_COMPRESSION: u32 = 10;
/// Raw downloads alone cost 6,300 units, so the import cannot fit in one minute's quota.
const MAILBOX_SIZE: usize = 105;

#[derive(Default)]
struct GoogleQuota {
    recent: VecDeque<(Instant, u64)>,
    total: u64,
    rejected: u32,
}

impl GoogleQuota {
    /// Charges a request and reports whether it is within the limit. Rejected requests still
    /// count, as they do at Google.
    fn charge(&mut self, units: u64) -> bool {
        let now = Instant::now();
        let minute = Duration::from_secs(60) / TIME_COMPRESSION;
        while self
            .recent
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= minute)
        {
            self.recent.pop_front();
        }
        self.recent.push_back((now, units));
        self.total += units;
        let within_limit =
            self.recent.iter().map(|(_, u)| u).sum::<u64>() <= GOOGLE_UNITS_PER_MINUTE;
        self.rejected += u32::from(!within_limit);
        within_limit
    }
}

fn google_cost(req: &RecordedRequest) -> u64 {
    match req.path.trim_start_matches("/users/me/") {
        "labels" | "profile" => 1,
        "messages" => 5,
        path if path.contains("/attachments/") => 20,
        _ if req.query.contains("format=raw") => 60,
        _ => 20,
    }
}

fn query_number(req: &RecordedRequest, name: &str) -> Option<usize> {
    url::form_urlencoded::parse(req.query.as_bytes())
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| value.parse().ok())
}

fn gmail_response(req: &RecordedRequest) -> MockResponse {
    let body = match req.path.trim_start_matches("/users/me/") {
        "labels" => serde_json::json!({
            "labels": [{ "id": "INBOX", "name": "INBOX", "type": "system" }]
        }),
        "profile" => serde_json::json!({ "emailAddress": "alice@example.com", "historyId": "500" }),
        "messages" => {
            let start = query_number(req, "pageToken").unwrap_or(0);
            let end = (start + query_number(req, "maxResults").unwrap()).min(MAILBOX_SIZE);
            let mut page = serde_json::json!({
                "messages": (start..end)
                    .map(|n| serde_json::json!({ "id": format!("m{n}"), "threadId": format!("t{n}") }))
                    .collect::<Vec<_>>()
            });
            if end < MAILBOX_SIZE {
                page["nextPageToken"] = end.to_string().into();
            }
            page
        }
        path if path.contains("/attachments/") => {
            serde_json::json!({ "size": 4, "data": URL_SAFE_NO_PAD.encode("file") })
        }
        path => {
            let id = path.trim_start_matches("messages/");
            let raw = format!(
                "From: bob@example.com\r\nTo: alice@example.com\r\nSubject: {id}\r\n\
                 Message-ID: <{id}@example.com>\r\n\r\nBody of {id}\r\n"
            );
            serde_json::json!({
                "id": id,
                "threadId": id.replace('m', "t"),
                "labelIds": ["INBOX"],
                "internalDate": "1797069600000",
                "raw": URL_SAFE_NO_PAD.encode(raw),
            })
        }
    };
    MockResponse::json(200, body)
}

#[tokio::test]
async fn full_import_stays_within_googles_published_quota() {
    let google = Arc::new(Mutex::new(GoogleQuota::default()));
    let enforced = Arc::clone(&google);
    let server = MockHttpServer::start(move |req| {
        if enforced.lock().unwrap().charge(google_cost(req)) {
            gmail_response(req)
        } else {
            MockResponse::json(
                403,
                serde_json::json!({ "error": {
                    "code": 403,
                    "message": "User rate limit exceeded",
                    "errors": [{ "reason": "userRateLimitExceeded" }]
                }}),
            )
        }
    })
    .await;

    let mut config = GmailConfig::new("acc-quota").with_base_url(server.base_url());
    config.quota_config = QuotaBucketConfig {
        refill_per_sec: config.quota_config.refill_per_sec * f64::from(TIME_COMPRESSION),
        ..config.quota_config
    };
    let storage = MinimalInMemoryStorage::new().into_bundle();
    let (_oauth, broker) = make_token_broker("gmail");
    let driver = Arc::new(
        GmailRestDriver::with_http_client(config, broker, make_http_client())
            .unwrap()
            .with_storage(storage.clone()),
    );
    let account_id = AccountId::new_v7();
    let runtime = make_runtime();
    let registry = Arc::new(DriverRegistry::new());
    registry.register_account(
        account_id,
        AccountDrivers {
            mail: Some(Arc::clone(&driver) as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );

    let outcome = SyncSupervisor::new(storage, registry, Arc::clone(&runtime), "importer")
        .sync_mail_account(account_id)
        .await
        .expect("import finishes without being throttled")
        .expect("lease acquired");

    let cursor = GmailSyncCursor::parse(outcome.final_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.mode, GmailSyncMode::Incremental);
    assert_eq!(cursor.history_id, "500");

    let ctx = DriverCtx::new(account_id, runtime);
    driver.fetch_raw_message(&ctx, "m0").await.unwrap();
    driver
        .fetch_attachment_stream(&ctx, "m0", "part-1")
        .await
        .unwrap();

    let google = google.lock().unwrap();
    assert_eq!(google.rejected, 0);
    assert!(google.total > GOOGLE_UNITS_PER_MINUTE);
    assert_eq!(
        driver.quota_units_consumed(),
        google.total,
        "the driver must charge itself what Google charges"
    );
}
