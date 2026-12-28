//! PostgreSQL persistence.
//!
//! One connection behind a mutex, driven from blocking code. On a Raspberry Pi
//! the expected load is a few hundred rows a minute, nowhere near enough to
//! justify a pool, and a single writer keeps lock contention low.
//!
//! The API is synchronous on purpose (the `postgres` crate, not `sqlx`):
//! blocking code calls it directly, and async code goes through
//! [`Store::run`]. There are no query macros, so building needs no database;
//! the cost is that queries are not checked at compile time, which leaves
//! that to the tests.
//!
//! Split by concern: [`devices`](crate::devices) (sightings and the device
//! table), [`people`](crate::people) (persons, enrolment, presence, ground
//! truth), [`alerts`](crate::alerts), [`privacy`](crate::privacy) (retention
//! and erasure), [`stats`](crate::stats) (research queries),
//! [`labels`](crate::labels) (labelled sessions) and
//! [`schema`](crate::schema) (migrations).

mod alerts;
mod devices;
mod labels;
mod people;
mod privacy;
mod schema;
mod stats;

#[cfg(test)]
mod fixtures;

use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use postgres::{Client, NoTls};
use tracing::{info, warn};

pub use alerts::AlertRow;
pub use devices::{radio_from_str, DeviceRow, DeviceUpsert, ProbeAddress, ProbeSsid};
pub use labels::{IdentityLabel, LabelledObservation, SessionKind};
pub use people::{PersonDevice, PersonRow, PresenceEventRow};
pub use privacy::{Erasure, Pruned, ERASED_DETAIL, PRUNED_DETAIL};
pub use stats::RotationStat;

/// Where `cargo test` finds its database when `SENTINEL_TEST_DATABASE_URL` is
/// not set: the `test-db` service in `docker-compose.yml` (`--profile test`).
pub const DEFAULT_TEST_DATABASE_URL: &str =
    "postgres://sentinel:sentinel@127.0.0.1:55432/sentinel_test";

/// How long to wait before trying the database again after a failed connect.
/// Without this, every sighting during a database outage would make its own
/// connection attempt.
const RECONNECT_BACKOFF: StdDuration = StdDuration::from_secs(2);

#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

struct Inner {
    url: String,
    /// Set for a temporary store: every connection is pointed at this schema.
    schema: Option<String>,
    /// Drop `schema` when the store goes. Only the store that created it.
    owns_schema: bool,
    conn: Mutex<Conn>,
}

struct Conn {
    client: Option<Client>,
    last_failure: Option<Instant>,
}

impl Store {
    /// Connect to `url` (a `postgres://` URL) and apply any migrations not
    /// yet applied.
    pub fn connect(url: &str) -> Result<Store> {
        off_runtime(|| Self::open(url, None))
    }

    /// A fresh, empty database for one test: a uniquely named schema in the
    /// test database, dropped again when the last clone of the store goes.
    ///
    /// Tests stay independent and parallel-safe without needing a database
    /// each. The database is `SENTINEL_TEST_DATABASE_URL`, or
    /// [`DEFAULT_TEST_DATABASE_URL`].
    pub fn open_temporary() -> Result<Store> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let url = std::env::var("SENTINEL_TEST_DATABASE_URL")
            .unwrap_or_else(|_| DEFAULT_TEST_DATABASE_URL.to_string());
        let nanos = Utc::now().timestamp_subsec_nanos();
        let schema = format!(
            "t_{}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            nanos
        );
        off_runtime(|| {
            let mut admin = connect_raw(&url, None).with_context(|| {
                format!(
                    "connecting to the test database at {}. Start it with \
                     `docker compose --profile test up -d test-db`",
                    redact(&url)
                )
            })?;
            admin.batch_execute(&format!("CREATE SCHEMA {schema}"))?;
            drop(admin);
            let mut store = Self::open(&url, Some(schema))?;
            Arc::get_mut(&mut store.inner).expect("not yet shared").owns_schema = true;
            Ok(store)
        })
    }

    /// Only ever called off the runtime: a `postgres::Client` must not be
    /// created *or dropped* on a thread driving async tasks, because it owns a
    /// runtime of its own.
    fn open(url: &str, schema: Option<String>) -> Result<Store> {
        let mut client = connect_raw(url, schema.as_deref())
            .with_context(|| format!("connecting to {}", redact(url)))?;
        schema::migrate(&mut client).context("applying database migrations")?;
        Ok(Store {
            inner: Arc::new(Inner {
                url: url.to_string(),
                schema,
                owns_schema: false,
                conn: Mutex::new(Conn {
                    client: Some(client),
                    last_failure: None,
                }),
            }),
        })
    }

    /// Run `f` against the connection.
    ///
    /// Two things happen here that every query depends on:
    ///
    /// * **Reconnect.** If the database went away (a database restart, a crash)
    ///   the next call connects again rather than failing for the rest of the
    ///   process's life. Attempts are spaced by [`RECONNECT_BACKOFF`].
    /// * **Never block inside a Tokio runtime.** The `postgres` client drives
    ///   its own runtime and panics if called from async code, and the release
    ///   profile aborts on panic - one stray call from an async context would
    ///   abort the whole process. When there is a runtime on this thread the
    ///   work is moved to a scoped thread instead.
    fn db<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Client) -> Result<T> + Send,
        T: Send,
    {
        // A poisoned lock means a previous caller panicked mid-statement. The
        // connection is reset below if it is unusable, and giving up over it
        // would be worse than carrying on.
        let mut guard = self.inner.conn.lock().unwrap_or_else(|e| e.into_inner());
        let conn: &mut Conn = &mut guard;
        let inner: &Inner = &self.inner;
        let work = move |conn: &mut Conn| -> Result<T> {
            if conn.client.as_ref().is_none_or(|c| c.is_closed()) {
                if let Some(t) = conn.last_failure {
                    if t.elapsed() < RECONNECT_BACKOFF {
                        anyhow::bail!("database unavailable (retrying shortly)");
                    }
                }
                match connect_raw(&inner.url, inner.schema.as_deref()) {
                    Ok(c) => {
                        info!("reconnected to the database");
                        conn.client = Some(c);
                        conn.last_failure = None;
                    }
                    Err(e) => {
                        conn.client = None;
                        conn.last_failure = Some(Instant::now());
                        return Err(e.context("database unavailable"));
                    }
                }
            }
            let client = conn.client.as_mut().expect("connected above");
            let result = f(client);
            if result.is_err() && client.is_closed() {
                warn!("lost the database connection; will reconnect");
                conn.last_failure = Some(Instant::now());
            }
            result
        };
        off_runtime(move || work(conn))
    }

    /// Run a blocking database call from async code without stalling the runtime.
    pub async fn run<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Store) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let me = self.clone();
        tokio::task::spawn_blocking(move || f(&me)).await?
    }

    // ---------------------------------------------------------------- settings

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        self.db(|c| {
            Ok(c
                .query_opt("SELECT value FROM settings WHERE key = $1", &[&key])?
                .map(|r| r.get(0)))
        })
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.db(|c| {
            c.execute(
                "INSERT INTO settings (key, value) VALUES ($1, $2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                &[&key, &value],
            )?;
            Ok(())
        })
    }

    /// When this database was first set up: written on the first call and never
    /// moved. The background baseline is to be timed from it.
    pub fn install_time(&self) -> Result<DateTime<Utc>> {
        if let Some(v) = self.get_setting("installed_at")? {
            if let Ok(t) = DateTime::parse_from_rfc3339(&v) {
                return Ok(t.with_timezone(&Utc));
            }
        }
        let now = Utc::now();
        self.set_setting("installed_at", &now.to_rfc3339())?;
        Ok(now)
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let client = self
            .conn
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .client
            .take();
        let schema = self.schema.take().filter(|_| self.owns_schema);
        let url = self.url.clone();
        // The client is dropped off the runtime in every case, not only when a
        // test schema needs removing: `postgres::Client`'s drop blocks on its
        // own runtime, and the last clone of a store may well go out of scope
        // in async code.
        off_runtime(move || {
            drop(client);
            // Best effort: a schema left behind by a crashed test run is
            // harmless, and the test database lives in tmpfs, so
            // `docker compose --profile test restart test-db` clears them all.
            if let Some(schema) = schema {
                if let Ok(mut c) = connect_raw(&url, None) {
                    let _ = c.batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE"));
                }
            }
        });
    }
}

/// Run `f` on this thread, or on a scoped thread if this one is inside a Tokio
/// runtime. See [`Store::db`] for why.
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    if tokio::runtime::Handle::try_current().is_err() {
        return f();
    }
    std::thread::scope(|s| match s.spawn(f).join() {
        Ok(v) => v,
        Err(panic) => std::panic::resume_unwind(panic),
    })
}

/// Off the runtime only - see [`Store::open`].
fn connect_raw(url: &str, schema: Option<&str>) -> Result<Client> {
    let mut config: postgres::Config = url
        .parse()
        .with_context(|| format!("parsing database URL {}", redact(url)))?;
    config.connect_timeout(StdDuration::from_secs(5));
    let mut client = config.connect(NoTls)?;
    if let Some(schema) = schema {
        client.batch_execute(&format!("SET search_path TO {schema}"))?;
    }
    Ok(client)
}

/// The URL with any password replaced, for error messages and logs.
///
/// A password can be in the URL's `user:password@` part or given as a
/// parameter (`password=...`). It may hold any character, even where the URL is
/// then malformed, so whatever cannot be told apart from it is dropped too.
pub fn redact(url: &str) -> String {
    // Parameters may be quoted and hold spaces, so nothing after one is kept.
    let cut = |s: &str| match s.find("password") {
        Some(i) => format!("{}password=***", &s[..i]),
        None => s.to_string(),
    };
    let Some(scheme) = url.find("://") else {
        return cut(url);
    };
    let start = scheme + 3;
    let (Some(colon), Some(at)) = (url[start..].find(':').map(|i| start + i), url.rfind('@')) else {
        return cut(url);
    };
    if at < colon || url[..colon].contains("password=") {
        return cut(url);
    }
    if url[colon..at].contains("password=") {
        // The `@` may be inside a password parameter.
        return format!("{}:***", &url[..colon]);
    }
    format!("{}:***{}", &url[..colon], cut(&url[at..]))
}

/// PostgreSQL text cannot hold a NUL byte, and SSIDs, BLE local names and the
/// summaries built from them arrive over the air from anybody. PostgreSQL
/// rejects the whole statement, which would let a hostile network name stop a
/// device being recorded at all. Replaced with U+FFFD, the same thing a lossy
/// UTF-8 decode does with any other unrepresentable byte.
pub fn pg_text(s: &str) -> std::borrow::Cow<'_, str> {
    if s.contains('\0') {
        std::borrow::Cow::Owned(s.replace('\0', "\u{FFFD}"))
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    /// The last clone of a store going out of scope inside async code must not
    /// panic. Uses `connect`, not `open_temporary`, so that it covers an
    /// ordinary store and not one that also has a test schema to drop.
    #[test]
    fn dropping_the_last_clone_inside_a_runtime_does_not_panic() {
        let url = std::env::var("SENTINEL_TEST_DATABASE_URL")
            .unwrap_or_else(|_| DEFAULT_TEST_DATABASE_URL.to_string());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let store = Store::connect(&url).unwrap();
            let copy = store.clone();
            drop(store);
            copy.get_setting("not-a-key").unwrap();
            drop(copy);
        });
    }

    /// `install_time` anchors the baseline window, and the whole point of an
    /// anchor is that it does not drift. If a second call returned a later
    /// timestamp, it would be no anchor: a baseline timed from it would slide
    /// forward on every restart and never end.
    #[test]
    fn the_install_time_is_written_once_and_then_never_moves() {
        let s = fixtures::store();

        let first = s.install_time().unwrap();
        let stored = s
            .get_setting("installed_at")
            .unwrap()
            .expect("install_time must persist itself, not recompute");

        for _ in 0..5 {
            assert_eq!(s.install_time().unwrap(), first, "the anchor drifted");
        }
        assert_eq!(s.get_setting("installed_at").unwrap().unwrap(), stored);

        // A value already in the table wins over the clock, which is what makes
        // it survive a restart.
        let backdated = (Utc::now() - Duration::days(10)).to_rfc3339();
        s.set_setting("installed_at", &backdated).unwrap();
        let reopened = s.install_time().unwrap();
        assert!(
            reopened < Utc::now() - Duration::days(9),
            "a stored install time must be honoured, got {reopened}"
        );
    }

    /// A missing or damaged install time is treated as a fresh install: it falls
    /// back to now and is written back, so it settles after one call. The cost
    /// is that a baseline timed from it would start again.
    #[test]
    fn a_corrupt_install_time_falls_back_to_now() {
        let s = fixtures::store();

        for junk in ["", "not a timestamp", "1700000000", "2026-13-45T99:99:99Z"] {
            s.set_setting("installed_at", junk).unwrap();
            let before = Utc::now();
            // No panic and no Err: the release profile aborts on panic, so this
            // path has to degrade rather than die.
            let t = s.install_time().unwrap();
            assert!(
                t >= before - Duration::seconds(5) && t <= Utc::now() + Duration::seconds(5),
                "{junk:?} should fall back to now, got {t}"
            );
        }

        // …and the fallback is written back, so it only happens once.
        let settled = s.install_time().unwrap();
        assert_eq!(s.install_time().unwrap(), settled);
    }

    /// The `postgres` client panics if it blocks inside a runtime, and the
    /// release profile turns a panic into an abort of the whole process. This
    /// pins that a call made from async code is simply served.
    #[tokio::test]
    async fn calling_the_store_from_inside_a_runtime_does_not_panic() {
        let s = fixtures::store();
        s.set_setting("k", "v").unwrap();
        assert_eq!(s.get_setting("k").unwrap().as_deref(), Some("v"));
        // And through the intended route.
        let got = s.run(|s| s.get_setting("k")).await.unwrap();
        assert_eq!(got.as_deref(), Some("v"));
    }

    /// The password must never reach a log line or an error message.
    #[test]
    fn database_urls_are_redacted_before_they_are_shown() {
        assert_eq!(
            redact("postgres://sentinel:hunter2@localhost:5432/sentinel"),
            "postgres://sentinel:***@localhost:5432/sentinel"
        );
        assert_eq!(redact("postgres://localhost/sentinel"), "postgres://localhost/sentinel");
        assert_eq!(redact("host=localhost user=x"), "host=localhost user=x");
        assert_eq!(
            redact("host=localhost password = 'hunter 2' user=x"),
            "host=localhost password=***"
        );
        assert_eq!(
            redact("postgres://localhost/sentinel?user=x&password=hunter2"),
            "postgres://localhost/sentinel?user=x&password=***"
        );
        // However the password is written, no part of it may show.
        for url in [
            "postgres://user:se@cret@localhost:5432/sentinel",
            "postgres://user:a-password-se@localhost/sentinel",
            "postgres://user:se?password=cret@localhost/sentinel",
            "postgres://localhost:5432/sentinel?user=x&password=se@cret",
            "postgres://user@localhost:5432/sentinel?password=se@cret",
            "postgres://localhost/sentinel?password=se:x@cret",
            "postgres://user@localhost:5432/sentinel?password=secret",
            "host=localhost password=se://a:b@cret",
        ] {
            let shown = redact(url);
            for part in ["cret", "se@", "se?", "se:", "a-", "=se"] {
                assert!(!shown.contains(part), "{url} -> {shown}");
            }
        }
    }
}
