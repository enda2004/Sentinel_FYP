//! Numbered migrations, applied at start-up.
//!
//! Each file in `migrations/` runs exactly once, inside a transaction, and is
//! recorded in `schema_migrations`. To change the schema, add the next file
//! here; never edit the SQL of one once it is committed, because a database
//! that has already run it would not run it again.

use anyhow::{Context, Result};
use postgres::Client;

/// `(version, name, sql)`, in order.
const MIGRATIONS: &[(i32, &str, &str)] =
    &[(1, "initial", include_str!("../migrations/0001_initial.sql"))];

/// Arbitrary but fixed: serialises migration between two programs that open
/// the database at the same moment, so neither sees a half-built schema.
const MIGRATION_LOCK: i64 = 7_381_925;

pub(crate) fn migrate(client: &mut Client) -> Result<()> {
    let mut tx = client.transaction()?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])?;
    // `SET LOCAL` silences the "relation already exists, skipping" NOTICE the
    // line below raises on every start after the first, which the client
    // otherwise logs as an INFO line that reads like a problem.
    tx.batch_execute(
        "SET LOCAL client_min_messages = warning;
         CREATE TABLE IF NOT EXISTS schema_migrations (
             version    INTEGER PRIMARY KEY,
             name       TEXT NOT NULL,
             applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
         )",
    )?;
    let applied: Vec<i32> = tx
        .query("SELECT version FROM schema_migrations", &[])?
        .iter()
        .map(|r| r.get(0))
        .collect();

    for (version, name, sql) in MIGRATIONS {
        if applied.contains(version) {
            continue;
        }
        tx.batch_execute(sql)
            .with_context(|| format!("migration {version:04} ({name})"))?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name) VALUES ($1, $2)",
            &[version, name],
        )?;
        tracing::info!(version, name, "applied database migration");
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::fixtures::store;
    use crate::Store;

    /// Every migration is recorded once, so the table doubles as an audit of
    /// which schema version the database is on.
    #[test]
    fn each_migration_is_recorded_exactly_once() {
        let s = store();
        let _ = Store::open(&s.inner.url, s.inner.schema.clone()).unwrap();
        let rows: Vec<(i32, i64)> = s
            .db(|c| {
                Ok(c.query(
                    "SELECT version, COUNT(*) FROM schema_migrations GROUP BY version ORDER BY version",
                    &[],
                )?
                .iter()
                .map(|r| (r.get(0), r.get(1)))
                .collect())
            })
            .unwrap();
        let expected: Vec<(i32, i64)> = super::MIGRATIONS.iter().map(|(v, _, _)| (*v, 1)).collect();
        assert_eq!(rows, expected);
    }
}
