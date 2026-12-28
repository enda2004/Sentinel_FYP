//! Raised alerts, and whether each was acknowledged and delivered.

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{pg_text, Store};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRow {
    pub id: i64,
    pub ts: DateTime<Utc>,
    pub kind: String,
    pub device_key: Option<String>,
    pub rssi: Option<i32>,
    pub detail: String,
    pub acked: bool,
    pub delivered: bool,
}

impl Store {
    pub fn insert_alert(
        &self,
        ts: DateTime<Utc>,
        kind: &str,
        device_key: Option<&str>,
        rssi: Option<i8>,
        detail: &str,
    ) -> Result<i64> {
        let rssi = rssi.map(i32::from);
        // The detail may quote over-the-air text, such as a network name.
        let detail_text = pg_text(detail);
        let detail: &str = &detail_text;
        self.db(|c| {
            Ok(c.query_one(
                "INSERT INTO alerts (ts, kind, device_key, rssi, detail)
                 VALUES ($1,$2,$3,$4,$5) RETURNING id",
                &[&ts, &kind, &device_key, &rssi, &detail],
            )?
            .get(0))
        })
    }

    pub fn mark_alert_delivered(&self, id: i64) -> Result<()> {
        self.db(|c| {
            c.execute("UPDATE alerts SET delivered = TRUE WHERE id = $1", &[&id])?;
            Ok(())
        })
    }

    /// `false` when there is no alert with that id.
    pub fn ack_alert(&self, id: i64) -> Result<bool> {
        self.db(|c| Ok(c.execute("UPDATE alerts SET acked = TRUE WHERE id = $1", &[&id])? > 0))
    }

    pub fn list_alerts(&self, since: DateTime<Utc>, limit: i64) -> Result<Vec<AlertRow>> {
        self.db(|c| {
            Ok(c.query(
                "SELECT id, ts, kind, device_key, rssi, detail, acked, delivered
                 FROM alerts WHERE ts >= $1 ORDER BY ts DESC LIMIT $2",
                &[&since, &limit],
            )?
            .iter()
            .map(|r| AlertRow {
                id: r.get(0),
                ts: r.get(1),
                kind: r.get(2),
                device_key: r.get(3),
                rssi: r.get(4),
                detail: r.get(5),
                acked: r.get(6),
                delivered: r.get(7),
            })
            .collect())
        })
    }
}
