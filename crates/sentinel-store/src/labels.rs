//! Labelled sessions for grading the fingerprint (`identity_labels`).
//!
//! A session says "between these times, this one known device was alone next
//! to the antenna", so the strong sightings inside it can be attributed to
//! that device. Grading fingerprints from these sessions, and timing how long
//! an unenrolled device takes to be flagged, will build on this.
//!
//! An *intruder* session is the same thing for a device that is deliberately
//! not enrolled, standing in for a stranger.
//!
//! A session holds the device name that was typed in and is not linked to a
//! person, so erasing a person does not remove it.

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::{pg_text, Store};

/// What a labelled session is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// One of your own devices.
    Device,
    /// An unenrolled device standing in for a stranger (a staged test).
    Intruder,
    /// A control period: none of the labelled devices present.
    Background,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct IdentityLabel {
    pub id: i64,
    pub device: String,
    /// A control period: none of the labelled devices present.
    pub background: bool,
    /// A staged intruder test: the device is deliberately not enrolled.
    pub intruder: bool,
    pub start: DateTime<Utc>,
    /// `None` while the session is still open.
    pub end: Option<DateTime<Utc>>,
    pub min_rssi: i32,
    pub note: Option<String>,
}

/// One stored sighting that falls inside a labelled session.
#[derive(Debug, Clone, PartialEq)]
pub struct LabelledObservation {
    pub label_id: i64,
    pub observation_id: i64,
    pub device_key: String,
    pub address: Option<String>,
    pub ts: DateTime<Utc>,
    pub rssi: i32,
}

impl Store {
    pub fn add_identity_label(
        &self,
        device: &str,
        kind: SessionKind,
        start: DateTime<Utc>,
        end: Option<DateTime<Utc>>,
        min_rssi: i32,
        note: Option<&str>,
    ) -> Result<i64> {
        let device = pg_text(device.trim()).into_owned();
        anyhow::ensure!(!device.is_empty(), "a session needs a device name");
        if let Some(end) = end {
            anyhow::ensure!(end > start, "end must be after start");
        }
        let note = note.map(|n| pg_text(n).into_owned());
        let background = kind == SessionKind::Background;
        let intruder = kind == SessionKind::Intruder;
        self.db(|c| {
            Ok(c.query_one(
                "INSERT INTO identity_labels (device, background, intruder, ts_start, ts_end, min_rssi, note)
                 VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
                &[&device, &background, &intruder, &start, &end, &min_rssi, &note],
            )?
            .get(0))
        })
    }

    /// Sessions still open, oldest first.
    pub fn open_identity_labels(&self) -> Result<Vec<IdentityLabel>> {
        self.query_labels("WHERE ts_end IS NULL")
    }

    /// Close every open session at `at`. Returns the sessions it closed. A
    /// session that would end at or before its own start is left open and
    /// reported as an error rather than silently given a zero length.
    pub fn close_identity_labels(&self, at: DateTime<Utc>) -> Result<Vec<IdentityLabel>> {
        let open = self.open_identity_labels()?;
        if let Some(bad) = open.iter().find(|l| at <= l.start) {
            anyhow::bail!(
                "session #{} ({}) started at {}, which is not before {}",
                bad.id,
                bad.device,
                bad.start,
                at
            );
        }
        self.db(|c| {
            c.execute("UPDATE identity_labels SET ts_end = $1 WHERE ts_end IS NULL", &[&at])?;
            Ok(())
        })?;
        Ok(open
            .into_iter()
            .map(|l| IdentityLabel { end: Some(at), ..l })
            .collect())
    }

    /// Sessions that started on or after `since`, oldest first.
    pub fn identity_labels(&self, since: DateTime<Utc>) -> Result<Vec<IdentityLabel>> {
        self.db(|c| {
            Ok(c.query(
                "SELECT id, device, background, ts_start, ts_end, min_rssi, note, intruder
                   FROM identity_labels WHERE ts_start >= $1 ORDER BY ts_start, id",
                &[&since],
            )?
            .iter()
            .map(label_from_row)
            .collect())
        })
    }

    /// `false` when there was no such session.
    pub fn delete_identity_label(&self, id: i64) -> Result<bool> {
        self.db(|c| Ok(c.execute("DELETE FROM identity_labels WHERE id = $1", &[&id])? > 0))
    }

    /// Every stored sighting inside a session that started on or after
    /// `since`, at least as strong as that session's `min_rssi`. An open
    /// session runs to `now`. One row per (session, sighting), so a sighting
    /// inside two overlapping sessions appears twice; the grading decides
    /// what to do with that.
    pub fn labelled_observations(
        &self,
        since: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<Vec<LabelledObservation>> {
        self.db(|c| {
            Ok(c.query(
                "SELECT l.id, o.id, o.device_key, o.address, o.ts, o.rssi
                   FROM identity_labels l
                   JOIN observations o
                     ON o.ts >= l.ts_start
                    AND o.ts < COALESCE(l.ts_end, $2)
                    AND o.rssi IS NOT NULL
                    AND o.rssi >= l.min_rssi
                  WHERE l.ts_start >= $1
                  ORDER BY o.ts, o.id, l.id",
                &[&since, &now],
            )?
            .iter()
            .map(|r| LabelledObservation {
                label_id: r.get(0),
                observation_id: r.get(1),
                device_key: r.get(2),
                address: r.get(3),
                ts: r.get(4),
                rssi: r.get(5),
            })
            .collect())
        })
    }

    fn query_labels(&self, filter: &str) -> Result<Vec<IdentityLabel>> {
        let sql = format!(
            "SELECT id, device, background, ts_start, ts_end, min_rssi, note, intruder
               FROM identity_labels {filter} ORDER BY ts_start, id"
        );
        self.db(|c| Ok(c.query(&sql, &[])?.iter().map(label_from_row).collect()))
    }
}

fn label_from_row(r: &postgres::Row) -> IdentityLabel {
    IdentityLabel {
        id: r.get(0),
        device: r.get(1),
        background: r.get(2),
        start: r.get(3),
        end: r.get(4),
        min_rssi: r.get(5),
        note: r.get(6),
        intruder: r.get(7),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{now, store, upsert};
    use chrono::Duration;
    use sentinel_core::fingerprint::{DeviceKey, Radio};

    fn sighting(s: &Store, key: DeviceKey, address: &str, ts: DateTime<Utc>, rssi: i8) {
        let mut up = upsert(key, ts, rssi);
        up.address = address.to_string();
        s.record_sighting(&up).unwrap();
    }

    /// The window is `[start, end)` and the signal floor is inclusive, so a
    /// sighting is attributed exactly when it falls inside both - and nothing
    /// outside a session, or too weak, ever is.
    #[test]
    fn only_strong_sightings_inside_a_session_are_attributed() {
        let s = store();
        let t0 = now();
        let key = DeviceKey::Signature(Radio::Wifi, 0xabc);
        let id = s
            .add_identity_label("iphone", SessionKind::Device, t0, Some(t0 + Duration::minutes(10)), -45, None)
            .unwrap();

        sighting(&s, key.clone(), "b2:00:00:00:00:01", t0 - Duration::seconds(1), -30); // before
        sighting(&s, key.clone(), "b2:00:00:00:00:02", t0, -45); // at start, at the floor
        sighting(&s, key.clone(), "b2:00:00:00:00:03", t0 + Duration::minutes(5), -46); // too weak
        sighting(&s, key.clone(), "b2:00:00:00:00:04", t0 + Duration::minutes(9), -40); // inside
        sighting(&s, key.clone(), "b2:00:00:00:00:05", t0 + Duration::minutes(10), -30); // at end

        let rows = s.labelled_observations(t0 - Duration::hours(1), t0 + Duration::hours(1)).unwrap();
        let addrs: Vec<_> = rows.iter().map(|r| r.address.clone().unwrap()).collect();
        assert_eq!(addrs, ["b2:00:00:00:00:02", "b2:00:00:00:00:04"]);
        assert!(rows.iter().all(|r| r.label_id == id && r.device_key == key.as_string()));
    }

    /// Opening a session and then closing it: it runs to `now` while open, and
    /// closing ends it there.
    #[test]
    fn an_open_session_runs_to_now_until_it_is_closed() {
        let s = store();
        let t0 = now();
        let key = DeviceKey::Signature(Radio::Ble, 0xdef);
        s.add_identity_label("watch", SessionKind::Device, t0, None, -50, Some("on the desk")).unwrap();
        sighting(&s, key, "40:00:00:00:00:01", t0 + Duration::minutes(3), -40);

        assert_eq!(s.open_identity_labels().unwrap().len(), 1);
        let while_open = s.labelled_observations(t0, t0 + Duration::minutes(5)).unwrap();
        assert_eq!(while_open.len(), 1, "an open session reaches up to now");
        let before_it = s.labelled_observations(t0, t0 + Duration::minutes(2)).unwrap();
        assert!(before_it.is_empty(), "and not past it");

        let closed = s.close_identity_labels(t0 + Duration::minutes(10)).unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].end, Some(t0 + Duration::minutes(10)));
        assert!(s.open_identity_labels().unwrap().is_empty());
        let listed = s.identity_labels(t0 - Duration::days(1)).unwrap();
        assert_eq!(listed[0].note.as_deref(), Some("on the desk"));
        assert_eq!(listed[0].end, Some(t0 + Duration::minutes(10)));
    }

    #[test]
    fn a_session_cannot_end_before_it_starts_or_be_unnamed() {
        let s = store();
        let t0 = now();
        assert!(s.add_identity_label("x", SessionKind::Device, t0, Some(t0), -45, None).is_err());
        assert!(s.add_identity_label("   ", SessionKind::Device, t0, None, -45, None).is_err());
        s.add_identity_label("x", SessionKind::Device, t0, None, -45, None).unwrap();
        assert!(s.close_identity_labels(t0).is_err(), "a zero-length session is refused");
        assert_eq!(s.open_identity_labels().unwrap().len(), 1, "and leaves it open");
        assert!(s.delete_identity_label(9_999_999).is_ok_and(|gone| !gone));
    }

    /// The kind round-trips into the two columns, and a session cannot be both
    /// a staged intruder and a control period (the table refuses it).
    #[test]
    fn intruder_and_background_sessions_are_stored_as_such() {
        let s = store();
        let t0 = now();
        let end = Some(t0 + Duration::minutes(10));
        s.add_identity_label("spare phone", SessionKind::Intruder, t0, end, -45, None).unwrap();
        s.add_identity_label("background", SessionKind::Background, t0 + Duration::hours(1), None, -45, None)
            .unwrap();
        let listed = s.identity_labels(t0 - Duration::days(1)).unwrap();
        assert_eq!(
            listed.iter().map(|l| (l.intruder, l.background)).collect::<Vec<_>>(),
            [(true, false), (false, true)]
        );
        let both = s.db(|c| {
            Ok(c.execute(
                "INSERT INTO identity_labels (device, background, intruder, ts_start, min_rssi)
                 VALUES ('x', TRUE, TRUE, now(), -45)",
                &[],
            ))
        });
        assert!(both.unwrap().is_err(), "intruder AND background must be refused");
    }
}
