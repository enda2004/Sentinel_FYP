//! Persons and the devices enrolled to them, their presence history, and a
//! ground-truth log for evaluating presence detection.

use anyhow::Result;
use chrono::{DateTime, Utc};
use postgres::Row;
use serde::{Deserialize, Serialize};

use crate::devices::address_count;
use crate::{pg_text, Store};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonRow {
    pub id: i64,
    pub name: String,
    pub notify: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub devices: Vec<PersonDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonDevice {
    pub device_key: String,
    pub weight: f64,
    pub label: Option<String>,
    pub summary: Option<String>,
    pub radio: String,
    pub last_seen: DateTime<Utc>,
    /// The address this device was **most recently** seen using. For a
    /// signature-keyed device it rotates, so it is never *the* address - see
    /// `mac_kind` and `address_count` for whether it can be relied on.
    pub address: Option<String>,
    pub mac_kind: String,
    /// How many distinct addresses have been seen under this device's
    /// fingerprint, so a person can see how much is linked to them.
    pub address_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceEventRow {
    pub id: i64,
    pub person_id: i64,
    pub person_name: String,
    pub state: String,
    pub score: f64,
    pub ts: DateTime<Utc>,
}

/// A name is how a person is picked out, so a blank one is refused here rather
/// than at each caller.
fn clean_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    anyhow::ensure!(!trimmed.is_empty(), "a person's name cannot be blank");
    Ok(pg_text(trimmed).into_owned())
}

impl Store {
    pub fn create_person(&self, name: &str, notify: bool) -> Result<i64> {
        let name = clean_name(name)?;
        self.db(|c| {
            Ok(c.query_one(
                "INSERT INTO persons (name, notify, created_at) VALUES ($1, $2, $3) RETURNING id",
                &[&name, &notify, &Utc::now()],
            )?
            .get(0))
        })
    }

    /// `false` when no such person existed, so the caller can tell "deleted"
    /// from "there was nothing to delete".
    pub fn delete_person(&self, id: i64) -> Result<bool> {
        self.db(|c| Ok(c.execute("DELETE FROM persons WHERE id = $1", &[&id])? > 0))
    }

    /// `false` when no such person existed. See `clean_name` for why a blank
    /// name is refused.
    pub fn rename_person(&self, id: i64, name: &str, notify: bool) -> Result<bool> {
        let name = clean_name(name)?;
        self.db(|c| {
            Ok(c.execute(
                "UPDATE persons SET name = $2, notify = $3 WHERE id = $1",
                &[&id, &name, &notify],
            )? > 0)
        })
    }

    pub fn list_persons(&self) -> Result<Vec<PersonRow>> {
        let address_count = address_count();
        let links_sql = format!(
            "SELECT pd.person_id, pd.device_key, pd.weight, d.label, d.summary, d.radio,
                    d.last_seen, d.address, d.mac_kind, {address_count}
             FROM person_devices pd JOIN devices d ON d.key = pd.device_key"
        );
        self.db(|c| {
            let mut persons: Vec<PersonRow> = c
                .query("SELECT id, name, notify, created_at FROM persons ORDER BY name", &[])?
                .iter()
                .map(|r| PersonRow {
                    id: r.get(0),
                    name: r.get(1),
                    notify: r.get(2),
                    created_at: r.get(3),
                    devices: Vec::new(),
                })
                .collect();

            for r in c.query(&links_sql, &[])? {
                let pid: i64 = r.get(0);
                let dev = PersonDevice {
                    device_key: r.get(1),
                    weight: r.get(2),
                    label: r.get(3),
                    summary: r.get(4),
                    radio: r.get(5),
                    last_seen: r.get(6),
                    address: r.get(7),
                    mac_kind: r.get(8),
                    address_count: r.get(9),
                };
                if let Some(p) = persons.iter_mut().find(|p| p.id == pid) {
                    p.devices.push(dev);
                }
            }
            Ok(persons)
        })
    }

    pub fn link_device(&self, person_id: i64, device_key: &str, weight: f64) -> Result<()> {
        self.db(|c| {
            c.execute(
                "INSERT INTO person_devices (person_id, device_key, weight, added_at)
                 VALUES ($1,$2,$3,$4)
                 ON CONFLICT (person_id, device_key) DO UPDATE SET weight = excluded.weight",
                &[&person_id, &device_key, &weight, &Utc::now()],
            )?;
            Ok(())
        })
    }

    /// `false` when that person had no such device linked.
    pub fn unlink_device(&self, person_id: i64, device_key: &str) -> Result<bool> {
        self.db(|c| {
            Ok(c.execute(
                "DELETE FROM person_devices WHERE person_id = $1 AND device_key = $2",
                &[&person_id, &device_key],
            )? > 0)
        })
    }

    // ---------------------------------------------------------------- presence

    pub fn record_presence(
        &self,
        person_id: i64,
        state: &str,
        score: f64,
        ts: DateTime<Utc>,
    ) -> Result<()> {
        self.db(|c| {
            c.execute(
                "INSERT INTO presence_events (person_id, state, score, ts) VALUES ($1,$2,$3,$4)",
                &[&person_id, &state, &score, &ts],
            )?;
            Ok(())
        })
    }

    pub fn presence_history(
        &self,
        since: DateTime<Utc>,
        person_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<PresenceEventRow>> {
        let mut sql = String::from(
            "SELECT e.id, e.person_id, p.name, e.state, e.score, e.ts
             FROM presence_events e JOIN persons p ON p.id = e.person_id
             WHERE e.ts >= $1",
        );
        if person_id.is_some() {
            sql.push_str(" AND e.person_id = $3");
        }
        sql.push_str(" ORDER BY e.ts DESC LIMIT $2");
        let map = |r: &Row| PresenceEventRow {
            id: r.get(0),
            person_id: r.get(1),
            person_name: r.get(2),
            state: r.get(3),
            score: r.get(4),
            ts: r.get(5),
        };
        self.db(|c| {
            let rows = match &person_id {
                Some(pid) => c.query(&sql, &[&since, &limit, pid])?,
                None => c.query(&sql, &[&since, &limit])?,
            };
            Ok(rows.iter().map(map).collect())
        })
    }

    // ------------------------------------------------------------ ground truth

    pub fn add_ground_truth(
        &self,
        person_id: i64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        present: bool,
        note: Option<&str>,
    ) -> Result<i64> {
        let note = note.map(|n| pg_text(n).into_owned());
        self.db(|c| {
            Ok(c.query_one(
                "INSERT INTO ground_truth (person_id, ts_start, ts_end, present, note)
                 VALUES ($1,$2,$3,$4,$5) RETURNING id",
                &[&person_id, &start, &end, &present, &note],
            )?
            .get(0))
        })
    }

    pub fn ground_truth(
        &self,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Vec<(i64, String, DateTime<Utc>, DateTime<Utc>, bool)>> {
        self.db(|c| {
            Ok(c.query(
                "SELECT g.person_id, p.name, g.ts_start, g.ts_end, g.present
                 FROM ground_truth g JOIN persons p ON p.id = g.person_id
                 WHERE g.ts_end >= $1 AND g.ts_start <= $2
                 ORDER BY g.ts_start",
                &[&since, &until],
            )?
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
            .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::fixtures::{store, upsert};
    use chrono::{Duration, Utc};
    use sentinel_core::fingerprint::{DeviceKey, Radio};

    #[test]
    fn person_enrolment_round_trip() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Ble, 0xabcd);
        s.record_sighting(&upsert(key.clone(), Utc::now(), -50)).unwrap();
        let pid = s.create_person("Sam", true).unwrap();
        s.link_device(pid, &key.as_string(), 1.0).unwrap();

        let persons = s.list_persons().unwrap();
        assert_eq!(persons.len(), 1);
        assert_eq!(persons[0].devices.len(), 1);

        // Enrolled devices disappear from the unclaimed list.
        let unclaimed = s.list_unclaimed(Utc::now() - Duration::hours(1), 50).unwrap();
        assert!(unclaimed.is_empty());

        s.unlink_device(pid, &key.as_string()).unwrap();
        assert_eq!(s.list_persons().unwrap()[0].devices.len(), 0);
    }

    /// An enrolled device carries its address and its rotation count, so a
    /// person can see what is linked to them.
    #[test]
    fn an_enrolled_device_reports_its_address_and_rotation_count() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let t0 = Utc::now();
        for (i, addr) in ["b2:00:00:00:00:01", "b2:00:00:00:00:02", "b2:00:00:00:00:03"]
            .iter()
            .enumerate()
        {
            let mut up = upsert(key.clone(), t0 + Duration::minutes(i as i64), -50);
            up.address = addr.to_string();
            s.record_sighting(&up).unwrap();
        }
        let pid = s.create_person("Sam", true).unwrap();
        s.link_device(pid, &key.as_string(), 0.5).unwrap();

        let d = &s.list_persons().unwrap()[0].devices[0];
        assert_eq!(
            d.address.as_deref(),
            Some("b2:00:00:00:00:03"),
            "the most recent address, not the first"
        );
        assert_eq!(d.mac_kind, "random_wifi");
        assert_eq!(d.address_count, 3, "every address seen under the fingerprint");
        assert_eq!(d.weight, 0.5);
    }

    /// Deleting, unlinking, erasing and acknowledging must distinguish "I did
    /// it" from "there was nothing to do". An `UPDATE` or `DELETE` matching zero
    /// rows is not an error, so a caller that is not told would confirm, for
    /// example, an Art. 17 erasure that matched nobody.
    #[test]
    fn mutating_calls_report_whether_they_actually_did_anything() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        s.record_sighting(&upsert(key.clone(), Utc::now(), -50)).unwrap();
        let dana = s.create_person("Dana", false).unwrap();
        s.link_device(dana, &key.as_string(), 1.0).unwrap();
        let alert = s
            .insert_alert(Utc::now(), "unknown_device", None, Some(-50), "test")
            .unwrap();

        // Nothing there: false, every time.
        assert!(!s.ack_alert(999_999).unwrap(), "acked an alert that does not exist");
        assert!(!s.delete_person(999_999).unwrap(), "deleted a person that does not exist");
        assert!(s.erase_person(999_999).unwrap().is_none(), "erased a person that does not exist");
        assert!(
            !s.unlink_device(dana, "never:linked:0").unwrap(),
            "unlinked a device that was never linked"
        );
        assert!(
            !s.unlink_device(999_999, &key.as_string()).unwrap(),
            "unlinked from a person that does not exist"
        );

        // Something there: true, and it really happened.
        assert!(s.ack_alert(alert).unwrap());
        assert!(s.list_alerts(Utc::now() - Duration::hours(1), 10).unwrap()[0].acked);

        assert!(s.unlink_device(dana, &key.as_string()).unwrap());
        assert!(s.list_persons().unwrap()[0].devices.is_empty());
        assert!(
            !s.unlink_device(dana, &key.as_string()).unwrap(),
            "unlinking twice does not do it twice"
        );

        assert!(s.delete_person(dana).unwrap());
        assert!(s.list_persons().unwrap().is_empty());
        assert!(!s.delete_person(dana).unwrap(), "deleting twice does not do it twice");

        // And erasure of a person who exists still reports true.
        let erik = s.create_person("Erik", false).unwrap();
        assert!(s.erase_person(erik).unwrap().is_some());
        assert!(s.erase_person(erik).unwrap().is_none());
    }
}
