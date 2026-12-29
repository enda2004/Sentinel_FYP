//! Research queries: address rotation, coverage, and per-device timelines.
//!
//! The rotation and device counts cover every device heard, not only enrolled
//! ones, so they describe the surroundings. The evaluation is to use only
//! enrolled devices and labelled sessions.

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Store;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationStat {
    pub signature: u64,
    pub radio: String,
    pub mac_kind: String,
    pub addresses: i64,
    pub first_seen: DateTime<Utc>,
    /// When the newest address was first heard. A return to an older address
    /// does not move it.
    pub last_change: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub sightings: i64,
}

impl RotationStat {
    /// Mean interval between address changes. Only meaningful once a handful of
    /// rotations have been observed.
    ///
    /// Measured from the first address appearing to the newest one appearing.
    /// The time spent on the newest address is left out, because the change that
    /// ends it has not been seen.
    pub fn mean_rotation_secs(&self) -> Option<f64> {
        if self.addresses < 2 {
            return None;
        }
        let span = (self.last_change - self.first_seen).num_seconds() as f64;
        Some(span / (self.addresses - 1) as f64)
    }
}

impl Store {
    /// Raw material for the randomisation analysis: how many addresses each
    /// fingerprint has burned through, and over what span.
    ///
    /// This measures one device only where the fingerprint identifies one. Many
    /// devices can share a weak fingerprint, and are then counted together as if
    /// they were one that kept changing address.
    pub fn rotation_stats(&self, since: DateTime<Utc>) -> Result<Vec<RotationStat>> {
        self.db(|c| {
            Ok(c.query(
                // SUM over BIGINT is NUMERIC in PostgreSQL; cast back.
                "SELECT signature, radio, mac_kind, COUNT(*) AS addresses,
                        MIN(first_seen), MAX(first_seen), MAX(last_seen),
                        SUM(sightings)::BIGINT
                 FROM address_rotations
                 WHERE last_seen >= $1
                 GROUP BY signature, radio, mac_kind
                 HAVING COUNT(*) > 0
                 ORDER BY addresses DESC",
                &[&since],
            )?
            .iter()
            .map(|r| RotationStat {
                signature: r.get::<_, i64>(0) as u64,
                radio: r.get(1),
                mac_kind: r.get(2),
                addresses: r.get(3),
                first_seen: r.get(4),
                last_change: r.get(5),
                last_seen: r.get(6),
                sightings: r.get(7),
            })
            .collect())
        })
    }

    pub fn count_devices_by_kind(&self, since: DateTime<Utc>) -> Result<Vec<(String, String, i64)>> {
        self.db(|c| {
            Ok(c.query(
                "SELECT radio, mac_kind, COUNT(*) FROM devices
                 WHERE last_seen >= $1 GROUP BY radio, mac_kind",
                &[&since],
            )?
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect())
        })
    }

    /// Per-person device counts split by radio, for comparing what each radio
    /// contributes.
    pub fn person_radio_coverage(&self) -> Result<Vec<(String, i64, i64)>> {
        self.db(|c| {
            Ok(c.query(
                "SELECT p.name,
                        SUM(CASE WHEN d.radio = 'wifi' THEN 1 ELSE 0 END),
                        SUM(CASE WHEN d.radio = 'ble'  THEN 1 ELSE 0 END)
                 FROM persons p
                 LEFT JOIN person_devices pd ON pd.person_id = p.id
                 LEFT JOIN devices d ON d.key = pd.device_key
                 GROUP BY p.id ORDER BY p.name",
                &[],
            )?
            .iter()
            .map(|r| {
                (
                    r.get(0),
                    r.get::<_, Option<i64>>(1).unwrap_or(0),
                    r.get::<_, Option<i64>>(2).unwrap_or(0),
                )
            })
            .collect())
        })
    }

    pub fn observation_count(&self, since: DateTime<Utc>) -> Result<i64> {
        self.db(|c| {
            Ok(c
                .query_one("SELECT COUNT(*) FROM observations WHERE ts >= $1", &[&since])?
                .get(0))
        })
    }

    /// Time of the earliest stored sighting at or after `since`, if any: when
    /// the system was demonstrably running inside a window.
    pub fn first_observation_since(&self, since: DateTime<Utc>) -> Result<Option<DateTime<Utc>>> {
        self.db(|c| {
            Ok(c
                .query_one("SELECT MIN(ts) FROM observations WHERE ts >= $1", &[&since])?
                .get(0))
        })
    }

    /// Sightings of one device, oldest first.
    pub fn device_timeline(
        &self,
        key: &str,
        since: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<(DateTime<Utc>, Option<i32>)>> {
        self.db(|c| {
            let mut v: Vec<(DateTime<Utc>, Option<i32>)> = c
                .query(
                    "SELECT ts, rssi FROM observations
                     WHERE device_key = $1 AND ts >= $2 ORDER BY ts DESC LIMIT $3",
                    &[&key, &since, &limit],
                )?
                .iter()
                .map(|r| (r.get(0), r.get(1)))
                .collect();
            v.reverse();
            Ok(v)
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::fixtures::{store, upsert};
    use chrono::{Duration, Utc};
    use sentinel_core::fingerprint::{DeviceKey, Radio};

    #[test]
    fn tracks_address_rotation_per_fingerprint() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let t0 = Utc::now();
        for (i, addr) in ["b2:00:00:00:00:01", "b2:00:00:00:00:02", "b2:00:00:00:00:03"]
            .iter()
            .enumerate()
        {
            let mut up = upsert(key.clone(), t0 + Duration::minutes(15 * i as i64), -55);
            up.address = addr.to_string();
            s.record_sighting(&up).unwrap();
        }
        let stats = s.rotation_stats(t0 - Duration::hours(1)).unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].addresses, 3);
        let mean = stats[0].mean_rotation_secs().unwrap();
        assert!((mean - 900.0).abs() < 1.0, "expected ~15 min rotation, got {mean}");
    }

    /// Each address is heard for its whole 15 minutes, as a real device is, not
    /// once. The time on the newest address must not count towards the mean.
    #[test]
    fn mean_rotation_leaves_out_the_time_on_the_newest_address() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let t0 = Utc::now();
        for (i, addr) in ["b2:00:00:00:00:01", "b2:00:00:00:00:02"].iter().enumerate() {
            for minute in [0, 7, 14] {
                let ts = t0 + Duration::minutes(15 * i as i64 + minute);
                let mut up = upsert(key.clone(), ts, -55);
                up.address = addr.to_string();
                s.record_sighting(&up).unwrap();
            }
        }
        let stats = s.rotation_stats(t0 - Duration::hours(1)).unwrap();
        assert_eq!((stats[0].addresses, stats[0].sightings), (2, 6));
        let mean = stats[0].mean_rotation_secs().unwrap();
        assert!((mean - 900.0).abs() < 1.0, "expected ~15 min rotation, got {mean}");
    }
}
