//! Retention (GDPR Art. 5(1)(e)).

use anyhow::Result;
use chrono::{Duration, Utc};
use sentinel_core::fingerprint::{Evidence, WifiFrame};

use crate::Store;

/// What `prune` deleted. Devices last heard before the sightings' window go too,
/// unless they are enrolled; they are not counted here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pruned {
    pub observations: usize,
    pub presence_events: usize,
    pub probe_ssids: usize,
    pub address_rotations: usize,
    pub alerts: usize,
    /// Devices and alerts that stay, but no longer name a network.
    pub names_cleared: usize,
}

impl Pruned {
    pub fn total(&self) -> usize {
        self.observations
            + self.presence_events
            + self.probe_ssids
            + self.address_rotations
            + self.alerts
            + self.names_cleared
    }
}

/// What a Wi-Fi alert's detail reads once network names are past their window.
pub const PRUNED_DETAIL: &str = "(deleted: may name a network)";

/// Stored evidence and its summary with any probed-for network names removed,
/// or `None` if it holds none.
fn without_network_names(evidence: &str) -> Option<(String, String)> {
    let Ok(Evidence::Wifi(mut w)) = serde_json::from_str(evidence) else {
        return None;
    };
    if w.frame != WifiFrame::ProbeRequest || (w.ssid.is_none() && w.directed_ssids.is_empty()) {
        return None;
    }
    w.ssid = None;
    w.directed_ssids.clear();
    let e = Evidence::Wifi(w);
    Some((serde_json::to_string(&e).ok()?, e.describe()))
}

impl Store {
    /// Delete data past its retention window. GDPR Art. 5(1)(e).
    ///
    /// `probe_ssids_days` is deliberately shorter than `observations_days`
    /// (7 vs 30 by default). A preferred-network list names places a person has
    /// been and survives MAC randomisation intact, so it is a great deal more
    /// identifying than an RSSI reading - proportionality says it should not be
    /// kept as long. The same window applies wherever else a name is held: a
    /// device not heard since keeps its row without the names, and a Wi-Fi alert
    /// keeps everything but its text, which may quote one.
    ///
    /// Address history (`address_rotations`) holds raw addresses with times, so
    /// it goes on the sightings' window; alerts, acknowledged or not, on the
    /// presence history's. A window shorter than a day is taken as one day.
    ///
    /// An enrolled device's record and the ground-truth log have no window: they
    /// are kept until somebody deletes them.
    pub fn prune(
        &self,
        observations_days: i64,
        events_days: i64,
        probe_ssids_days: i64,
    ) -> Result<Pruned> {
        let obs_cutoff = Utc::now() - Duration::days(observations_days.max(1));
        let ev_cutoff = Utc::now() - Duration::days(events_days.max(1));
        let ssid_cutoff = Utc::now() - Duration::days(probe_ssids_days.max(1));
        self.db(|c| {
            let obs = c.execute("DELETE FROM observations WHERE ts < $1", &[&obs_cutoff])?;
            let ssids = c.execute("DELETE FROM probe_ssids WHERE last_seen < $1", &[&ssid_cutoff])?;
            let rotations =
                c.execute("DELETE FROM address_rotations WHERE last_seen < $1", &[&obs_cutoff])?;
            let ev = c.execute("DELETE FROM presence_events WHERE ts < $1", &[&ev_cutoff])?;
            let alerts = c.execute("DELETE FROM alerts WHERE ts < $1", &[&ev_cutoff])?;
            // Devices with nothing left to point at.
            c.execute(
                "DELETE FROM devices
                 WHERE last_seen < $1
                   AND key NOT IN (SELECT device_key FROM person_devices)",
                &[&obs_cutoff],
            )?;
            // Network names held outside `probe_ssids`. The device's evidence is
            // its latest, so its names were last heard when it was.
            let mut names = c.execute(
                "UPDATE alerts SET detail = $2
                 WHERE ts < $1 AND device_key LIKE 'wifi:%' AND detail <> $2",
                &[&ssid_cutoff, &PRUNED_DETAIL],
            )?;
            for row in c.query(
                "SELECT key, evidence FROM devices
                 WHERE radio = 'wifi' AND evidence IS NOT NULL AND last_seen < $1",
                &[&ssid_cutoff],
            )? {
                let (key, evidence): (String, String) = (row.get(0), row.get(1));
                if let Some((evidence, summary)) = without_network_names(&evidence) {
                    names += c.execute(
                        "UPDATE devices SET evidence = $2, summary = $3
                         WHERE key = $1 AND last_seen < $4",
                        &[&key, &evidence, &summary, &ssid_cutoff],
                    )?;
                }
            }
            Ok(Pruned {
                observations: obs as usize,
                presence_events: ev as usize,
                probe_ssids: ssids as usize,
                address_rotations: rotations as usize,
                alerts: alerts as usize,
                names_cleared: names as usize,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::fixtures::{probe, store, upsert};
    use chrono::{Duration, Utc};
    use sentinel_core::fingerprint::{DeviceKey, Radio};

    /// Retention reaches the address history (on the sightings' window) and
    /// every alert, acknowledged or not (on the presence history's).
    #[test]
    fn retention_reaches_rotations_and_unacknowledged_alerts() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let ancient = Utc::now() - Duration::days(400);
        s.record_sighting(&upsert(key.clone(), ancient, -50)).unwrap();
        s.insert_alert(ancient, "unknown_device", Some(&key.as_string()), None, "old")
            .unwrap();
        // Recent enough to keep: inside both windows.
        let recent = Utc::now() - Duration::days(1);
        s.insert_alert(recent, "unknown_device", None, None, "recent").unwrap();

        let p = s.prune(30, 180, 7).unwrap();
        assert_eq!((p.observations, p.address_rotations, p.alerts), (1, 1, 1));
        assert!(s.rotation_stats(ancient - Duration::days(1)).unwrap().is_empty());
        let left = s.list_alerts(ancient - Duration::days(1), 10).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].detail, "recent", "the unacknowledged 400-day-old alert went");
    }

    /// Storage limitation for probed-for network names, Art. 5(1)(e). The
    /// window is deliberately shorter than the one for raw sightings: 7 days
    /// against 30.
    #[test]
    fn probed_network_names_are_pruned_sooner_than_sightings() {
        let s = store();
        let now = Utc::now();
        s.record_sighting(&probe("b2:00:00:00:00:01", "OldNet", now - Duration::days(10)))
            .unwrap();
        s.record_sighting(&probe("b2:00:00:00:00:02", "RecentNet", now - Duration::days(2)))
            .unwrap();

        let ssids = s.prune(30, 180, 7).unwrap().probe_ssids;
        assert_eq!(ssids, 1, "only the 10-day-old network name is past its window");

        let left = s.probe_ssids_since(now - Duration::days(30), 100).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].ssids[0].ssid, "RecentNet");

        // And the sighting behind the deleted name is still inside its own,
        // longer window - the two retentions are genuinely independent.
        assert_eq!(s.observation_count(now - Duration::days(30)).unwrap(), 2);
    }

    /// The same names are held on the device's row and quoted in alerts. Both
    /// outlast 7 days, an enrolled device's row without limit, so the names have
    /// to be taken out of them.
    #[test]
    fn network_names_past_their_window_also_leave_device_rows_and_alerts() {
        let s = store();
        let now = Utc::now();
        let mut keys = Vec::new();
        for (addr, ssid, days) in [("b2:00:00:00:00:01", "OldNet", 10), ("b2:00:00:00:00:02", "RecentNet", 2)] {
            let ts = now - Duration::days(days);
            let up = probe(addr, ssid, ts);
            let key = up.key.as_string();
            s.record_sighting(&up).unwrap();
            s.insert_alert(ts, "unknown_device", Some(&key), Some(-50), &up.summary).unwrap();
            keys.push(key);
        }
        let pid = s.create_person("Subject A", true).unwrap();
        s.link_device(pid, &keys[0], 1.0).unwrap();

        assert_eq!(s.prune(30, 180, 7).unwrap().names_cleared, 2, "one device and one alert");

        let names = |key: &str| {
            let d = s.get_device(key).unwrap().expect("the row itself stays");
            format!("{:?} {:?}", d.summary, d.evidence)
        };
        assert!(!names(&keys[0]).contains("OldNet"), "{}", names(&keys[0]));
        assert!(names(&keys[1]).contains("RecentNet"), "still inside the window");

        let alerts = s.list_alerts(now - Duration::days(30), 10).unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].detail, "probe for RecentNet");
        assert_eq!(alerts[1].detail, crate::PRUNED_DETAIL);
        assert_eq!(alerts[1].rssi, Some(-50), "only the text goes");
        assert_eq!(alerts[1].device_key.as_ref(), Some(&keys[0]));

        assert_eq!(s.prune(30, 180, 7).unwrap().names_cleared, 0, "and only once");
    }

    #[test]
    fn prune_respects_retention_window() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let old = Utc::now() - Duration::days(40);
        s.record_sighting(&upsert(key.clone(), old, -50)).unwrap();
        s.record_sighting(&upsert(key.clone(), Utc::now(), -50)).unwrap();
        let obs = s.prune(30, 180, 7).unwrap().observations;
        assert_eq!(obs, 1, "only the 40-day-old sighting should go");
    }
}
