//! Retention (GDPR Art. 5(1)(e)) and erasure (Art. 17).

use anyhow::Result;
use chrono::{Duration, Utc};
use sentinel_core::fingerprint::{Evidence, WifiFrame};

use crate::devices::ROTATING_ADDRESS;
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

/// What `erase_person` did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Erasure {
    /// Devices enrolled to this person alone: deleted with every sighting.
    pub devices_erased: usize,
    /// Devices also enrolled to someone else: unlinked from this person and
    /// kept, because their sightings are the other person's data too.
    pub shared_devices_kept: usize,
    /// Rows of address history (`address_rotations`) deleted.
    pub addresses_erased: usize,
    /// Alerts that named one of the erased devices, now naming nothing.
    pub alerts_anonymised: usize,
}

/// What an anonymised alert's detail reads.
pub const ERASED_DETAIL: &str = "(erased)";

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
    /// An enrolled device's record, the ground-truth log and labelled sessions
    /// have no window: they are kept until somebody deletes them.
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

    /// Erase a person's data. GDPR Art. 17. `None` when there was no such
    /// person, so an erasure request that matched nothing cannot be confirmed
    /// to a data subject as done.
    ///
    /// For each device enrolled to this person **alone**: the device, every
    /// sighting of it, every address recorded for it (`address_rotations`) and
    /// every network name those addresses probed for are deleted, and alerts that
    /// named it are anonymised - kept, so the number of alerts does not change
    /// after the fact, but naming no device and saying nothing. A device also
    /// enrolled to someone else is only unlinked: its data is theirs too.
    /// The person's presence history and ground-truth log go with the person
    /// row (`ON DELETE CASCADE`).
    ///
    /// One phone can be recorded as several devices, because the network names
    /// it asks for are part of its Wi-Fi fingerprint. Only the devices enrolled
    /// to the person are found. Any other row of the same phone is not, and goes
    /// at the retention limit.
    pub fn erase_person(&self, person_id: i64) -> Result<Option<Erasure>> {
        self.db(|c| {
            let mut tx = c.transaction()?;
            if tx.query_opt("SELECT 1 FROM persons WHERE id = $1", &[&person_id])?.is_none() {
                return Ok(None);
            }

            // Theirs alone, and shared with someone else.
            let mut own: Vec<String> = Vec::new();
            let mut shared = 0usize;
            for row in tx.query(
                "SELECT pd.device_key,
                        EXISTS (SELECT 1 FROM person_devices o
                                 WHERE o.device_key = pd.device_key AND o.person_id <> $1)
                   FROM person_devices pd WHERE pd.person_id = $1",
                &[&person_id],
            )? {
                if row.get::<_, bool>(1) {
                    shared += 1;
                } else {
                    own.push(row.get(0));
                }
            }

            // The addresses each device used, while the device rows still
            // exist to resolve them. How depends on *which kind* of key it is,
            // and getting that wrong destroys other people's data:
            //
            // * **Signature-keyed** (`:sig:`) - the fingerprint passed the
            //   entropy threshold and stands in for the device across
            //   rotations, so every *rotating* address under it in
            //   `address_rotations` is this device. Bridge through the
            //   signature. A fixed address under it is another device with the
            //   same fingerprint, keyed on that address, and is left alone.
            //
            // * **Address-keyed** (`:mac:`) - the identity *is* the address,
            //   because it does not rotate or because the fingerprint was too
            //   weak to stand in for it. Bridging through the signature is
            //   actively wrong: an associated-client frame carries no IEs, no
            //   rates and no caps, so every associated client on the network
            //   hashes to the *same* signature, and erasing one person would
            //   delete the network names and address history of everybody
            //   else's. Use the device's own address and nothing else.
            let their_rotations = format!(
                "
                SELECT ar.signature, ar.radio, ar.address
                  FROM address_rotations ar JOIN devices d ON d.radio = ar.radio
                 WHERE d.key = ANY($1)
                   AND ((strpos(d.key, ':sig:') > 0 AND ar.signature = d.signature
                         AND {ROTATING_ADDRESS})
                     OR (strpos(d.key, ':sig:') = 0 AND ar.address = d.address))"
            );
            tx.execute(
                &format!(
                    "DELETE FROM probe_ssids WHERE address IN (
                        SELECT address FROM ({their_rotations}) r
                        UNION
                        SELECT d.address FROM devices d
                         WHERE d.key = ANY($1) AND d.address IS NOT NULL
                     )"
                ),
                &[&own],
            )?;
            let addresses = tx.execute(
                &format!(
                    "DELETE FROM address_rotations
                      WHERE (signature, radio, address) IN ({their_rotations})"
                ),
                &[&own],
            )?;
            let alerts = tx.execute(
                "UPDATE alerts SET device_key = NULL, rssi = NULL, detail = $2
                  WHERE device_key = ANY($1)",
                &[&own, &ERASED_DETAIL],
            )?;
            tx.execute("DELETE FROM observations WHERE device_key = ANY($1)", &[&own])?;
            let devices = tx.execute("DELETE FROM devices WHERE key = ANY($1)", &[&own])?;
            // Cascades to their remaining (shared) links, presence history and
            // ground-truth log.
            tx.execute("DELETE FROM persons WHERE id = $1", &[&person_id])?;
            tx.commit()?;
            Ok(Some(Erasure {
                devices_erased: devices as usize,
                shared_devices_kept: shared,
                addresses_erased: addresses as usize,
                alerts_anonymised: alerts as usize,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::fixtures::{probe, store, upsert};
    use chrono::{Duration, Utc};
    use sentinel_core::fingerprint::{DeviceKey, Radio};

    #[test]
    fn erasure_removes_a_person_and_their_enrolled_devices() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        s.record_sighting(&upsert(key.clone(), Utc::now(), -50)).unwrap();
        let pid = s.create_person("Subject A", true).unwrap();
        s.link_device(pid, &key.as_string(), 1.0).unwrap();

        let e = s.erase_person(pid).unwrap().expect("the person existed");
        assert_eq!((e.devices_erased, e.shared_devices_kept), (1, 0));
        assert!(s.list_persons().unwrap().is_empty());
        assert!(s.get_device(&key.as_string()).unwrap().is_none());
        assert_eq!(s.observation_count(Utc::now() - Duration::days(1)).unwrap(), 0);
    }

    /// Erasure reaches the address history and the alerts.
    ///
    /// The device used two addresses and raised an alert whose detail quotes
    /// a network name. After erasure no address of it is left in the address
    /// history, and the alert is still counted but names nothing: no device,
    /// no signal strength, no text.
    #[test]
    fn erasure_anonymises_alerts_and_deletes_the_address_history() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let now = Utc::now();
        for (i, addr) in ["b2:00:00:00:00:01", "b2:00:00:00:00:02"].iter().enumerate() {
            let mut up = upsert(key.clone(), now + Duration::minutes(i as i64 * 15), -50);
            up.address = addr.to_string();
            s.record_sighting(&up).unwrap();
        }
        let pid = s.create_person("Subject A", true).unwrap();
        s.link_device(pid, &key.as_string(), 1.0).unwrap();
        s.insert_alert(now, "unknown_device", Some(&key.as_string()), Some(-50), "probe for HomeNet")
            .unwrap();
        assert_eq!(s.rotation_stats(now - Duration::hours(1)).unwrap()[0].addresses, 2);

        let e = s.erase_person(pid).unwrap().unwrap();
        assert_eq!((e.addresses_erased, e.alerts_anonymised), (2, 1));

        let alerts = s.list_alerts(now - Duration::hours(1), 10).unwrap();
        assert_eq!(alerts.len(), 1, "still counted, so the number of alerts does not change");
        assert_eq!(alerts[0].kind, "unknown_device");
        assert_eq!(alerts[0].device_key, None);
        assert_eq!(alerts[0].rssi, None);
        assert_eq!(alerts[0].detail, crate::ERASED_DETAIL);
        assert!(
            s.rotation_stats(now - Duration::hours(1)).unwrap().is_empty(),
            "no address recorded for the device survives"
        );
    }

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

    /// A device enrolled to two people is the second person's data too:
    /// erasing the first unlinks it and keeps it, with its sightings, its
    /// address history and its alerts untouched.
    #[test]
    fn erasing_one_person_keeps_a_device_shared_with_another() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Ble, 0xabcd);
        let now = Utc::now();
        s.record_sighting(&upsert(key.clone(), now, -50)).unwrap();
        s.insert_alert(now, "unknown_device", Some(&key.as_string()), Some(-50), "x").unwrap();
        let a = s.create_person("Alice", false).unwrap();
        let b = s.create_person("Bob", false).unwrap();
        s.link_device(a, &key.as_string(), 1.0).unwrap();
        s.link_device(b, &key.as_string(), 1.0).unwrap();

        let e = s.erase_person(a).unwrap().unwrap();
        assert_eq!(e, crate::Erasure { shared_devices_kept: 1, ..Default::default() });

        let persons = s.list_persons().unwrap();
        assert_eq!(persons.len(), 1);
        assert_eq!(persons[0].name, "Bob");
        assert_eq!(persons[0].devices.len(), 1, "Bob keeps the device");
        assert!(s.get_device(&key.as_string()).unwrap().is_some());
        assert_eq!(s.observation_count(now - Duration::hours(1)).unwrap(), 1);
        assert_eq!(s.rotation_stats(now - Duration::hours(1)).unwrap().len(), 1);
        let alerts = s.list_alerts(now - Duration::hours(1), 10).unwrap();
        assert_eq!(alerts[0].device_key.as_deref(), Some(key.as_string().as_str()));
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

    /// Art. 17 for probed-for network names. `probe_ssids` is keyed on the
    /// address and the person is enrolled against a device key, so erasure has
    /// to bridge the two through `address_rotations` - including the addresses
    /// the device has since rotated away from, which are the ones a naive
    /// `WHERE address = devices.address` would miss.
    #[test]
    fn erasure_removes_the_networks_an_erased_persons_device_probed_for() {
        let s = store();
        let now = Utc::now();

        // The enrolled device, on two addresses over time. Both probe for the
        // same network, so both land in `probe_ssids` and both must go.
        let mut key = None;
        for (i, addr) in ["b2:00:00:00:00:01", "b2:00:00:00:00:02"].iter().enumerate() {
            let up = probe(addr, "Sam-iPhone-Hotspot", now + Duration::minutes(i as i64));
            key = Some(up.key.as_string());
            s.record_sighting(&up).unwrap();
        }
        // Somebody else's device, which must survive untouched.
        s.record_sighting(&probe("b2:00:00:00:00:09", "SomeoneElseNet", now)).unwrap();

        let pid = s.create_person("Subject A", true).unwrap();
        s.link_device(pid, key.as_ref().unwrap(), 1.0).unwrap();

        assert_eq!(s.probe_ssids_since(now - Duration::hours(1), 100).unwrap().len(), 3);
        s.erase_person(pid).unwrap();

        let left = s.probe_ssids_since(now - Duration::hours(1), 100).unwrap();
        assert_eq!(left.len(), 1, "both of the erased device's addresses are gone");
        assert_eq!(left[0].address, "b2:00:00:00:00:09");
        assert_eq!(left[0].ssids[0].ssid, "SomeoneElseNet");
    }

    /// An associated-client frame carries no IEs, no rates and no caps, so
    /// every associated client on a network hashes to the *same* signature.
    /// Bridging an address-keyed device through that signature would delete
    /// other households' network names because somebody else exercised their
    /// right to erasure.
    ///
    /// An address-keyed device has exactly one address - that is what being
    /// address-keyed means - so erasure must take that and nothing else.
    #[test]
    fn erasing_an_address_keyed_device_does_not_take_the_neighbours_with_it() {
        let s = store();
        let now = Utc::now();

        // Two address-keyed devices that share a signature, as every
        // associated client on one network does. Built explicitly so the test
        // states the precondition rather than relying on it.
        let mine = "b8:27:eb:00:00:01";
        let theirs = "b8:27:eb:00:00:02";
        for addr in [mine, theirs] {
            let mut up = probe(addr, "SomeNet", now);
            up.key = DeviceKey::Address(Radio::Wifi, addr.parse().unwrap());
            up.signature = 0xdead_beef; // the shared, degenerate hash
            s.record_sighting(&up).unwrap();
        }
        // Give each its own probed-for network too.
        for (addr, ssid) in [(mine, "MyHomeNet"), (theirs, "TheirHomeNet")] {
            let mut up = probe(addr, ssid, now);
            up.key = DeviceKey::Address(Radio::Wifi, addr.parse().unwrap());
            up.signature = 0xdead_beef;
            s.record_sighting(&up).unwrap();
        }
        assert_eq!(
            s.probe_ssids_since(now - Duration::hours(1), 100).unwrap().len(),
            2,
            "precondition: two addresses, both holding network names"
        );

        let pid = s.create_person("Subject A", true).unwrap();
        s.link_device(pid, &DeviceKey::Address(Radio::Wifi, mine.parse().unwrap()).as_string(), 1.0)
            .unwrap();
        let e = s.erase_person(pid).unwrap().unwrap();
        assert_eq!(e.addresses_erased, 1, "its own address only, not the shared signature's");

        let left = s.probe_ssids_since(now - Duration::hours(1), 100).unwrap();
        assert_eq!(left.len(), 1, "only the erased person's address may go");
        assert_eq!(left[0].address, theirs);
        let mut names: Vec<&str> = left[0].ssids.iter().map(|e| e.ssid.as_str()).collect();
        names.sort();
        assert_eq!(names, ["SomeNet", "TheirHomeNet"]);

        // And the neighbour's address history survives too.
        let left: Vec<String> = s
            .db(|c| {
                Ok(c.query("SELECT address FROM address_rotations", &[])?
                    .iter()
                    .map(|r| r.get(0))
                    .collect())
            })
            .unwrap();
        assert_eq!(left, [theirs]);
    }

    /// The same fingerprint on two devices: the erased person's, which rotates
    /// its address, and somebody else's, which probes from its fixed one. The
    /// second is keyed on its address, so it is a different device, and its
    /// history and network names have to survive.
    #[test]
    fn erasing_a_rotating_device_keeps_a_fixed_address_with_the_same_fingerprint() {
        let s = store();
        let now = Utc::now();
        let theirs = "b8:27:eb:00:00:02";

        let up = probe("b2:00:00:00:00:01", "SharedNet", now);
        let mine = up.key.as_string();
        let signature = up.signature;
        s.record_sighting(&up).unwrap();
        s.record_sighting(&probe("b2:00:00:00:00:02", "SharedNet", now)).unwrap();
        let up = probe(theirs, "SharedNet", now);
        assert_eq!(up.signature, signature, "precondition: one fingerprint, two devices");
        assert_ne!(up.key.as_string(), mine);
        s.record_sighting(&up).unwrap();

        let pid = s.create_person("Subject A", true).unwrap();
        s.link_device(pid, &mine, 1.0).unwrap();
        let e = s.erase_person(pid).unwrap().unwrap();
        assert_eq!((e.devices_erased, e.addresses_erased), (1, 2), "both of its own, no more");

        let names = s.probe_ssids_since(now - Duration::hours(1), 100).unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].address, theirs);
        let history = s.rotation_stats(now - Duration::hours(1)).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!((history[0].addresses, history[0].mac_kind.as_str()), (1, "universal"));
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
