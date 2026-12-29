//! Sightings and the device table.

use anyhow::Result;
use chrono::{DateTime, Utc};
use postgres::Row;
use serde::{Deserialize, Serialize};

use sentinel_core::fingerprint::{DeviceKey, Evidence, Radio, WifiFrame};
use sentinel_core::mac::{MacAddr, MacKind};

use crate::{pg_text, Store};

/// A device as persisted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRow {
    pub key: String,
    pub radio: String,
    pub address: Option<String>,
    pub mac_kind: String,
    /// The fingerprint first recorded for this row. `evidence` is the latest,
    /// so for an address-keyed device the two can differ.
    pub signature: i64,
    pub label: Option<String>,
    pub vendor: Option<String>,
    /// Inferred device class, never a read model number.
    pub model: Option<String>,
    pub summary: Option<String>,
    pub evidence: Option<serde_json::Value>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub sightings: i64,
    pub last_rssi: Option<i32>,
    pub best_rssi: Option<i32>,
    pub ambient: bool,
    pub infrastructure: bool,
    pub ignored: bool,
    /// Populated by the joined queries.
    #[serde(default)]
    pub person_id: Option<i64>,
    #[serde(default)]
    pub person_name: Option<String>,
    /// How many distinct addresses this device has been seen using. Always 1
    /// for a device keyed on its address.
    #[serde(default)]
    pub address_count: i64,
}

/// Everything needed to insert or update one device from one sighting.
#[derive(Debug, Clone)]
pub struct DeviceUpsert {
    pub key: DeviceKey,
    pub address: String,
    pub mac_kind: MacKind,
    pub signature: u64,
    pub vendor: Option<String>,
    /// Inferred device class, never a read model number.
    pub model: Option<String>,
    pub summary: String,
    pub evidence: Evidence,
    pub ts: DateTime<Utc>,
    pub rssi: Option<i8>,
    pub channel: Option<u16>,
    pub infrastructure: bool,
    /// File a newly recorded device as background. Applies only on its first
    /// sighting.
    pub ambient: bool,
    /// Append a row to `observations`. How often is left to the caller, so a
    /// chatty BLE advertiser need not write thousands of near-identical rows a
    /// minute; the device row itself is always kept current.
    pub log_raw: bool,
}

/// One network an address has probed for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeSsid {
    /// **Attacker-controlled data received over the air.** Anything that
    /// displays it must escape it: a network named `<script>…</script>` takes
    /// one phone hotspot to create.
    pub ssid: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub sightings: i64,
}

/// Every network one hardware address has been heard asking for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeAddress {
    pub address: String,
    /// Derived from the address, not stored: see `probe_ssids_since`.
    pub mac_kind: String,
    /// `None` for every randomised address, which is most of them.
    pub vendor: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// Probe requests counted across every network below.
    pub sightings: i64,
    pub ssids: Vec<ProbeSsid>,
}

impl ProbeAddress {
    pub fn ssid_count(&self) -> usize {
        self.ssids.len()
    }
}

/// Convenience for callers that only have a radio string.
pub fn radio_from_str(s: &str) -> Radio {
    match s {
        "ble" => Radio::Ble,
        _ => Radio::Wifi,
    }
}

/// SQL condition on `address_rotations ar`: the address is of a kind that
/// rotates.
///
/// Every sighting is recorded there under its fingerprint, including those of
/// devices with a fixed address, which `derive_key` always keys on that address.
/// Such a device can have the same fingerprint as a signature-keyed one, so a
/// signature alone does not say that an address belongs to the signature-keyed
/// device. The kinds left out are those `MacKind::is_stable_identifier` is true
/// for.
pub(crate) const ROTATING_ADDRESS: &str = "ar.mac_kind NOT IN ('universal', 'ble_static_random')";

/// How many distinct addresses this device has been seen using.
///
/// Only meaningful for a **signature-keyed** device, where the fingerprint is
/// the identity and the addresses under it are that one device rotating. An
/// **address-keyed** device is keyed on its address because the address does
/// not rotate, or because its fingerprint was too weak to stand in for one. Its
/// signature may well be shared: an associated-client frame carries no IEs,
/// rates or caps, so every associated client on a network hashes to the same
/// one. Counting rotations through it would credit each of them with
/// every address on the network. Such a device has exactly one address: its
/// own.
pub(crate) fn address_count() -> String {
    format!(
        "
       CASE WHEN strpos(d.key, ':sig:') > 0
            THEN (SELECT COUNT(*) FROM address_rotations ar
                   WHERE ar.signature = d.signature AND ar.radio = d.radio
                     AND {ROTATING_ADDRESS})
            ELSE 1 END"
    )
}

fn device_select() -> String {
    let address_count = address_count();
    format!(
        "SELECT d.key, d.radio, d.address, d.mac_kind, d.signature, d.label, d.vendor, d.summary,
                d.evidence, d.first_seen, d.last_seen, d.sightings, d.last_rssi, d.best_rssi,
                d.ambient, d.infrastructure, d.ignored, pd.person_id, p.name, {address_count},
                d.model
         FROM devices d
         LEFT JOIN person_devices pd ON pd.device_key = d.key
         LEFT JOIN persons p ON p.id = pd.person_id"
    )
}

fn device_from_row(r: &Row) -> DeviceRow {
    let evidence: Option<String> = r.get(8);
    DeviceRow {
        key: r.get(0),
        radio: r.get(1),
        address: r.get(2),
        mac_kind: r.get(3),
        signature: r.get(4),
        label: r.get(5),
        vendor: r.get(6),
        summary: r.get(7),
        evidence: evidence.and_then(|s| serde_json::from_str(&s).ok()),
        first_seen: r.get(9),
        last_seen: r.get(10),
        sightings: r.get(11),
        last_rssi: r.get(12),
        best_rssi: r.get(13),
        ambient: r.get(14),
        infrastructure: r.get(15),
        ignored: r.get(16),
        person_id: r.get(17),
        person_name: r.get(18),
        address_count: r.get(19),
        model: r.get(20),
    }
}

impl Store {
    /// Insert or refresh a device and append the raw sighting.
    pub fn record_sighting(&self, up: &DeviceUpsert) -> Result<()> {
        let key = up.key.as_string();
        let radio = up.key.radio().as_str();
        let mac_kind = up.mac_kind.as_str();
        let signature = up.signature as i64;
        let evidence = serde_json::to_string(&up.evidence)?;
        let summary_text = pg_text(&up.summary);
        let summary: &str = &summary_text;
        let rssi = up.rssi.map(i32::from);
        let channel = up.channel.map(i32::from);

        self.db(|c| {
            let mut tx = c.transaction()?;
            tx.execute(
                "INSERT INTO devices
                    (key, radio, address, mac_kind, signature, vendor, model, evidence, summary,
                     first_seen, last_seen, sightings, last_rssi, best_rssi, ambient, infrastructure)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10,1,$11,$11,$12,$13)
                 ON CONFLICT (key) DO UPDATE SET
                    last_seen      = excluded.last_seen,
                    sightings      = devices.sightings + 1,
                    last_rssi      = excluded.last_rssi,
                    -- GREATEST skips NULLs, so no reading is ever invented.
                    best_rssi      = GREATEST(devices.best_rssi, excluded.last_rssi),
                    evidence       = excluded.evidence,
                    summary        = excluded.summary,
                    address        = excluded.address,
                    mac_kind       = excluded.mac_kind,
                    -- Newest non-null wins, rather than first-null-forever. A
                    -- device whose vendor could not be established on its first
                    -- sighting picks one up as soon as one is available, and a
                    -- sighting that yields none never erases one.
                    vendor         = COALESCE(excluded.vendor, devices.vendor),
                    model          = COALESCE(excluded.model, devices.model),
                    infrastructure = devices.infrastructure OR excluded.infrastructure",
                &[
                    &key,
                    &radio,
                    &up.address,
                    &mac_kind,
                    &signature,
                    &up.vendor,
                    &up.model,
                    &evidence,
                    &summary,
                    &up.ts,
                    &rssi,
                    &up.ambient,
                    &up.infrastructure,
                ],
            )?;

            if up.log_raw {
                tx.execute(
                    "INSERT INTO observations (device_key, ts, rssi, channel, address)
                     VALUES ($1,$2,$3,$4,$5)",
                    &[&key, &up.ts, &rssi, &channel, &up.address],
                )?;
            }

            // Track address churn per fingerprint - the randomisation dataset.
            tx.execute(
                "INSERT INTO address_rotations
                    (signature, radio, address, mac_kind, first_seen, last_seen, sightings)
                 VALUES ($1,$2,$3,$4,$5,$5,1)
                 ON CONFLICT (signature, radio, address) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    sightings = address_rotations.sightings + 1",
                &[&signature, &radio, &up.address, &mac_kind, &up.ts],
            )?;

            // What this address asked for. See the `probe_ssids` comment in the
            // schema for why this is keyed on the address rather than on the
            // device key - briefly, because the SSID is part of the fingerprint,
            // so filing it under the fingerprint would file each network
            // separately.
            //
            // Only directed probe requests qualify. A beacon's SSID is the
            // network an access point *is*, not one a person is looking for,
            // and a broadcast probe names nothing at all.
            if let Evidence::Wifi(w) = &up.evidence {
                if w.frame == WifiFrame::ProbeRequest {
                    for ssid in &w.directed_ssids {
                        if ssid.is_empty() {
                            continue;
                        }
                        let ssid_text = pg_text(ssid);
                        let ssid: &str = &ssid_text;
                        tx.execute(
                            "INSERT INTO probe_ssids (address, ssid, first_seen, last_seen, sightings)
                             VALUES ($1,$2,$3,$3,1)
                             ON CONFLICT (address, ssid) DO UPDATE SET
                                last_seen = excluded.last_seen,
                                sightings = probe_ssids.sightings + 1",
                            &[&up.address, &ssid, &up.ts],
                        )?;
                    }
                }
            }

            tx.commit()?;
            Ok(())
        })
    }

    /// Every SSID each address has probed for inside the window, grouped by
    /// address and ordered so the chatty addresses come first.
    ///
    /// `limit` caps the number of *addresses* returned, not rows, so an address
    /// never comes back with a truncated network list - a half-shown
    /// preferred-network list would read as a complete one.
    pub fn probe_ssids_since(
        &self,
        since: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<ProbeAddress>> {
        let rows = self.db(|c| {
            Ok(c.query(
                "SELECT p.address, p.ssid, p.first_seen, p.last_seen, p.sightings
                 FROM probe_ssids p
                 JOIN (SELECT address FROM probe_ssids WHERE last_seen >= $1
                       GROUP BY address
                       ORDER BY COUNT(*) DESC, MAX(last_seen) DESC
                       LIMIT $2) t ON t.address = p.address
                 WHERE p.last_seen >= $1
                 ORDER BY p.last_seen DESC",
                &[&since, &limit],
            )?)
        })?;

        let mut out: Vec<ProbeAddress> = Vec::new();
        let mut index: std::collections::HashMap<String, usize> = Default::default();
        for r in rows {
            let address: String = r.get(0);
            let entry = ProbeSsid {
                ssid: r.get(1),
                first_seen: r.get(2),
                last_seen: r.get(3),
                sightings: r.get(4),
            };
            match index.get(&address) {
                Some(&i) => {
                    let e: &mut ProbeAddress = &mut out[i];
                    e.last_seen = e.last_seen.max(entry.last_seen);
                    e.first_seen = e.first_seen.min(entry.first_seen);
                    e.sightings += entry.sightings;
                    e.ssids.push(entry);
                }
                None => {
                    // `mac_kind` and `vendor` are *derived* from the address
                    // rather than stored beside it. Both are pure functions of
                    // the six bytes - only Wi-Fi probe requests reach this
                    // table, so `classify_wifi` is the right classifier - and
                    // deriving keeps one source of truth. `vendor_for` returns
                    // `None` for every randomised address rather than reading a
                    // vendor out of random bytes, which is the overwhelming
                    // majority of rows here.
                    let mac = address.parse::<MacAddr>().ok();
                    let kind = mac.map(|m| MacKind::classify_wifi(&m));
                    index.insert(address.clone(), out.len());
                    out.push(ProbeAddress {
                        vendor: mac
                            .zip(kind)
                            .and_then(|(m, k)| sentinel_core::oui::vendor_for(&m, k))
                            .map(str::to_string),
                        mac_kind: kind.map(|k| k.as_str()).unwrap_or("unknown").to_string(),
                        address,
                        first_seen: entry.first_seen,
                        last_seen: entry.last_seen,
                        sightings: entry.sightings,
                        ssids: vec![entry],
                    });
                }
            }
        }

        // The interesting rows are the ones naming several networks.
        out.sort_by(|a, b| {
            b.ssids
                .len()
                .cmp(&a.ssids.len())
                .then(b.last_seen.cmp(&a.last_seen))
        });
        Ok(out)
    }

    /// One device. A device shared by two people joins to two rows; the first
    /// is returned.
    pub fn get_device(&self, key: &str) -> Result<Option<DeviceRow>> {
        let sql = format!("{} WHERE d.key = $1", device_select());
        self.db(|c| Ok(c.query(&sql, &[&key])?.first().map(device_from_row)))
    }

    /// Whether a device was saved as background, or `None` if it has never
    /// been recorded. One column of one row, so it is cheap to ask often.
    pub fn stored_ambient(&self, key: &str) -> Result<Option<bool>> {
        self.db(|c| {
            Ok(c
                .query_opt("SELECT ambient FROM devices WHERE key = $1", &[&key])?
                .map(|r| r.get(0)))
        })
    }

    /// List devices, most recently seen first.
    ///
    /// `seen_since` filters on last contact; `include_ambient` controls whether
    /// the learned background (neighbours, fixed IoT) is returned.
    pub fn list_devices(
        &self,
        seen_since: Option<DateTime<Utc>>,
        include_ambient: bool,
        include_infrastructure: bool,
        limit: i64,
    ) -> Result<Vec<DeviceRow>> {
        let mut sql = device_select();
        sql.push_str(" WHERE NOT d.ignored AND d.last_seen >= $1");
        if !include_ambient {
            sql.push_str(" AND NOT d.ambient");
        }
        if !include_infrastructure {
            sql.push_str(" AND NOT d.infrastructure");
        }
        sql.push_str(" ORDER BY d.last_seen DESC LIMIT $2");
        let since = seen_since.unwrap_or(DateTime::UNIX_EPOCH);
        self.db(|c| Ok(c.query(&sql, &[&since, &limit])?.iter().map(device_from_row).collect()))
    }

    /// Devices that are not attached to any person - the enrolment candidates.
    pub fn list_unclaimed(&self, seen_since: DateTime<Utc>, limit: i64) -> Result<Vec<DeviceRow>> {
        let sql = format!(
            "{} WHERE pd.person_id IS NULL AND NOT d.ignored
                AND NOT d.infrastructure AND d.last_seen >= $1
             ORDER BY d.sightings DESC LIMIT $2",
            device_select()
        );
        self.db(|c| {
            Ok(c.query(&sql, &[&seen_since, &limit])?
                .iter()
                .map(device_from_row)
                .collect())
        })
    }

    pub fn set_device_flags(
        &self,
        key: &str,
        label: Option<&str>,
        ambient: Option<bool>,
        ignored: Option<bool>,
    ) -> Result<()> {
        let label = label.map(pg_text);
        self.db(|c| {
            if let Some(l) = &label {
                let l: &str = l;
                c.execute("UPDATE devices SET label = $2 WHERE key = $1", &[&key, &l])?;
            }
            if let Some(a) = ambient {
                c.execute("UPDATE devices SET ambient = $2 WHERE key = $1", &[&key, &a])?;
            }
            if let Some(i) = ignored {
                c.execute("UPDATE devices SET ignored = $2 WHERE key = $1", &[&key, &i])?;
            }
            Ok(())
        })
    }

    /// Mark every recently seen, unenrolled, non-infrastructure device as
    /// background.
    ///
    /// Returns how many devices were **newly** marked. The `NOT ambient` guard
    /// is what makes that true: without it the count would be rows *matched*,
    /// and a second run would report the same number again having learned
    /// nothing.
    pub fn mark_all_ambient(&self, seen_since: DateTime<Utc>) -> Result<usize> {
        self.db(|c| {
            Ok(c.execute(
                "UPDATE devices SET ambient = TRUE
                 WHERE last_seen >= $1 AND NOT infrastructure AND NOT ambient
                   AND key NOT IN (SELECT device_key FROM person_devices)",
                &[&seen_since],
            )? as usize)
        })
    }

    /// Fill in `vendor` for already-recorded devices whose address can name one.
    ///
    /// `record_sighting` only sets the column when a device is next heard from,
    /// so without this a device recorded before its prefix was in the vendor
    /// table, and quiet since, would stay blank and the coverage figures would
    /// understate what the method can resolve.
    ///
    /// A vendor comes only from a universal address, through `oui::vendor_for`,
    /// so this can never invent one for a randomised device. A missing BLE model
    /// is filled in too, from the stored evidence.
    ///
    /// Returns how many vendors and how many models were filled in.
    pub fn backfill_vendors(&self) -> Result<(usize, usize)> {
        self.db(|c| {
            let mut tx = c.transaction()?;

            // Vendors, from the address.
            let rows = tx.query(
                "SELECT key, address FROM devices
                 WHERE vendor IS NULL AND mac_kind = 'universal' AND address IS NOT NULL",
                &[],
            )?;
            let mut vendors = 0usize;
            for r in rows {
                let (key, address): (String, String) = (r.get(0), r.get(1));
                let Ok(mac) = address.parse::<MacAddr>() else {
                    continue;
                };
                let Some(vendor) = sentinel_core::oui::vendor_for(&mac, MacKind::Universal) else {
                    continue;
                };
                tx.execute(
                    "UPDATE devices SET vendor = $2 WHERE key = $1 AND vendor IS NULL",
                    &[&key, &vendor],
                )?;
                vendors += 1;
            }

            // Inferred models, re-derived from the stored evidence rather than
            // from the address. Only the most recent parse per device survives
            // (see `record_sighting`), so this is the best available basis, and
            // `BleEvidence::inferred_model` is the one place the mapping lives.
            let rows = tx.query(
                "SELECT key, evidence FROM devices
                 WHERE model IS NULL AND evidence IS NOT NULL AND radio = 'ble'",
                &[],
            )?;
            let mut models = 0usize;
            for r in rows {
                let (key, evidence): (String, String) = (r.get(0), r.get(1));
                let Ok(Evidence::Ble(b)) = serde_json::from_str::<Evidence>(&evidence) else {
                    continue;
                };
                let Some(model) = b.inferred_model() else {
                    continue;
                };
                tx.execute(
                    "UPDATE devices SET model = $2 WHERE key = $1 AND model IS NULL",
                    &[&key, &model],
                )?;
                models += 1;
            }

            tx.commit()?;
            Ok((vendors, models))
        })
    }

    /// How each device that has a vendor got one, and why the rest do not.
    ///
    /// Returns `(source, count)` where source is one of `oui`, `ble_company_id`,
    /// `randomised_no_oui` or `universal_unknown_oui`. The split is the point:
    /// it contrasts an identification route randomisation defeats against one it
    /// does not, on the same dataset. See `sentinel_core::oui`. It covers every
    /// device heard, not only enrolled ones.
    pub fn vendor_coverage(&self) -> Result<Vec<(String, i64)>> {
        self.db(|c| {
            Ok(c.query(
                "SELECT CASE
                          WHEN vendor IS NOT NULL AND mac_kind = 'universal' THEN 'oui'
                          WHEN vendor IS NOT NULL THEN 'ble_company_id'
                          WHEN mac_kind = 'universal' THEN 'universal_unknown_oui'
                          ELSE 'randomised_no_oui'
                        END AS source,
                        COUNT(*)
                 FROM devices GROUP BY source ORDER BY 2 DESC",
                &[],
            )?
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{now, probe, store, upsert};
    use chrono::Duration;

    #[test]
    fn records_and_aggregates_sightings() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let t0 = Utc::now();
        s.record_sighting(&upsert(key.clone(), t0, -60)).unwrap();
        s.record_sighting(&upsert(key.clone(), t0 + Duration::seconds(5), -40))
            .unwrap();

        let d = s.get_device(&key.as_string()).unwrap().unwrap();
        assert_eq!(d.sightings, 2);
        assert_eq!(d.last_rssi, Some(-40));
        assert_eq!(d.best_rssi, Some(-40), "best RSSI is the strongest, i.e. largest");
        assert_eq!(s.observation_count(t0 - Duration::seconds(1)).unwrap(), 2);
    }

    /// Every time-windowed query must match rows by time: a recent sighting
    /// falls inside the window, and one before it stays out.
    #[test]
    fn time_windowed_queries_actually_match_recent_rows() {
        let s = store();
        let now = Utc::now();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        s.record_sighting(&upsert(key.clone(), now, -50)).unwrap();

        let hour_ago = now - Duration::hours(1);
        assert_eq!(
            s.list_devices(Some(hour_ago), true, true, 100).unwrap().len(),
            1,
            "a sighting from a minute ago must fall inside a one-hour window"
        );
        assert_eq!(
            s.list_unclaimed(hour_ago, 100).unwrap().len(),
            1,
            "and must show up as an enrolment candidate"
        );
        assert_eq!(s.observation_count(hour_ago).unwrap(), 1);
        assert_eq!(s.rotation_stats(hour_ago).unwrap().len(), 1);

        // A window that starts after the sighting must exclude it.
        let future = now + Duration::hours(1);
        assert!(s.list_devices(Some(future), true, true, 100).unwrap().is_empty());

        // No window at all returns everything.
        assert_eq!(s.list_devices(None, true, true, 100).unwrap().len(), 1);
    }

    /// A known limitation, pinned. The device query left-joins
    /// `person_devices`, so a device shared by two people yields one row per
    /// owner. `list_devices` therefore returns the device twice, and
    /// `get_device` takes whichever row the planner emits first.
    #[test]
    fn a_device_shared_by_two_people_lists_once_per_owner() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        s.record_sighting(&upsert(key.clone(), Utc::now(), -50)).unwrap();
        let a = s.create_person("Alice", false).unwrap();
        let b = s.create_person("Bob", false).unwrap();
        s.link_device(a, &key.as_string(), 1.0).unwrap();
        s.link_device(b, &key.as_string(), 1.0).unwrap();

        let devices = s.list_devices(None, true, true, 100).unwrap();
        assert_eq!(
            devices.len(),
            2,
            "one physical device, two rows - one per owner"
        );
        assert_eq!(devices[0].key, devices[1].key);

        // And the single-device lookup picks one owner arbitrarily.
        let one = s.get_device(&key.as_string()).unwrap().unwrap();
        assert!(matches!(one.person_id, Some(id) if id == a || id == b));
    }

    /// A sighting with no signal reading leaves the best one alone, and never
    /// stands in for one.
    #[test]
    fn a_missing_signal_reading_is_never_invented() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let best = |rssi: Option<i8>| {
            let mut up = upsert(key.clone(), Utc::now(), 0);
            up.rssi = rssi;
            s.record_sighting(&up).unwrap();
            s.get_device(&key.as_string()).unwrap().unwrap().best_rssi
        };
        assert_eq!(best(None), None);
        assert_eq!(best(None), None, "two sightings without a reading are still none");
        assert_eq!(best(Some(-60)), Some(-60));
        assert_eq!(best(None), Some(-60));
    }

    /// A device whose vendor could not be established at first sighting must be
    /// able to acquire one later, and a sighting that yields no vendor must
    /// never erase one already recorded.
    #[test]
    fn a_vendor_can_be_filled_in_later_but_never_erased() {
        let s = store();
        let key = DeviceKey::Address(Radio::Wifi, "b8:27:eb:01:02:03".parse().unwrap());
        let t0 = Utc::now();

        s.record_sighting(&upsert(key.clone(), t0, -50)).unwrap();
        assert_eq!(s.get_device(&key.as_string()).unwrap().unwrap().vendor, None);

        let mut with = upsert(key.clone(), t0 + Duration::seconds(5), -50);
        with.vendor = Some("Raspberry Pi Foundation".into());
        with.model = Some("iPhone, iPad or Watch".into());
        s.record_sighting(&with).unwrap();
        let d = s.get_device(&key.as_string()).unwrap().unwrap();
        assert_eq!(d.vendor.as_deref(), Some("Raspberry Pi Foundation"));
        assert_eq!(d.model.as_deref(), Some("iPhone, iPad or Watch"));

        // A later sighting with nothing to say leaves both alone.
        s.record_sighting(&upsert(key.clone(), t0 + Duration::seconds(10), -50)).unwrap();
        let d = s.get_device(&key.as_string()).unwrap().unwrap();
        assert_eq!(d.vendor.as_deref(), Some("Raspberry Pi Foundation"));
        assert_eq!(d.model.as_deref(), Some("iPhone, iPad or Watch"));
    }

    /// The backfill resolves universal addresses and leaves randomised ones
    /// alone. Getting this wrong would record a fabricated vendor for the
    /// majority of devices.
    #[test]
    fn backfill_fills_universal_addresses_and_never_randomised_ones() {
        let s = store();
        let t0 = Utc::now();

        let universal = DeviceKey::Address(Radio::Wifi, "b8:27:eb:01:02:03".parse().unwrap());
        let mut u = upsert(universal.clone(), t0, -50);
        u.address = "b8:27:eb:01:02:03".into();
        u.mac_kind = MacKind::Universal;
        s.record_sighting(&u).unwrap();

        // Randomised, but with first three bytes that DO resolve in the table.
        assert!(sentinel_core::oui::oui_vendor(&[0x02, 0x07, 0x01]).is_some());
        let random = DeviceKey::Signature(Radio::Wifi, 0x9999);
        let mut r = upsert(random.clone(), t0, -50);
        r.address = "02:07:01:01:02:03".into();
        r.mac_kind = MacKind::RandomWifi;
        s.record_sighting(&r).unwrap();

        let (filled, _) = s.backfill_vendors().unwrap();
        assert_eq!(filled, 1, "only the universal address may be resolved");

        let d = s.get_device(&universal.as_string()).unwrap().unwrap();
        assert!(
            d.vendor.as_deref().unwrap_or("").to_lowercase().contains("raspberry"),
            "got {:?}",
            d.vendor
        );
        assert_eq!(
            s.get_device(&random.as_string()).unwrap().unwrap().vendor,
            None,
            "a randomised address must never be given a vendor, however its bytes read"
        );

        // And the coverage split reports both, separately.
        let cov = s.vendor_coverage().unwrap();
        let get = |k: &str| cov.iter().find(|(x, _)| x == k).map(|(_, n)| *n).unwrap_or(0);
        assert_eq!(get("oui"), 1);
        assert_eq!(get("randomised_no_oui"), 1);
        assert_eq!(get("ble_company_id"), 0);
    }

    /// **The reason the `probe_ssids` table exists.**
    ///
    /// A device probing for three networks is filed as three separate `devices`
    /// rows, because `directed_ssids` is folded into `WifiEvidence::signature`.
    /// `probe_ssids`, keyed on the address instead, puts them back together -
    /// which no query over `devices` can do, and no query over `observations`
    /// can even attempt, because it has no SSID column.
    #[test]
    fn probes_group_by_address_across_the_fingerprint_split() {
        let s = store();
        let t0 = Utc::now();
        let addr = "b2:11:22:33:44:55";
        for (i, ssid) in ["HomeNet", "WorkNet", "CafeWiFi"].iter().enumerate() {
            s.record_sighting(&probe(addr, ssid, t0 + Duration::seconds(i as i64)))
                .unwrap();
        }

        // Three device rows - the split this feature has to work around.
        assert_eq!(
            s.list_devices(None, true, true, 100).unwrap().len(),
            3,
            "one physical device, three signatures, three rows"
        );

        // One address, three networks.
        let probes = s.probe_ssids_since(t0 - Duration::hours(1), 100).unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].address, addr);
        assert_eq!(probes[0].ssid_count(), 3);
        assert_eq!(probes[0].mac_kind, "random_wifi", "derived from the address");
        assert_eq!(probes[0].vendor, None, "a randomised address has no OUI to look up");
        let mut names: Vec<&str> = probes[0].ssids.iter().map(|e| e.ssid.as_str()).collect();
        names.sort();
        assert_eq!(names, ["CafeWiFi", "HomeNet", "WorkNet"]);
        assert_eq!(probes[0].sightings, 3);
    }

    /// Repeat probes bump the counter and `last_seen` rather than duplicating,
    /// and `first_seen` is held at the earliest sighting.
    #[test]
    fn repeated_probes_for_one_network_accumulate() {
        let s = store();
        let t0 = now();
        for i in 0..5 {
            s.record_sighting(&probe("b2:00:00:00:00:01", "HomeNet", t0 + Duration::minutes(i)))
                .unwrap();
        }
        let probes = s.probe_ssids_since(t0 - Duration::hours(1), 100).unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].ssid_count(), 1);
        let e = &probes[0].ssids[0];
        assert_eq!(e.sightings, 5);
        assert_eq!(e.first_seen, t0);
        assert_eq!(e.last_seen, t0 + Duration::minutes(4));
    }

    /// Only a *directed* probe request may name a preferred network. A beacon's
    /// SSID is the network an access point is, not one somebody is looking for,
    /// and a broadcast probe names nothing - recording either as a preference
    /// would put the neighbours' own network names in a person's location
    /// history.
    #[test]
    fn only_directed_probe_requests_record_a_preferred_network() {
        let s = store();
        let t0 = Utc::now();

        let mut beacon = probe("b8:27:eb:00:00:01", "NeighbourNet", t0);
        if let Evidence::Wifi(w) = &mut beacon.evidence {
            w.frame = WifiFrame::Beacon;
        }
        beacon.key = DeviceKey::Address(Radio::Wifi, "b8:27:eb:00:00:01".parse().unwrap());
        s.record_sighting(&beacon).unwrap();

        let mut broadcast = probe("b2:00:00:00:00:02", "", t0);
        if let Evidence::Wifi(w) = &mut broadcast.evidence {
            w.ssid = None;
            w.directed_ssids.clear();
        }
        s.record_sighting(&broadcast).unwrap();

        assert!(
            s.probe_ssids_since(t0 - Duration::hours(1), 100).unwrap().is_empty(),
            "neither a beacon nor a broadcast probe states a preference"
        );
    }

    /// The window limits how much of a person's network list is ever shown, so
    /// it has to actually bound the result.
    #[test]
    fn probe_window_bounds_the_result_and_chatty_addresses_sort_first() {
        let s = store();
        let now = Utc::now();

        // Two networks, inside the window.
        for ssid in ["HomeNet", "WorkNet"] {
            s.record_sighting(&probe("b2:00:00:00:00:01", ssid, now)).unwrap();
        }
        // One network, inside the window.
        s.record_sighting(&probe("b2:00:00:00:00:02", "HomeNet", now)).unwrap();
        // One network, three hours ago.
        s.record_sighting(&probe("b2:00:00:00:00:03", "OldNet", now - Duration::hours(3)))
            .unwrap();

        let hour = s.probe_ssids_since(now - Duration::hours(1), 100).unwrap();
        assert_eq!(hour.len(), 2, "the three-hour-old address is outside the window");
        assert_eq!(hour[0].ssid_count(), 2, "the chatty address sorts first");
        assert_eq!(hour[0].address, "b2:00:00:00:00:01");
        assert_eq!(hour[1].ssid_count(), 1);

        let day = s.probe_ssids_since(now - Duration::days(1), 100).unwrap();
        assert_eq!(day.len(), 3, "a wider window reaches it");

        // A window in the future matches nothing rather than everything.
        assert!(s.probe_ssids_since(now + Duration::hours(1), 100).unwrap().is_empty());
    }

    /// `limit` caps addresses, not rows: a returned address must always carry
    /// its complete network list, because a truncated preferred-network list
    /// reads exactly like a complete one.
    #[test]
    fn the_limit_caps_addresses_and_never_truncates_a_network_list() {
        let s = store();
        let now = Utc::now();
        for a in 1..=3 {
            let addr = format!("b2:00:00:00:00:0{a}");
            for ssid in ["one", "two", "three"] {
                s.record_sighting(&probe(&addr, ssid, now)).unwrap();
            }
        }
        let probes = s.probe_ssids_since(now - Duration::hours(1), 2).unwrap();
        assert_eq!(probes.len(), 2, "two addresses");
        for p in &probes {
            assert_eq!(p.ssid_count(), 3, "each with its whole list intact");
        }
    }

    /// A universal address is resolved to a vendor; a randomised one never is.
    /// Both are derived from the six bytes rather than stored, so this pins that
    /// the derivation is wired up at all.
    #[test]
    fn a_universal_probing_address_resolves_to_a_vendor() {
        let s = store();
        let now = Utc::now();
        s.record_sighting(&probe("b8:27:eb:00:00:01", "HomeNet", now)).unwrap();
        let probes = s.probe_ssids_since(now - Duration::hours(1), 10).unwrap();
        assert_eq!(probes[0].mac_kind, "universal");
        assert!(
            probes[0].vendor.as_deref().unwrap_or("").to_lowercase().contains("raspberry"),
            "got {:?}",
            probes[0].vendor
        );
    }

    /// An SSID is attacker-controlled data arriving over the air, and it is
    /// stored and returned verbatim - escaping is the *renderer's* job, not the
    /// store's. This pins that the store neither mangles nor interprets it, so
    /// whatever escapes it for display works on exactly what was captured.
    #[test]
    fn a_hostile_ssid_round_trips_byte_for_byte() {
        let s = store();
        let now = Utc::now();
        let hostile = r#"<script>alert(1)</script> Dave's "net" <img onerror=alert(1)>"#;
        s.record_sighting(&probe("b2:00:00:00:00:01", hostile, now)).unwrap();
        let probes = s.probe_ssids_since(now - Duration::hours(1), 10).unwrap();
        assert_eq!(probes[0].ssids[0].ssid, hostile);
    }

    /// The one exception to byte-for-byte: PostgreSQL text cannot hold NUL, and
    /// a network name is anybody's to choose. Without the replacement, an SSID
    /// containing one would make the whole sighting fail to record, and the
    /// device that sent it would never appear at all.
    #[test]
    fn a_nul_byte_in_an_ssid_is_replaced_rather_than_losing_the_sighting() {
        let s = store();
        let now = Utc::now();
        let up = probe("b2:00:00:00:00:01", "Home\0Net", now);
        let key = up.key.as_string();
        s.record_sighting(&up).expect("a NUL in a network name must not stop the sighting");

        assert!(s.get_device(&key).unwrap().is_some(), "the device was recorded");
        let probes = s.probe_ssids_since(now - Duration::hours(1), 10).unwrap();
        assert_eq!(probes[0].ssids[0].ssid, "Home\u{FFFD}Net");
    }

    // ----------------------------------------------------- device flags

    /// All three flags are independently optional. A `None` must leave the
    /// column alone rather than clearing it, or setting one flag would silently
    /// clear another.
    #[test]
    fn each_device_flag_can_be_set_without_disturbing_the_others() {
        let s = store();
        let key = DeviceKey::Signature(Radio::Wifi, 0x1234);
        let k = key.as_string();
        s.record_sighting(&upsert(key.clone(), Utc::now(), -50)).unwrap();

        let row = |s: &Store| s.get_device(&k).unwrap().unwrap();
        assert_eq!(row(&s).label, None);
        assert!(!row(&s).ambient && !row(&s).ignored);

        s.set_device_flags(&k, Some("Hall TV"), None, None).unwrap();
        assert_eq!(row(&s).label.as_deref(), Some("Hall TV"));

        s.set_device_flags(&k, None, Some(true), None).unwrap();
        assert!(row(&s).ambient);
        assert_eq!(
            row(&s).label.as_deref(),
            Some("Hall TV"),
            "setting ambient must not clear the label"
        );

        s.set_device_flags(&k, None, None, Some(true)).unwrap();
        assert!(row(&s).ignored);
        assert!(row(&s).ambient, "setting ignored must not clear ambient");
        assert_eq!(row(&s).label.as_deref(), Some("Hall TV"));

        // Every flag reverses, so a mistake can be undone.
        s.set_device_flags(&k, None, Some(false), Some(false)).unwrap();
        assert!(!row(&s).ambient && !row(&s).ignored);
        assert_eq!(row(&s).label.as_deref(), Some("Hall TV"));

        // All-None is a no-op, not a wipe.
        s.set_device_flags(&k, None, None, None).unwrap();
        assert_eq!(row(&s).label.as_deref(), Some("Hall TV"));

        // An unknown key updates nothing and is not an error: a caller may hold
        // a key whose row has since gone.
        s.set_device_flags("wifi:sig:ffffffffffffffff", Some("ghost"), Some(true), Some(true))
            .unwrap();
        assert!(s.get_device("wifi:sig:ffffffffffffffff").unwrap().is_none());

        // A hostile label survives byte-for-byte; escaping is for whatever
        // displays it, and the store must not silently mangle it.
        let hostile = "<script>alert(1)</script> ' \" \\ ";
        s.set_device_flags(&k, Some(hostile), None, None).unwrap();
        assert_eq!(row(&s).label.as_deref(), Some(hostile));
    }

    // -------------------------------------------------- learn background

    /// Learning the background marks what is in range now, and nothing else.
    ///
    /// The `NOT IN (SELECT … person_devices)` clause is the interesting part:
    /// an enrolled device belongs to somebody, so it must never be filed as
    /// background.
    #[test]
    fn learning_the_background_spares_enrolled_infrastructure_and_stale_devices() {
        let s = store();
        let now = Utc::now();

        let ordinary = DeviceKey::Signature(Radio::Wifi, 0x1111);
        let enrolled = DeviceKey::Signature(Radio::Wifi, 0x2222);
        let infra = DeviceKey::Signature(Radio::Wifi, 0x3333);
        let stale = DeviceKey::Signature(Radio::Wifi, 0x4444);

        s.record_sighting(&upsert(ordinary.clone(), now, -50)).unwrap();
        s.record_sighting(&upsert(enrolled.clone(), now, -50)).unwrap();
        let mut beacon = upsert(infra.clone(), now, -50);
        beacon.infrastructure = true;
        s.record_sighting(&beacon).unwrap();
        s.record_sighting(&upsert(stale.clone(), now - Duration::days(2), -50))
            .unwrap();

        let dana = s.create_person("Dana", false).unwrap();
        s.link_device(dana, &enrolled.as_string(), 1.0).unwrap();

        let marked = s.mark_all_ambient(now - Duration::hours(1)).unwrap();
        assert_eq!(
            marked, 1,
            "only the unenrolled, non-infrastructure, recently-seen device"
        );

        let ambient = |k: &DeviceKey| s.get_device(&k.as_string()).unwrap().unwrap().ambient;
        assert!(ambient(&ordinary), "an ordinary background device is learned");
        assert!(
            !ambient(&enrolled),
            "an enrolled device must never be filed as background"
        );
        assert!(!ambient(&infra), "infrastructure is inventoried, not learned");
        assert!(!ambient(&stale), "a device outside the window is not in range now");

        // Running it twice is idempotent, and the count is honest: the second
        // pass learned nothing, so it reports nothing. That is what the
        // `NOT ambient` guard is for.
        assert_eq!(
            s.mark_all_ambient(now - Duration::hours(1)).unwrap(),
            0,
            "a second pass learns nothing and must say so"
        );
        assert!(ambient(&ordinary), "and leaves the first pass's work in place");
        assert!(!ambient(&enrolled), "a second pass must not capture the enrolled device");

        // Unlinking then re-learning does pick the device up: enrolment is the
        // only thing that was protecting it.
        assert!(
            s.unlink_device(dana, &enrolled.as_string()).unwrap(),
            "the link existed, so unlinking reports that it did something"
        );
        assert!(!ambient(&enrolled), "still background-free before the re-run");
        assert_eq!(
            s.mark_all_ambient(now - Duration::hours(1)).unwrap(),
            1,
            "exactly the one device that just became eligible"
        );
        assert!(
            ambient(&enrolled),
            "once unlinked, the device is background like any other"
        );
    }

    /// The count shown beside a device must be 1 for an address-keyed device,
    /// not "every address that ever shared its degenerate signature", or a
    /// person would appear to own far more addresses than they do.
    #[test]
    fn an_address_keyed_device_reports_one_address_not_its_signature_peers() {
        let s = store();
        let now = Utc::now();
        for addr in ["b8:27:eb:00:00:01", "b8:27:eb:00:00:02", "b8:27:eb:00:00:03"] {
            let mut up = probe(addr, "SomeNet", now);
            up.key = DeviceKey::Address(Radio::Wifi, addr.parse().unwrap());
            up.signature = 0xdead_beef;
            s.record_sighting(&up).unwrap();
        }
        let key = DeviceKey::Address(Radio::Wifi, "b8:27:eb:00:00:01".parse().unwrap());
        assert_eq!(
            s.get_device(&key.as_string()).unwrap().unwrap().address_count,
            1,
            "an address-keyed device has one address: its own"
        );

        let pid = s.create_person("Sam", true).unwrap();
        s.link_device(pid, &key.as_string(), 1.0).unwrap();
        assert_eq!(s.list_persons().unwrap()[0].devices[0].address_count, 1);

        // A signature-keyed device still counts its real rotations.
        let sig = DeviceKey::Signature(Radio::Wifi, 0x1234);
        for addr in ["b2:00:00:00:00:01", "b2:00:00:00:00:02"] {
            let mut up = upsert(sig.clone(), now, -50);
            up.address = addr.to_string();
            s.record_sighting(&up).unwrap();
        }
        assert_eq!(
            s.get_device(&sig.as_string()).unwrap().unwrap().address_count,
            2,
            "a fingerprint identity still reports what it rotated through"
        );

        // Nor is it credited with the address of a device that has the same
        // fingerprint but a fixed address.
        let fixed = "b8:27:eb:00:00:09";
        let mut up = upsert(DeviceKey::Address(Radio::Wifi, fixed.parse().unwrap()), now, -50);
        up.address = fixed.into();
        up.mac_kind = MacKind::Universal;
        s.record_sighting(&up).unwrap();
        assert_eq!(s.get_device(&sig.as_string()).unwrap().unwrap().address_count, 2);
    }

    /// `ROTATING_ADDRESS` spells out in SQL what `is_stable_identifier` decides
    /// in Rust, so the two have to agree on every kind of address.
    #[test]
    fn the_sql_for_rotating_addresses_matches_the_address_kinds() {
        let s = store();
        for kind in [
            MacKind::Universal,
            MacKind::RandomWifi,
            MacKind::BleStaticRandom,
            MacKind::BleResolvablePrivate,
            MacKind::BleNonResolvable,
        ] {
            let sql = format!("SELECT {ROTATING_ADDRESS} FROM (SELECT $1::TEXT AS mac_kind) ar");
            let rotates: bool = s.db(|c| Ok(c.query_one(&sql, &[&kind.as_str()])?.get(0))).unwrap();
            assert_eq!(rotates, !kind.is_stable_identifier(), "{kind:?}");
        }
    }
}
