//! Test fixtures shared by every module's tests.

use chrono::{DateTime, Utc};
use sentinel_core::fingerprint::{DeviceKey, Evidence, WifiEvidence, WifiFrame};
use sentinel_core::mac::MacKind;

use crate::{DeviceUpsert, Store};

/// A fresh, empty database. See [`Store::open_temporary`].
pub fn store() -> Store {
    Store::open_temporary().unwrap()
}

pub fn upsert(key: DeviceKey, ts: DateTime<Utc>, rssi: i8) -> DeviceUpsert {
    DeviceUpsert {
        key,
        address: "b2:11:22:33:44:55".into(),
        mac_kind: MacKind::RandomWifi,
        signature: 0x1234,
        vendor: None,
        model: None,
        summary: "probe".into(),
        evidence: Evidence::Wifi(WifiEvidence {
            frame: WifiFrame::ProbeRequest,
            ..Default::default()
        }),
        ts,
        rssi: Some(rssi),
        channel: Some(6),
        infrastructure: false,
        ambient: false,
        log_raw: true,
    }
}
