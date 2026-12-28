//! Test fixtures shared by every module's tests.

use chrono::{DateTime, SubsecRound, Utc};
use sentinel_core::fingerprint::{DeviceKey, Evidence, Radio, WifiEvidence, WifiFrame};
use sentinel_core::mac::{MacAddr, MacKind};

use crate::{DeviceUpsert, Store};

/// A fresh, empty database. See [`Store::open_temporary`].
pub fn store() -> Store {
    Store::open_temporary().unwrap()
}

/// Now, to the microsecond. PostgreSQL keeps microseconds and the clock has
/// nanoseconds, so a test that compares a stored timestamp for equality has
/// to start from one PostgreSQL can represent.
pub fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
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

/// One probe request naming one network, from one address, the way the
/// 802.11 parser actually produces them.
pub fn probe(address: &str, ssid: &str, ts: DateTime<Utc>) -> DeviceUpsert {
    let evidence = WifiEvidence {
        frame: WifiFrame::ProbeRequest,
        ssid: Some(ssid.to_string()),
        directed_ssids: vec![ssid.to_string()],
        ie_order: vec![0, 1, 50, 45, 127, 221],
        vendor_ouis: vec![[0x00, 0x17, 0xf2]],
        rates: vec![0x02, 0x04, 0x0b, 0x16],
        caps: vec![0x2d, 0x40],
        ..Default::default()
    };
    let mac: MacAddr = address.parse().unwrap();
    let kind = MacKind::classify_wifi(&mac);
    let signature = evidence.signature();
    DeviceUpsert {
        // Exactly what `derive_key` would produce: the SSID is inside the
        // signature, so a different network means a different device row.
        key: if kind.is_stable_identifier() {
            DeviceKey::Address(Radio::Wifi, mac)
        } else {
            DeviceKey::Signature(Radio::Wifi, signature)
        },
        address: address.to_string(),
        mac_kind: kind,
        signature,
        vendor: None,
        model: None,
        summary: format!("probe for {ssid}"),
        evidence: Evidence::Wifi(evidence),
        ts,
        rssi: Some(-50),
        channel: Some(6),
        infrastructure: false,
        ambient: false,
        log_raw: true,
    }
}
