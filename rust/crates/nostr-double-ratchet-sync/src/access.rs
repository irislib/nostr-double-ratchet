use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What this device lets each other device of the same person read, and what it takes
/// from them. Keep it with the private state: forgetting it only means asking again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAccess {
    #[serde(default)]
    started: bool,
    #[serde(default)]
    devices: BTreeMap<String, Known>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    /// When this device first saw the other one.
    since: u64,
    /// It was there before this device was, so it is where the history comes from.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    earlier: bool,
    /// It has said hello, so it runs this app and can use an answer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    heard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared: Option<bool>,
}

impl DeviceAccess {
    /// Follows the signed device list. `others` leaves out this device; `empty` says this
    /// device has no history of its own yet. Returns whether anything changed.
    pub fn follow(&mut self, others: &[String], empty: bool, now: u64) -> bool {
        let before = self.clone();
        let joining = !self.started && empty;
        self.started = true;
        self.devices.retain(|device, _| others.contains(device));
        for device in others {
            self.devices.entry(device.clone()).or_insert(Known {
                since: now,
                earlier: joining,
                heard: false,
                shared: None,
            });
        }
        *self != before
    }

    /// The device said hello. Returns whether that is news.
    pub fn heard(&mut self, device: &str) -> bool {
        self.devices
            .get_mut(device)
            .is_some_and(|known| !std::mem::replace(&mut known.heard, true))
    }

    /// The earliest record this device hands to `device`, or `None` when it is not on the list.
    #[must_use]
    pub fn grants(&self, device: &str) -> Option<u64> {
        let known = self.devices.get(device)?;
        Some(if known.shared == Some(true) {
            0
        } else {
            known.since
        })
    }

    /// The earliest record this device takes from `device`.
    #[must_use]
    pub fn accepts(&self, device: &str) -> Option<u64> {
        let known = self.devices.get(device)?;
        let trusted = known.earlier || known.shared == Some(true);
        Some(if trusted { 0 } else { known.since })
    }

    /// Newer devices that could use earlier history and that nobody has decided about.
    /// Each comes with the time before which it gets nothing.
    #[must_use]
    pub fn asking(&self) -> Vec<(&str, u64)> {
        self.devices
            .iter()
            .filter(|(_, known)| known.heard && !known.earlier && known.shared.is_none())
            .map(|(device, known)| (device.as_str(), known.since))
            .collect()
    }

    /// Devices that were here before this one, so earlier history can come from them.
    #[must_use]
    pub fn earlier(&self) -> Vec<&str> {
        self.devices
            .iter()
            .filter(|(_, known)| known.earlier)
            .map(|(device, _)| device.as_str())
            .collect()
    }

    /// The person's answer. Returns whether the device is on the list.
    pub fn answer(&mut self, device: &str, share: bool) -> bool {
        self.devices
            .get_mut(device)
            .map(|known| known.shared = Some(share))
            .is_some()
    }
}
