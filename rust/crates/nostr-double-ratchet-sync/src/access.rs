use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What this device lets each other device of the same person read, and what it takes
/// from them. Keep it with the private state: forgetting it only means asking again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAccess {
    #[serde(default)]
    devices: BTreeMap<String, Known>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    /// When this device first saw the other one.
    since: u64,
    /// This device had nothing yet, so the other one is where the history comes from.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    earlier: bool,
    /// When it wrote its latest hello. With one, it runs this app and can use an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    heard: Option<u64>,
    /// It lets this device read everything it has.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    open: bool,
    /// The person's answer about sending it what came before `since`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared: Option<bool>,
}

impl DeviceAccess {
    /// Follows the signed device list. `others` leaves out this device; `empty` says this
    /// device has no history of its own yet, so a device it sees now is trusted to fill it.
    /// Returns whether anything changed.
    pub fn follow(&mut self, others: &[String], empty: bool, now: u64) -> bool {
        let before = self.clone();
        self.devices.retain(|device, _| others.contains(device));
        for device in others {
            self.devices.entry(device.clone()).or_insert(Known {
                since: now,
                earlier: empty,
                heard: None,
                open: false,
                shared: None,
            });
        }
        *self != before
    }

    /// The device said hello at `at`, in milliseconds by its own clock, and lets this one ask
    /// for records from `since` on. Messages can overtake each other: on `false` the hello is
    /// older than the last one, or not from a listed device, and must not be handled.
    #[must_use]
    pub fn heard(&mut self, device: &str, since: u64, at: u64) -> bool {
        self.devices.get_mut(device).is_some_and(|known| {
            let current = known.heard.is_none_or(|last| at >= last);
            if current {
                known.heard = Some(at);
                known.open = since == 0;
            }
            current
        })
    }

    /// When this device first saw `device`. What it sends from before that is history, not
    /// news, so an app can save it without alerting anyone.
    #[must_use]
    pub fn since(&self, device: &str) -> Option<u64> {
        self.devices.get(device).map(|known| known.since)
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
            .filter(|(_, known)| known.heard.is_some() && !known.earlier && known.shared.is_none())
            .map(|(device, known)| (device.as_str(), known.since))
            .collect()
    }

    /// Devices that were refused earlier history. The person may still change their mind.
    #[must_use]
    pub fn declined(&self) -> Vec<&str> {
        self.devices
            .iter()
            .filter(|(_, known)| known.shared == Some(false))
            .map(|(device, _)| device.as_str())
            .collect()
    }

    /// Whether earlier history is still to come: another device was here before this one,
    /// and none of those has opened its history yet.
    #[must_use]
    pub fn waiting(&self) -> bool {
        let mut earlier = self.devices.values().filter(|known| known.earlier);
        let some = earlier.clone().next().is_some();
        some && earlier.all(|known| !known.open)
    }

    /// The person's answer. Returns whether the device is on the list.
    pub fn answer(&mut self, device: &str, share: bool) -> bool {
        self.devices
            .get_mut(device)
            .map(|known| known.shared = Some(share))
            .is_some()
    }
}
