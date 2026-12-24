use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Inner kind for apps that carry packets in double-ratchet messages. Clients that
/// do not know it ignore it, so a packet never shows up as something a person wrote.
pub const DEVICE_SYNC_KIND: u32 = 10470;

pub(crate) const MAX_IDS: usize = 32;
const MAX_SCOPES: usize = 16;

/// One record as the two devices compare it: its SHA-256 identity in lowercase hex
/// and a time in seconds that belongs to that identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub id: String,
    pub at: u64,
}

/// Inclusive times, in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub since: u64,
    pub until: u64,
}

impl Window {
    #[must_use]
    pub fn contains(self, at: u64) -> bool {
        at >= self.since && at <= self.until
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Packet {
    /// "You may ask me for records from `since` on." With `ask`, also "what about you?"
    Hello {
        v: u8,
        since: u64,
        scopes: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        ask: bool,
    },
    HistoryOpen {
        v: u8,
        session: String,
        scope: String,
        since: u64,
        until: u64,
        /// Compares only identities that start like this, when a list is too long at once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        frame: String,
    },
    HistoryFrame {
        v: u8,
        session: String,
        frame: String,
    },
    HistoryNeed {
        v: u8,
        session: String,
        ids: Vec<String>,
    },
    /// `requested` names the asked-for records this packet settles, sent or withheld.
    HistoryRecords {
        v: u8,
        session: String,
        records: Vec<Value>,
        requested: Vec<String>,
    },
    HistoryOverflow {
        v: u8,
        session: String,
    },
    HistoryDone {
        v: u8,
        session: String,
    },
}

impl Packet {
    /// Reads a packet from another device. Anything malformed or of a later version is `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let packet: Self = serde_json::from_str(text).ok()?;
        packet.valid().then_some(packet)
    }

    fn valid(&self) -> bool {
        let session_ok = |session: &str| session.len() == 32 && is_hex(session);
        match self {
            Self::Hello {
                v, since, scopes, ..
            } => {
                *v == 1
                    && safe(*since)
                    && scopes.len() <= MAX_SCOPES
                    && scopes.iter().all(|scope| scope_ok(scope))
            }
            Self::HistoryOpen {
                v,
                session,
                scope,
                since,
                until,
                prefix,
                frame,
            } => {
                *v == 1
                    && session_ok(session)
                    && scope_ok(scope)
                    && safe(*until)
                    && since <= until
                    && prefix
                        .as_deref()
                        .is_none_or(|p| (1..=64).contains(&p.len()) && is_hex(p))
                    && frame_ok(frame)
            }
            Self::HistoryFrame { v, session, frame } => {
                *v == 1 && session_ok(session) && frame_ok(frame)
            }
            Self::HistoryNeed { v, session, ids } => {
                *v == 1 && session_ok(session) && !ids.is_empty() && ids_ok(ids)
            }
            Self::HistoryRecords {
                v,
                session,
                records,
                requested,
            } => {
                *v == 1
                    && session_ok(session)
                    && records.len() <= requested.len()
                    && !requested.is_empty()
                    && ids_ok(requested)
            }
            Self::HistoryOverflow { v, session } | Self::HistoryDone { v, session } => {
                *v == 1 && session_ok(session)
            }
        }
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// JavaScript peers count in doubles.
fn safe(value: u64) -> bool {
    value <= 9_007_199_254_740_991
}
fn scope_ok(scope: &str) -> bool {
    (1..=32).contains(&scope.len()) && scope.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}
fn frame_ok(frame: &str) -> bool {
    !frame.is_empty() && frame.len() <= 131_072 && frame.len().is_multiple_of(2) && is_hex(frame)
}
fn ids_ok(ids: &[String]) -> bool {
    ids.len() <= MAX_IDS
        && ids.iter().all(|id| id.len() == 64 && is_hex(id))
        && ids.iter().collect::<std::collections::BTreeSet<_>>().len() == ids.len()
}
pub(crate) fn is_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}
pub(crate) fn unhex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !is_hex(value) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).ok())
        .collect()
}
pub(crate) fn id_bytes(id: &str) -> Option<[u8; 32]> {
    unhex(id)?.try_into().ok()
}
