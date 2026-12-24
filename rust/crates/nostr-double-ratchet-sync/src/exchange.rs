use crate::packet::{hex, id_bytes, unhex, Entry, Packet, Window, MAX_IDS};
use nostr_pubsub_reconcile::{Filter, Limits as CompareLimits, Record, Session};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Clocks of two devices may differ this much.
const SKEW: u64 = 300;

/// What an app plugs in. Every call names the other device, so an app can leave a
/// record out for one device and not for another.
pub trait Host {
    /// Whether the device is still on the person's signed device list.
    fn authorized(&self, device: &str) -> bool;
    /// The earliest record this device may ask for.
    fn grants(&self, device: &str) -> u64;
    /// The earliest record to take from this device. Raise it for a scope that this device
    /// keeps for a limited time, so that what it deleted is not sent again.
    fn accepts(&self, device: &str, scope: &str) -> u64;
    fn list(&self, device: &str, scope: &str, window: Window) -> Vec<Entry>;
    /// The records behind `ids`; leaving one out withholds it.
    fn load(&self, device: &str, scope: &str, ids: &[String]) -> Vec<Value>;
    /// Checks a received record and works out its identity from its contents.
    fn identify(&self, scope: &str, record: &Value) -> Option<Entry>;
    /// Stores checked records and returns how many were news.
    fn save(&mut self, device: &str, scope: &str, records: Vec<Value>) -> usize;
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest list compared in one go. A longer one is split by identity.
    pub records: usize,
    /// Keeps a packet, encrypted and encoded, under what message servers accept.
    pub packet_bytes: usize,
    /// One record alone may take this much; a larger one is withheld, because a message
    /// server that refuses its packet would hold up everything after it.
    pub record_bytes: usize,
    pub frame_bytes: usize,
    /// How many requests of 32 records wait for an answer at once.
    pub requests: usize,
    /// Seconds without an answer before asking again.
    pub retry_after: u64,
    pub retries: u8,
    /// Seconds an idle answer is kept ready for the other device.
    pub keep: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            records: 100_000,
            packet_bytes: 16 * 1024,
            record_bytes: 22 * 1024,
            frame_bytes: 8 * 1024,
            requests: 4,
            retry_after: 20,
            retries: 3,
            keep: 300,
        }
    }
}

/// How far copying from another device has come.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub running: bool,
    pub received: usize,
    /// Compared to the end, with nothing withheld.
    pub complete: bool,
    pub since: u64,
}

struct Asking {
    session: String,
    window: Window,
    prefix: String,
    prefixes: VecDeque<String>,
    engine: Session,
    compared: bool,
    missing: VecDeque<String>,
    requested: BTreeSet<String>,
    seen: BTreeSet<String>,
    withheld: bool,
    received: usize,
    active: u64,
    retries: u8,
}

struct Answering {
    session: String,
    engine: Session,
    offered: BTreeMap<String, u64>,
    given: BTreeSet<String>,
    since: u64,
    active: u64,
}

type Key = (String, String);

/// Compares and copies records between this device and the person's other ones.
pub struct DeviceSync {
    scopes: Vec<String>,
    limits: Limits,
    asking: BTreeMap<Key, Asking>,
    answering: BTreeMap<Key, Answering>,
    outcomes: BTreeMap<Key, Outcome>,
}

impl DeviceSync {
    pub fn new<S: Into<String>>(scopes: impl IntoIterator<Item = S>, limits: Limits) -> Self {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
            limits,
            asking: BTreeMap::new(),
            answering: BTreeMap::new(),
            outcomes: BTreeMap::new(),
        }
    }

    /// Say hello when the app starts, comes back after a break, or a grant changes.
    #[must_use]
    pub fn hello(&self, host: &impl Host, device: &str, ask: bool) -> Packet {
        Packet::Hello {
            v: 1,
            since: host.grants(device),
            scopes: self.scopes.clone(),
            ask,
        }
    }

    #[must_use]
    pub fn outcome(&self, device: &str, scope: &str) -> Outcome {
        self.outcomes
            .get(&(device.to_owned(), scope.to_owned()))
            .copied()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn running(&self) -> bool {
        !self.asking.is_empty()
    }

    /// Drops everything under way with a device, for example when it left the list.
    pub fn forget(&mut self, device: &str) {
        self.asking.retain(|(other, _), _| other != device);
        self.answering.retain(|(other, _), _| other != device);
        self.outcomes.retain(|(other, _), _| other != device);
    }

    /// Handles a packet and returns what to send back to the same device.
    pub fn receive(
        &mut self,
        host: &mut impl Host,
        device: &str,
        packet: Packet,
        now: u64,
    ) -> Vec<Packet> {
        if !host.authorized(device) {
            self.forget(device);
            return Vec::new();
        }
        match packet {
            Packet::Hello {
                since, scopes, ask, ..
            } => {
                let mut out = Vec::new();
                if ask {
                    out.push(self.hello(host, device, false));
                }
                for scope in self.scopes.clone() {
                    if scopes.contains(&scope) {
                        let since = since.max(host.accepts(device, &scope));
                        out.extend(self.ask(host, device, &scope, since, now));
                    }
                }
                out
            }
            Packet::HistoryOpen {
                session,
                scope,
                since,
                until,
                prefix,
                frame,
                ..
            } => {
                let window = Window { since, until };
                let prefix = prefix.unwrap_or_default();
                self.answer(host, device, scope, session, window, &prefix, &frame, now)
            }
            Packet::HistoryFrame { session, frame, .. } => {
                self.frame(host, device, &session, &frame, now)
            }
            Packet::HistoryNeed { session, ids, .. } => {
                self.give(host, device, &session, &ids, now)
            }
            Packet::HistoryRecords {
                session,
                records,
                requested,
                ..
            } => self.take(host, device, &session, records, &requested, now),
            Packet::HistoryOverflow { session, .. } => self.split(host, device, &session, now),
            Packet::HistoryDone { session, .. } => {
                self.answering
                    .retain(|(other, _), state| other != device || state.session != session);
                Vec::new()
            }
        }
    }

    /// Asks again where an answer got lost and drops what went quiet. Call it now and then
    /// while [`Self::running`], and before showing an outcome.
    pub fn poll(&mut self, host: &mut impl Host, now: u64) -> Vec<(String, Packet)> {
        let keep = self.limits.keep;
        self.answering
            .retain(|_, state| now.saturating_sub(state.active) < keep);
        let quiet: Vec<Key> = self
            .asking
            .iter()
            .filter(|(_, state)| now.saturating_sub(state.active) >= self.limits.retry_after)
            .map(|(key, _)| key.clone())
            .collect();
        let mut out = Vec::new();
        for key in quiet {
            let Some(state) = self.asking.remove(&key) else {
                continue;
            };
            if !host.authorized(&key.0) || state.retries >= self.limits.retries {
                let outcome = self.outcomes.entry(key).or_default();
                outcome.running = false;
                continue;
            }
            let mut prefixes = state.prefixes;
            prefixes.push_front(state.prefix);
            let run = Run {
                since: state.window.since,
                prefixes,
                received: state.received,
                withheld: state.withheld,
                retries: state.retries + 1,
            };
            let packets = self.open(host, &key, run, now);
            out.extend(packets.into_iter().map(|packet| (key.0.clone(), packet)));
        }
        out
    }

    fn ask(
        &mut self,
        host: &impl Host,
        device: &str,
        scope: &str,
        since: u64,
        now: u64,
    ) -> Vec<Packet> {
        let key = (device.to_owned(), scope.to_owned());
        if let Some(state) = self.asking.get(&key) {
            // Two devices that start together both say hello and both answer: once is enough.
            // A different start means the other device changed or corrected what it grants.
            if state.window.since == since && now.saturating_sub(state.active) < 5 {
                return Vec::new();
            }
            self.asking.remove(&key);
        }
        let run = Run {
            since,
            prefixes: VecDeque::from([String::new()]),
            received: 0,
            withheld: false,
            retries: 0,
        };
        self.open(host, &key, run, now)
    }

    fn open(&mut self, host: &impl Host, key: &Key, mut run: Run, now: u64) -> Vec<Packet> {
        let window = Window {
            since: run.since,
            until: now.saturating_add(SKEW).max(run.since),
        };
        while let Some(prefix) = run.prefixes.pop_front() {
            let entries = listed(host, &key.0, &key.1, window, &prefix);
            let Ok(mut engine) = self.engine(&entries, window) else {
                if !split(&mut run.prefixes, &prefix) {
                    break;
                }
                continue;
            };
            let Ok(frame) = engine.initiate_fingerprint_first() else {
                break;
            };
            let session = hex(&rand::random::<[u8; 16]>());
            let packet = Packet::HistoryOpen {
                v: 1,
                session: session.clone(),
                scope: key.1.clone(),
                since: window.since,
                until: window.until,
                prefix: (!prefix.is_empty()).then(|| prefix.clone()),
                frame: hex(&frame),
            };
            self.outcomes.insert(
                key.clone(),
                Outcome {
                    running: true,
                    received: run.received,
                    complete: false,
                    since: window.since,
                },
            );
            self.asking.insert(
                key.clone(),
                Asking {
                    session,
                    window,
                    prefix,
                    prefixes: run.prefixes,
                    engine,
                    compared: false,
                    missing: VecDeque::new(),
                    requested: BTreeSet::new(),
                    seen: BTreeSet::new(),
                    withheld: run.withheld,
                    received: run.received,
                    active: now,
                    retries: run.retries,
                },
            );
            return vec![packet];
        }
        self.outcomes.entry(key.clone()).or_default().running = false;
        Vec::new()
    }

    fn engine(&self, entries: &[Entry], window: Window) -> Result<Session, String> {
        Session::new(
            entries.iter().filter_map(|entry| {
                Some(Record {
                    id: id_bytes(&entry.id)?,
                    timestamp: entry.at,
                })
            }),
            Filter {
                since: window.since,
                until: window.until,
            },
            CompareLimits {
                max_records: self.limits.records,
                max_frame_bytes: self.limits.frame_bytes,
                max_rounds: 256,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn answer(
        &mut self,
        host: &impl Host,
        device: &str,
        scope: String,
        session: String,
        window: Window,
        prefix: &str,
        frame: &str,
        now: u64,
    ) -> Vec<Packet> {
        if !self.scopes.contains(&scope) || window.until > now.saturating_add(2 * SKEW) {
            return Vec::new();
        }
        if window.since < host.grants(device) {
            // It asks for more than it may have: tell it where its share begins.
            return vec![self.hello(host, device, false)];
        }
        let entries = listed(host, device, &scope, window, prefix);
        let Ok(mut engine) = self.engine(&entries, window) else {
            return vec![Packet::HistoryOverflow { v: 1, session }];
        };
        let Some(reply) = unhex(frame).and_then(|frame| engine.respond(&frame).ok()) else {
            return Vec::new();
        };
        self.answering.insert(
            (device.to_owned(), scope),
            Answering {
                session: session.clone(),
                engine,
                offered: entries
                    .into_iter()
                    .map(|entry| (entry.id, entry.at))
                    .collect(),
                given: BTreeSet::new(),
                since: window.since,
                active: now,
            },
        );
        vec![Packet::HistoryFrame {
            v: 1,
            session,
            frame: hex(&reply),
        }]
    }

    fn frame(
        &mut self,
        host: &mut impl Host,
        device: &str,
        session: &str,
        frame: &str,
        now: u64,
    ) -> Vec<Packet> {
        let Some(bytes) = unhex(frame) else {
            return Vec::new();
        };
        if let Some(state) = find(&mut self.answering, device, |s| s.session == session) {
            state.1.active = now;
            return match state.1.engine.respond(&bytes) {
                Ok(reply) => vec![Packet::HistoryFrame {
                    v: 1,
                    session: session.to_owned(),
                    frame: hex(&reply),
                }],
                Err(_) => Vec::new(),
            };
        }
        let Some((key, state)) = find(&mut self.asking, device, |s| s.session == session) else {
            return Vec::new();
        };
        // A repeated frame would confuse the comparison; a lost one is asked for again.
        if state.compared {
            return Vec::new();
        }
        let Ok(step) = state.engine.reconcile(&bytes) else {
            return Vec::new();
        };
        state.active = now;
        state.compared = step.next.is_none();
        for id in step.need.iter().map(|id| hex(id)) {
            if id.starts_with(&state.prefix) && state.seen.insert(id.clone()) {
                state.missing.push_back(id);
            }
        }
        match step.next {
            Some(next) => vec![Packet::HistoryFrame {
                v: 1,
                session: session.to_owned(),
                frame: hex(&next),
            }],
            None => self.advance(host, &key, now),
        }
    }

    /// Asks for the next records, or finishes this list and starts the next.
    fn advance(&mut self, host: &impl Host, key: &Key, now: u64) -> Vec<Packet> {
        let limits = self.limits;
        let Some(state) = self.asking.get_mut(key) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while !state.missing.is_empty()
            && state.requested.len() + MAX_IDS <= limits.requests * MAX_IDS
        {
            let count = state.missing.len().min(MAX_IDS);
            let ids: Vec<_> = state.missing.drain(..count).collect();
            state.requested.extend(ids.iter().cloned());
            out.push(Packet::HistoryNeed {
                v: 1,
                session: state.session.clone(),
                ids,
            });
        }
        if !state.compared || !state.missing.is_empty() || !state.requested.is_empty() {
            return out;
        }
        out.push(Packet::HistoryDone {
            v: 1,
            session: state.session.clone(),
        });
        let Some(state) = self.asking.remove(key) else {
            return out;
        };
        if !state.prefixes.is_empty() {
            let run = Run {
                since: state.window.since,
                prefixes: state.prefixes,
                received: state.received,
                withheld: state.withheld,
                retries: 0,
            };
            out.extend(self.open(host, key, run, now));
            return out;
        }
        self.outcomes.insert(
            key.clone(),
            Outcome {
                running: false,
                received: state.received,
                complete: !state.withheld,
                since: state.window.since,
            },
        );
        out
    }

    fn give(
        &mut self,
        host: &impl Host,
        device: &str,
        session: &str,
        ids: &[String],
        now: u64,
    ) -> Vec<Packet> {
        let limits = self.limits;
        let Some((key, state)) = find(&mut self.answering, device, |s| s.session == session) else {
            return Vec::new();
        };
        let known = ids
            .iter()
            .all(|id| state.offered.contains_key(id) && !state.given.contains(id));
        // What was allowed when the session opened may have been taken back since.
        if !known || state.since < host.grants(device) {
            self.answering.remove(&key);
            return Vec::new();
        }
        state.active = now;
        state.given.extend(ids.iter().cloned());
        let mut open: BTreeSet<&String> = ids.iter().collect();
        let mut out: Vec<Packet> = Vec::new();
        let (mut records, mut settled, mut size) = (Vec::new(), Vec::new(), 0);
        let mut flush = |records: &mut Vec<Value>, settled: &mut Vec<String>, size: &mut usize| {
            if !settled.is_empty() {
                out.push(Packet::HistoryRecords {
                    v: 1,
                    session: session.to_owned(),
                    records: std::mem::take(records),
                    requested: std::mem::take(settled),
                });
                *size = 0;
            }
        };
        for record in host.load(device, &key.1, ids) {
            let Some(entry) = host.identify(&key.1, &record) else {
                continue;
            };
            let bytes = record.to_string().len();
            if bytes > limits.record_bytes
                || state.offered.get(&entry.id) != Some(&entry.at)
                || !open.remove(&entry.id)
            {
                continue;
            }
            // An identity takes about 70 bytes next to the record it belongs to.
            if size + bytes + 70 > limits.packet_bytes - 200 {
                flush(&mut records, &mut settled, &mut size);
            }
            size += bytes + 70;
            records.push(record);
            settled.push(entry.id);
        }
        settled.extend(open.into_iter().cloned());
        flush(&mut records, &mut settled, &mut size);
        out
    }

    fn take(
        &mut self,
        host: &mut impl Host,
        device: &str,
        session: &str,
        records: Vec<Value>,
        requested: &[String],
        now: u64,
    ) -> Vec<Packet> {
        let Some((key, state)) = find(&mut self.asking, device, |s| s.session == session) else {
            return Vec::new();
        };
        if !requested.iter().all(|id| state.requested.contains(id)) {
            return Vec::new();
        }
        let floor = state.window.since.max(host.accepts(device, &key.1));
        let window = Window {
            since: floor,
            until: state.window.until,
        };
        let mut fresh = BTreeSet::new();
        let count = records.len();
        let records: Vec<_> = records
            .into_iter()
            .filter(|record| {
                host.identify(&key.1, record).is_some_and(|entry| {
                    window.contains(entry.at)
                        && requested.contains(&entry.id)
                        && fresh.insert(entry.id)
                })
            })
            .collect();
        state.withheld |= records.len() < requested.len() || records.len() < count;
        for id in requested {
            state.requested.remove(id);
        }
        state.active = now;
        state.retries = 0;
        if !records.is_empty() {
            state.received += host.save(device, &key.1, records);
        }
        let received = state.received;
        if let Some(outcome) = self.outcomes.get_mut(&key) {
            outcome.received = received;
        }
        self.advance(host, &key, now)
    }

    fn split(&mut self, host: &impl Host, device: &str, session: &str, now: u64) -> Vec<Packet> {
        let Some((key, _)) = find(&mut self.asking, device, |s| s.session == session) else {
            return Vec::new();
        };
        let Some(mut state) = self.asking.remove(&key) else {
            return Vec::new();
        };
        if !split(&mut state.prefixes, &state.prefix) {
            self.outcomes.entry(key).or_default().running = false;
            return Vec::new();
        }
        let run = Run {
            since: state.window.since,
            prefixes: state.prefixes,
            received: state.received,
            withheld: state.withheld,
            retries: 0,
        };
        self.open(host, &key, run, now)
    }
}

struct Run {
    since: u64,
    prefixes: VecDeque<String>,
    received: usize,
    withheld: bool,
    retries: u8,
}

fn listed(host: &impl Host, device: &str, scope: &str, window: Window, prefix: &str) -> Vec<Entry> {
    host.list(device, scope, window)
        .into_iter()
        .filter(|entry| window.contains(entry.at) && entry.id.starts_with(prefix))
        .collect()
}

fn split(prefixes: &mut VecDeque<String>, prefix: &str) -> bool {
    if prefix.len() >= 8 || prefixes.len() + 16 > 1024 {
        return false;
    }
    for digit in "0123456789abcdef".chars().rev() {
        prefixes.push_front(format!("{prefix}{digit}"));
    }
    true
}

fn find<'a, T>(
    states: &'a mut BTreeMap<Key, T>,
    device: &str,
    matches: impl Fn(&T) -> bool,
) -> Option<(Key, &'a mut T)> {
    states
        .iter_mut()
        .find(|((other, _), state)| other == device && matches(state))
        .map(|(key, state)| (key.clone(), state))
}
