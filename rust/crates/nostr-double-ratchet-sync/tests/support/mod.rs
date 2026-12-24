#![allow(dead_code)]
use nostr_double_ratchet_sync::{DeviceAccess, DeviceSync, Entry, Host, Limits, Packet, Window};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

pub fn note(at: u64, text: &str) -> (String, Value) {
    let record = json!({"at": at, "text": text});
    let id = Sha256::digest(json!(["note", at, text]).to_string().as_bytes());
    (id.iter().map(|b| format!("{b:02x}")).collect(), record)
}

pub struct Device {
    pub name: String,
    pub notes: BTreeMap<String, Value>,
    pub access: DeviceAccess,
    pub removed: BTreeSet<String>,
    /// This device deletes notes from before this time.
    pub keeps_from: u64,
    hellos: u64,
    pub sync: DeviceSync,
}

/// The device without its `sync`, so both can be borrowed at once.
struct Shelf<'a> {
    notes: &'a mut BTreeMap<String, Value>,
    access: &'a DeviceAccess,
    removed: &'a BTreeSet<String>,
    keeps_from: u64,
}

impl Host for Shelf<'_> {
    fn authorized(&self, device: &str) -> bool {
        !self.removed.contains(device)
    }
    fn grants(&self, device: &str) -> u64 {
        self.access.grants(device).unwrap_or(u64::MAX >> 11)
    }
    fn accepts(&self, device: &str, _: &str) -> u64 {
        let access = self.access.accepts(device).unwrap_or(u64::MAX >> 11);
        access.max(self.keeps_from)
    }
    fn list(&self, _: &str, scope: &str, window: Window) -> Vec<Entry> {
        assert_eq!(scope, "notes");
        self.notes
            .iter()
            .map(|(id, note)| Entry {
                id: id.clone(),
                at: note["at"].as_u64().unwrap(),
            })
            .filter(|entry| window.contains(entry.at))
            .collect()
    }
    fn load(&self, _: &str, _: &str, ids: &[String]) -> Vec<Value> {
        ids.iter()
            .filter_map(|id| self.notes.get(id).cloned())
            .collect()
    }
    fn identify(&self, _: &str, record: &Value) -> Option<Entry> {
        let at = record["at"].as_u64()?;
        let (id, clean) = note(at, record["text"].as_str()?);
        (clean == *record).then_some(Entry { id, at })
    }
    fn save(&mut self, _: &str, _: &str, records: Vec<Value>) -> usize {
        records
            .into_iter()
            .filter(|record| {
                let (id, record) = note(
                    record["at"].as_u64().unwrap(),
                    record["text"].as_str().unwrap(),
                );
                self.notes.insert(id, record).is_none()
            })
            .count()
    }
}

impl Device {
    pub fn new(name: &str, times: Range<u64>) -> Self {
        Self::with(name, times, Limits::default())
    }
    pub fn with(name: &str, times: Range<u64>, limits: Limits) -> Self {
        let mut access = DeviceAccess::default();
        let other = if name == "a" { "b" } else { "a" };
        access.follow(&[other.into()], false, 0);
        Self {
            name: name.into(),
            notes: times.map(|at| note(at, &format!("note {at}"))).collect(),
            access,
            removed: BTreeSet::new(),
            keeps_from: 0,
            hellos: 0,
            sync: DeviceSync::new(["notes"], limits),
        }
    }
    pub fn times(&self) -> Vec<u64> {
        let mut times: Vec<_> = self
            .notes
            .values()
            .map(|n| n["at"].as_u64().unwrap())
            .collect();
        times.sort_unstable();
        times
    }
    pub fn hello(&mut self, device: &str, ask: bool) -> Packet {
        let shelf = Shelf {
            notes: &mut self.notes,
            access: &self.access,
            removed: &self.removed,
            keeps_from: self.keeps_from,
        };
        self.sync.hello(&shelf, device, ask)
    }
    pub fn receive(&mut self, from: &str, packet: Packet, now: u64) -> Vec<Packet> {
        if let Packet::Hello { since, .. } = &packet {
            self.hellos += 1;
            assert!(self.access.heard(from, *since, self.hellos));
        }
        let mut shelf = Shelf {
            notes: &mut self.notes,
            access: &self.access,
            removed: &self.removed,
            keeps_from: self.keeps_from,
        };
        self.sync.receive(&mut shelf, from, packet, now)
    }
    pub fn poll(&mut self, now: u64) -> Vec<Packet> {
        let mut shelf = Shelf {
            notes: &mut self.notes,
            access: &self.access,
            removed: &self.removed,
            keeps_from: self.keeps_from,
        };
        self.sync
            .poll(&mut shelf, now)
            .into_iter()
            .map(|(_, packet)| packet)
            .collect()
    }
}

impl Host for Device {
    fn authorized(&self, device: &str) -> bool {
        !self.removed.contains(device)
    }
    fn grants(&self, device: &str) -> u64 {
        self.access.grants(device).unwrap_or(0)
    }
    fn accepts(&self, device: &str, _: &str) -> u64 {
        self.access.accepts(device).unwrap_or(0)
    }
    fn list(&self, _: &str, _: &str, _: Window) -> Vec<Entry> {
        Vec::new()
    }
    fn load(&self, _: &str, _: &str, _: &[String]) -> Vec<Value> {
        Vec::new()
    }
    fn identify(&self, _: &str, _: &Value) -> Option<Entry> {
        None
    }
    fn save(&mut self, _: &str, _: &str, _: Vec<Value>) -> usize {
        0
    }
}

pub struct Link {
    pub a: Device,
    pub b: Device,
    pub largest: usize,
    pub stop_after: Option<usize>,
    queue: Vec<(bool, String)>,
    noise: Option<u64>,
}

impl Link {
    pub fn new(a: Device, b: Device) -> Self {
        Self {
            a,
            b,
            largest: 0,
            stop_after: None,
            queue: Vec::new(),
            noise: None,
        }
    }
    pub fn lose_and_shuffle(&mut self, seed: u64) {
        self.noise = Some(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    }
    fn random(&mut self, below: u64) -> u64 {
        let Some(state) = &mut self.noise else {
            return below - 1;
        };
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state % below
    }
    fn push(&mut self, to_b: bool, packets: Vec<Packet>) {
        for packet in packets {
            let text = packet.to_json();
            self.largest = self.largest.max(text.len());
            if self.random(12) != 0 {
                self.queue.push((to_b, text));
            }
        }
    }
    pub fn hello(&mut self, now: u64) -> usize {
        let packet = self.a.hello("b", true);
        self.push(true, vec![packet]);
        self.run(now)
    }
    pub fn deliver_to_b(&mut self, packets: Vec<Packet>, now: u64) -> usize {
        self.push(true, packets);
        self.run(now)
    }
    pub fn settle(&mut self, now: u64) -> usize {
        let (a, b) = (self.a.poll(now), self.b.poll(now));
        self.push(true, a);
        self.push(false, b);
        self.run(now)
    }
    fn run(&mut self, now: u64) -> usize {
        let mut count = 0;
        while !self.queue.is_empty() {
            if self.stop_after.is_some_and(|stop| count >= stop) {
                self.queue.clear();
                break;
            }
            let at = if self.noise.is_some() {
                let below = self.queue.len() as u64;
                self.random(below) as usize
            } else {
                0
            };
            let (to_b, text) = self.queue.remove(at);
            let packet = Packet::parse(&text).expect("a device sent something it would not read");
            let (from, device) = if to_b {
                ("a", &mut self.b)
            } else {
                ("b", &mut self.a)
            };
            let replies = device.receive(from, packet, now);
            self.push(!to_b, replies);
            count += 1;
            assert!(count < 100_000, "the devices never stop talking");
        }
        count
    }
}
