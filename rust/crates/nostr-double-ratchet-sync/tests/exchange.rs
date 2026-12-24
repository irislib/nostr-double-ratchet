//! Two devices talk through `Packet`s; every packet passes through its JSON form.
mod support;
use nostr_double_ratchet_sync::{DeviceAccess, Host, Limits, Packet};
use support::{note, Device, Link};

#[test]
fn a_device_is_not_sent_what_it_no_longer_keeps() {
    let mut link = Link::new(Device::new("a", 0..60), Device::new("b", 40..50));
    link.b.keeps_from = 40;
    for (now, received) in [(1_000, 10), (2_000, 0)] {
        link.hello(now);
        assert_eq!(link.b.times(), (40..60).collect::<Vec<_>>());
        let from_a = link.b.sync.outcome("a", "notes");
        assert_eq!((from_a.received, from_a.complete), (received, true));
    }
}

#[test]
fn each_device_ends_up_with_what_the_other_had() {
    let mut link = Link::new(Device::new("a", 0..70), Device::new("b", 60..90));
    link.hello(1_000);
    assert_eq!(link.a.notes.len(), 90);
    assert_eq!(link.a.notes, link.b.notes);
    let from_a = link.b.sync.outcome("a", "notes");
    assert!(from_a.complete && !from_a.running);
    assert_eq!(from_a.received, 60);
    // Nothing changed, so the next hello costs one comparison each way and no records.
    let sent = link.hello(2_000);
    assert!(sent <= 8, "{sent} packets for an unchanged pair");
}

#[test]
fn a_new_device_gets_earlier_records_only_after_a_yes() {
    let mut old = Device::new("a", 0..40);
    old.access = DeviceAccess::default();
    old.access.follow(&["b".into()], false, 35);
    let mut fresh = Device::new("b", 0..0);
    fresh.access = DeviceAccess::default();
    fresh.access.follow(&["a".into()], true, 35);
    let mut link = Link::new(old, fresh);
    link.hello(1_000);
    assert_eq!(link.b.times(), (35..40).collect::<Vec<_>>());
    assert_eq!(link.a.access.asking(), [("b", 35)]);
    assert!(
        link.b.access.asking().is_empty(),
        "the newcomer has nobody to ask about"
    );
    assert!(link.b.access.waiting() && !link.a.access.waiting());
    assert!(link.a.access.answer("b", false));
    assert_eq!(link.a.access.declined(), ["b"]);
    assert!(link.a.access.answer("b", true));
    link.hello(1_100);
    assert_eq!(link.b.notes, link.a.notes);
    assert!(link.a.access.asking().is_empty() && link.a.access.declined().is_empty());
    assert!(!link.b.access.waiting());
    assert_eq!(link.b.access.since("a"), Some(35));
}

#[test]
fn a_new_device_that_first_saw_nobody_still_takes_history_from_the_older_one() {
    let mut fresh = DeviceAccess::default();
    fresh.follow(&[], true, 10);
    assert!(fresh.follow(&["old".into()], true, 20));
    assert!(fresh.waiting() && fresh.accepts("old") == Some(0));
    assert!(fresh.heard("old", 20, 1));
    assert!(fresh.waiting() && fresh.asking().is_empty());
    // Once it has something of its own, whoever comes next is the newcomer.
    fresh.follow(&["old".into(), "next".into()], false, 30);
    assert_eq!(fresh.accepts("next"), Some(30));
}

#[test]
fn a_hello_that_was_overtaken_does_not_take_a_yes_back() {
    let mut fresh = DeviceAccess::default();
    fresh.follow(&["old".into()], true, 20);
    assert!(fresh.heard("old", 0, 2_000) && !fresh.waiting());
    let saved = serde_json::to_string(&fresh).unwrap();
    let mut fresh: DeviceAccess = serde_json::from_str(&saved).unwrap();
    assert!(!fresh.heard("old", 20, 1_989), "written before the yes");
    assert!(!fresh.waiting());
    assert!(fresh.heard("old", 20, 2_001) && fresh.waiting());
}

#[test]
fn a_newcomer_cannot_put_words_into_the_past() {
    let mut old = Device::new("a", 0..10);
    old.access = DeviceAccess::default();
    old.access.follow(&["b".into()], false, 50);
    let mut link = Link::new(old, Device::new("b", 0..60));
    link.hello(1_000);
    assert_eq!(link.a.times(), (0..10).chain(50..60).collect::<Vec<_>>());
}

#[test]
fn asking_for_too_much_is_corrected_instead_of_answered() {
    let mut a = Device::new("a", 0..40);
    a.access = DeviceAccess::default();
    a.access.follow(&["b".into()], false, 30);
    let mut link = Link::new(a, Device::new("b", 0..0));
    // A packet that claims a wider grant than there is.
    let wide = Packet::Hello {
        v: 1,
        since: 0,
        scopes: vec!["notes".into()],
        ask: false,
    };
    link.deliver_to_b(vec![wide], 1_000);
    assert_eq!(link.b.times(), (30..40).collect::<Vec<_>>());
    assert!(link.b.sync.outcome("a", "notes").complete);
}

#[test]
fn a_device_that_left_the_list_gets_nothing_more() {
    let mut link = Link::new(Device::new("a", 0..40), Device::new("b", 0..0));
    link.stop_after = Some(3);
    link.hello(1_000);
    link.a.removed.insert("b".into());
    link.stop_after = None;
    link.settle(1_020);
    link.hello(1_030);
    assert!(link.b.notes.is_empty());
}

#[test]
fn lost_packets_are_asked_for_again_and_order_does_not_matter() {
    for seed in 0..40 {
        let mut link = Link::new(Device::new("a", 0..300), Device::new("b", 280..330));
        link.lose_and_shuffle(seed);
        link.hello(1_000);
        for round in 1..200 {
            link.settle(1_000 + round * 21);
            if !link.a.sync.running() && !link.b.sync.running() {
                if link.a.notes == link.b.notes && link.a.notes.len() == 330 {
                    break;
                }
                link.hello(1_000 + round * 21);
            }
        }
        assert_eq!(link.a.notes.len(), 330, "seed {seed}");
        assert_eq!(link.a.notes, link.b.notes, "seed {seed}");
    }
}

#[test]
fn long_lists_are_split_and_packets_stay_small() {
    let limits = Limits {
        records: 100,
        ..Limits::default()
    };
    let mut link = Link::new(
        Device::with("a", 0..1_500, limits),
        Device::with("b", 1_400..1_600, limits),
    );
    link.hello(5_000);
    assert_eq!(link.a.notes.len(), 1_600);
    assert_eq!(link.a.notes, link.b.notes);
    assert!(link.largest <= 17 * 1024, "{} bytes", link.largest);
}

#[test]
fn a_record_too_large_to_send_is_reported_not_retried_forever() {
    let mut a = Device::new("a", 0..5);
    let (id, big) = note(5, &"x".repeat(60_000));
    a.notes.insert(id, big);
    let (id, long) = note(6, &"y".repeat(20_000));
    a.notes.insert(id, long);
    let mut link = Link::new(a, Device::new("b", 0..0));
    link.hello(1_000);
    assert_eq!(link.b.times(), [0, 1, 2, 3, 4, 6]);
    let outcome = link.b.sync.outcome("a", "notes");
    assert!(!outcome.running && !outcome.complete);
}

#[test]
fn records_nobody_asked_for_or_that_lie_about_themselves_are_refused() {
    let mut b = Device::new("b", 0..0);
    let hello = Packet::Hello {
        v: 1,
        since: 0,
        scopes: vec!["notes".into()],
        ask: false,
    };
    let opened = b.receive("a", hello, 1_000);
    let Packet::HistoryOpen { session, .. } = &opened[0] else {
        panic!("{opened:?}")
    };
    let (id, record) = note(1, "surprise");
    let packet = Packet::HistoryRecords {
        v: 1,
        session: session.clone(),
        records: vec![record],
        requested: vec![id],
    };
    assert!(b.receive("a", packet, 1_000).is_empty());
    assert!(b.notes.is_empty());
}

#[test]
fn malformed_packets_are_not_packets() {
    let ok = r#"{"type":"historyNeed","v":1,"session":"00112233445566778899aabbccddeeff","ids":["IDS"]}"#;
    let id = "ab".repeat(32);
    assert!(Packet::parse(&ok.replace("IDS", &id)).is_some());
    for bad in [
        ok.replace("IDS", "zz"),
        ok.replace("IDS", &id).replace("\"v\":1", "\"v\":2"),
        ok.replace("IDS", &format!("{id}\",\"{id}")),
        ok.replace("IDS", &id).replace("00112233", "0011223"),
        ok.replace("[\"IDS\"]", "[]"),
        "[]".into(),
        r#"{"type":"hello","v":1,"since":-1,"scopes":[]}"#.into(),
        r#"{"type":"hello","v":1,"since":0,"scopes":["Not a scope"]}"#.into(),
    ] {
        assert!(Packet::parse(&bad).is_none(), "{bad}");
    }
}

#[test]
fn answers_survive_a_restart_and_leave_with_the_device() {
    let mut access = DeviceAccess::default();
    assert!(access.follow(&["b".into(), "c".into()], false, 10));
    assert!(!access.follow(&["b".into(), "c".into()], false, 20));
    assert!(
        access.asking().is_empty(),
        "a device that never said hello may not even run this app"
    );
    assert!(access.heard("b", 5, 100) && !access.heard("d", 5, 100));
    assert!(access.answer("b", false));
    assert_eq!(access.grants("b"), Some(10));
    let saved = serde_json::to_string(&access).unwrap();
    let mut access: DeviceAccess = serde_json::from_str(&saved).unwrap();
    assert!(access.asking().is_empty());
    assert!(access.follow(&["c".into()], false, 30));
    assert_eq!(access.grants("b"), None);
    // Coming back means being a newcomer again.
    access.follow(&["b".into(), "c".into()], false, 40);
    assert_eq!(access.grants("b"), Some(40));
    let host = Device::new("a", 0..1);
    assert!(host.authorized("b"));
}
