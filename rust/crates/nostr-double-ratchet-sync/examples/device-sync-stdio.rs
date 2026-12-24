//! One device on standard input and output, for the TypeScript twin to talk to.
//! `packet NOW JSON`, `hello NOW` and `poll NOW` answer with the packets to send as a
//! JSON list, `answer` says yes to earlier history and `notes` lists what is stored.
#[path = "../tests/support/mod.rs"]
mod support;
use nostr_double_ratchet_sync::{DeviceAccess, Packet};
use std::io::{BufRead, Write};

fn main() {
    let args: Vec<u64> = std::env::args()
        .skip(1)
        .map(|arg| arg.parse().expect("FROM TO SEEN"))
        .collect();
    let mut device = support::Device::new("a", args[0]..args[1]);
    if let Some(seen) = args.get(2) {
        device.access = DeviceAccess::default();
        device.access.follow(&["b".into()], false, *seen);
    }
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("input");
        let mut words = line.splitn(3, ' ');
        let command = words.next().unwrap_or_default();
        let now = words.next().and_then(|now| now.parse().ok()).unwrap_or(0);
        let packets = match command {
            "packet" => {
                let packet = Packet::parse(words.next().unwrap_or_default())
                    .expect("the other device sent something this one does not read");
                device.receive("b", packet, now)
            }
            "hello" => vec![device.hello("b", true)],
            "poll" => device.poll(now),
            "answer" => {
                assert!(device.access.answer("b", true));
                Vec::new()
            }
            "notes" => {
                println!(
                    "{}",
                    serde_json::json!(device.notes.keys().collect::<Vec<_>>())
                );
                continue;
            }
            other => panic!("unknown command {other}"),
        };
        println!("{}", serde_json::to_string(&packets).expect("packets"));
        std::io::stdout().flush().expect("output");
    }
}
