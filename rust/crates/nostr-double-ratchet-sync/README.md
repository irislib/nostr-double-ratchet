# nostr-double-ratchet-sync

A person's devices each keep their own private history. This crate compares two
of them with Negentropy and copies over what the other is missing. The TypeScript
twin is `nostr-double-ratchet/device-sync` in the npm package; both speak the same
packets and are tested against each other.

It has no network, storage or clock. An app plugs in three things:

- **`Host`**: which records exist, how to load and save them, and what makes a
  record's identity. Records are plain JSON the app defines, grouped in scopes.
- **A private channel** that delivers a `Packet` to one device of the same person,
  for example a double-ratchet message or an encrypted local connection. Packets may
  arrive late, twice, out of order or not at all.
- **Time**, passed in as seconds.

```rust,ignore
let mut sync = DeviceSync::new(["orders", "chats"], Limits::default());
send(device, sync.hello(&host, device, true));          // on start, after a break
if let Packet::Hello { since, .. } = &packet {          // written_at: milliseconds
    if !access.heard(device, *since, written_at) { return }
}
for packet in sync.receive(&mut host, device, packet, now) { send(device, packet) }
for (device, packet) in sync.poll(&mut host, now) { send(&device, packet) }
```

A hello carries what the sender allows at that moment, so an old one must not undo a
newer one. Put the time it was written into the message around it and let
`DeviceAccess::heard` turn away what was overtaken. If packets wait in a queue before
they are sent, drop a waiting hello when you say a new one.

## Who may get earlier history

A device on the signed device list receives new messages by itself. Its place on
that list only proves that somebody held the account key, so it says nothing about
who should read what came before. `DeviceAccess` keeps that decision:

- A device may ask for records from the moment this device first saw it.
- Earlier records need a yes on the device that has them. `asking()` lists the
  devices to ask the person about, `declined()` the ones they may still change their
  mind on. On the new device `waiting()` says that no yes has arrived yet.
- A device also takes nothing from before that moment from a newcomer, so a stolen
  key cannot rewrite old conversations.

Never tell more than one device about a grant or send records on a channel that
several devices read: a device nobody approved would then receive them too.

## Limits

A record needs a stable identity: a SHA-256 over what makes it unique, and a time
that never changes for that identity. A record that changes, such as an order, gets
a new identity per version. A finished session means the two lists were compared; a
record the other device left out or that the app could not save is simply asked for
again next time. Deleted records must stay out of `list` and be refused by `save`.
