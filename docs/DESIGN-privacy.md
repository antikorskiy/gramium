# Design notes: privacy features not yet built

Sections 1, 2 and 4 are implemented (hidden subscribers, sealed sender, key rotation); 3 and 5 are specifications only.
CI two-node tests cover 1 and 4.

## 1. Hidden subscribers of a channel (implemented)

See SECURITY.md, "Channels". Pseudonym per channel, private map on the staff node, no polls in channels.

## 2. Sealed sender in mailboxes

Problem: a deposit arrives over a connection authenticated with the sender's peer ID, so the mailbox sees who writes.
The sealed content already carries the sender's signature. To hide the ID from the mailbox:

- Deposit through a short-lived libp2p identity (a throwaway Ed25519 key per deposit), so the mailbox sees a random ID.
- The recipient learns the real sender from the signature inside the seal.
- The mailbox still sees the IP address unless a proxy, bridge or Tor is used.
- Rate limiting per sender ID no longer works against a throwaway ID: the mailbox needs a per-recipient quota and proof
  of work or a deposit token instead. Without this, anyone can fill a mailbox.

## 3. Cover traffic

Constant-size records and fixed intervals only help when both ends take part and the transport hides the rest.

- Use it only with `anonymity` mode plus a proxy, bridge or Tor.
- Send a dummy record every T seconds (default 30) on every open contact stream; real messages replace the next dummy.
- Cost: bandwidth is T-bound per contact. It does not hide that you are online, and it cannot hide traffic to the DHT.
- Not worth building before 1 and 2, and not testable without a long-running network.

## 4. Identity key rotation

Built: `/rotate`, move records, contact-side handling, two-node tests (run in CI). Original plan, kept for reference:

1. `/rotate` is refused while you own a group or channel: the owner's key is part of the group ID and cannot change.
2. The node creates a new Ed25519 key and a `Move` signed by both keys.
3. The move is sent to every contact through the normal message path, before the switch, so it is authenticated as the old key.
4. A contact checks the move, finds the old peer ID in its contacts, replaces it by the new one, keeps the name and the history,
   writes a trust-log entry, and marks the contact UNVERIFIED so the safety number is compared again.
5. Offline contacts get the move from the outbox; it stays valid for 180 days. The old key is kept until then.
6. Groups: the rotated member is removed and must be invited again. Mailboxes: re-register the new ID.

Risks to test before release: merging a contact that already exists under the new ID, contacts that never see the move,
and a stolen old key being used to move your identity (it cannot: the new key must sign too, but the thief can send
their own move to a different new key first, which is why contacts must re-verify after any move).

## 5. Several devices

Not designed. Two models exist: one identity key copied to every device (simple, no revocation), or one key per device
with a signed device list (needs group and mailbox support for several keys per person). Both need decisions about
history sync and about what a lost device can still do. This is the largest item and should be designed with the
integration tests in place.
