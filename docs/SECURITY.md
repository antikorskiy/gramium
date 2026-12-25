# Gramium: protocol and threat model

**This design has not been audited.** Do not rely on it where a mistake can hurt someone.

## Protocol `/gramium/3.0.0`

One stream per message, opened by the sender over libp2p (Noise).

Inside the stream (`internal/pq`):

1. Client sends an ephemeral X25519 key (32 bytes) and ML-KEM-1024 encapsulation key.
2. Server sends its ephemeral X25519 key and the ML-KEM-1024 ciphertext.
3. `transcript = SHA-512(context, hello, reply)`, each part length-prefixed.
   `context` = protocol ID, sender peer ID, receiver peer ID.
4. `secret = SHA-512(ML-KEM secret, X25519 secret, PSK)`.
   HKDF-SHA256 (salt: transcript) gives one AES-256-GCM key per direction.
5. Server, then client, sends an Ed25519 signature over its role and the transcript.
   It is checked against the key inside the expected peer ID.
6. Records: `length(4) | AES-256-GCM(dataLength(2) | data | zeros)`, padded to 1 KiB.
   The nonce is a per-direction counter.

Then: sender meta, receiver meta, message frame, acknowledgement. The acknowledgement follows the save.

## What is protected

| Attacker | Result |
|---|---|
| Reads network traffic | Sees addresses, timing, rounded sizes. Not content. |
| Breaks Noise | Still faces the second layer. |
| Records traffic, has a quantum computer later | ML-KEM-1024 protects recorded content. |
| Has a quantum computer during the exchange | Can forge Ed25519. Only a shared key (`/key`) protects. |
| Replays a recorded handshake | Rejected: the server uses fresh keys. |
| Steals the database file | Must guess the password (Argon2id). |

## Not protected

- A compromised device, including memory and swap. The open database is in process memory.
- Who talks to whom, and when. Relays, peers and the network see this.
- Sybil and eclipse attacks on the DHT. Peer identity is still verified, but lookups can be blocked.
- Availability: anyone can open streams; rate limits only reduce the damage.
- Forward secrecy of stored history: it is kept until you delete it.
- There are no read receipts.

## Network model

- Public (default): public libp2p bootstrap nodes and the shared DHT.
- Private (`/bootstrap public off`): only your bootstrap nodes, DHT prefix `/gramium`.
  This separates traffic. It is **not** access control. Anyone who knows an address can join.
- Proxy: outbound TCP only, DHT client mode, reachable only through a relay.

## Helping the network

Every directly connected node enables the libp2p relay and AutoNAT services and serves the DHT
once libp2p confirms that it is publicly reachable. Behind NAT or a proxy it only asks.
The relay also starts only on a public address. Strangers then use your bandwidth,
within libp2p's default per-connection time and data limits.

## Disappearing messages

`/timer` sets a lifetime for new messages in one chat. The sender counts from writing, the receiver
from receipt. This is a request, not enforcement: the other side can modify the client, take
screenshots or keep backups. Your own `.bak` file and exported copies are not cleaned.

## Safety numbers

`/safety` shows 60 digits derived from both peer IDs. Comparing them out of band rules out
a substituted ID. It says nothing about a compromised device.

## Files

Files go over `/gramium/file/1.0.0` inside the same second encryption layer, over direct connections only.
Received files are stored in `files/` encrypted with AES-256-GCM (a key kept in the encrypted database).
`/files open <name>` writes a **decrypted** copy to `files/opened/`; `/purge` deletes the folder.
Group members may send files to each other. Treat every received file as untrusted.

## Groups

A group is an append-only DAG of events. Each event is signed with its author's Ed25519 identity key.
The group ID is the SHA-256 of the first event, so it fixes the creator. Every replica checks signatures
and permissions itself; a relaying member cannot forge or alter events. Events travel only between current
members over `/gramium/group/1.0.0`, inside the second encryption layer. There is no group key, no server
and no DHT record of the group.

Roles: the creator sets roles; creator and admins add and remove members and rename; moderators delete
messages. A removal beats every concurrent event of the removed member, including backdated ones. An
honest message written before its author heard of the removal is hidden too.

Limits and risks:

- **New members receive the whole history.**
- A removed member keeps what it received. Deleting or editing does not erase the signed original.
- Signatures make authorship provable to third parties: no deniability.
- Members see each other's peer IDs and connect directly, so they can learn IP addresses (use a proxy).
- A malicious member can send different branches to different peers; replicas converge after syncing.
- Event timestamps are claimed by authors.
- Links are encoded, not encrypted: anyone who reads an invitation or its QR code can use it.
- An invitation link is a bearer secret: single use, 7 days, redeemed only through its creator. With `/group invite <group> <contact|id>` it works only for that peer (the check is made by the inviter, so it holds only while the inviter is honest).
- Events are not signed with a post-quantum algorithm; transport encryption is post-quantum hybrid.

## Channels

A channel is a group whose first event is marked `channel`. The marker is signed, so it cannot be changed later.
Only moderators (editors), admins and the creator can post or edit; deleting works as in groups. Admins and the creator set the
welcome text with a signed event, and new members see it first. Rules are enforced by every replica, so a subscriber cannot
post by modifying their client, and a post by an editor demoted concurrently is voided on every replica. Up to 300 members.
Subscribers synchronise only with moderators and above, so they do not connect to each other.

Limits, plainly:
- The log is shared: every subscriber receives the member list and so sees the peer IDs of all other subscribers. Channels do not hide subscribers from each other.
- Editors and admins connect to every subscriber and see their IP addresses (use a proxy or a bridge).
- New subscribers receive the whole history. Invitation links are bearer secrets: a channel is not "public" in the sense of open join by name; there is no directory and no search.
- Authorship is signed and provable (no deniability); there are no anonymous posts.
- Large channels load their editors: each sync round contacts every subscriber, once a minute.

## Mailboxes

A mailbox is a contact's node that holds messages while you are offline. Serving is off by default.
Messages are sealed to the recipient (X25519 + ML-KEM-1024), signed by the sender and bound to the contact's
shared key if one is set. The mailbox cannot read them, but sees both peer IDs, sizes and times.
It can drop or delay messages. Direct streams have forward secrecy (fresh X25519 + ML-KEM keys per stream). Mailbox messages have
**limited** forward secrecy: the sealing key rotates every 3 days (`/mailbox rotate` does it now), and a retired key
is deleted after 7 days 2 hours, once no message sealed to it can still be waiting. Before that time, whoever steals
your database and a recorded sealed message can decrypt it; after it, they cannot. Contacts learn the new public key
with your next message to them; a contact who does not hear from you for more than 10 days may seal to a deleted key,
and that message is dropped (the sender sees it as undelivered). Messages are kept for at most 7 days.
Messages are left in every mailbox you listed, so one lost mailbox does not lose them; you receive each once.

## Identity, padding and metadata

A peer ID is the hash of the identity key, so a contact cannot swap keys under the same ID: a new key means a new
ID, which you see as a new, unsaved contact. Compare safety numbers (`/safety`) in person to rule out a substituted ID
at the first exchange. Gramium keeps a local record per contact (`/safety <contact> history`): when you verified,
and when the contact changed its name (you also get a notice; for a verified contact the notice says to check in person).
There is no global key-transparency log: that needs a central or federated log, which Gramium avoids.

Every record is padded to a multiple of 1 KiB; `/padding 4` or `16` raises the minimum, which hides more of the
message-size pattern at the cost of bandwidth. It does not hide timing or add cover traffic, so it does not stop
a global observer who correlates timing. `/privacy minimal` stops sending client version and system to contacts.

## Key code in the chat title

The title of every chat shows a short key code (`XXXX-XXXX-XXXX`, 60 bits of SHA-512 over both peer IDs) and the same check as ten emoji (another 60 bits of the same hash), with a check mark
once you marked the contact verified. Both people see the same code. If someone swaps a key in the middle, each side gets a
different code. Read it aloud or compare it through another channel; for a stronger check use the 60-digit safety number
(`/safety`). 60 bits resists accidental mismatch and casual forgery, but not an attacker who can spend about 2^60 work
on generating look-alike identities for one specific pair, so verify with the full safety number when the stakes are high.

## Kill password

`/killpass` sets a second password. Typing it at the login prompt, at the screen lock, or at any prompt that asks for the
master key does not open the account: Gramium overwrites and deletes the database, received files, backups made in the data
directory, the log, exports and temporary files, then reports a failed decryption, like a mistyped password. Only a salted
Argon2id hash of the kill password is stored (`<database>.chk`). With login+password accounts you type your usual login and
the kill password; with a seed phrase you type the kill password where the phrase is asked.

Limits, plainly:
- It protects only against someone who makes you type passwords on this computer. It does nothing against anyone who already
  copied the files: they can try passwords offline, and the kill password is never consulted.
- The `.chk` file shows that a kill password exists. It is not hidden.
- Overwriting is best effort. SSDs, journaling file systems and snapshots can keep old blocks. What helps more is that the
  database, whose keys protect received files, is gone, and the files are encrypted anyway.
- Backups and exports you stored elsewhere stay where they are.
- It cannot be undone. Test it only on a copy of the data directory.

## Saved, drafts, pins, cleanup

The Saved chat is a contact row with your own peer ID. Messages in it are never sent to the network. It cannot be removed;
`/clear Saved` deletes its messages. Drafts are stored in the encrypted database and written to disk with the next save;
text starting with `/` is never stored. `/cleanup` deletes only data that nothing refers to (messages of removed contacts,
empty unknown senders, stale invitations and replay records, plaintext copies in `files/opened` and `decrypted/`), empties
the log and compacts the database. Named contacts, existing chats, received files and backups are not touched.

## Screen lock

The interface hides everything after 15 minutes without input (`/lock <minutes>` changes it, `/lock off` disables it).
Unlocking asks for the login secret again. This protects against someone walking up to an unlocked screen; it does not
protect against a compromised computer: the open database stays in process memory.

## Session reset

Direct messages and files use a fresh key exchange per stream, so there is no long-lived session state to reset or to
leave compromised. Rotating the identity itself means a new peer ID and re-adding contacts. Mailbox sealing keys rotate
on their own (see Mailboxes).

## Backups

`/backup [file]` writes all contacts, history, groups and keys to a file encrypted with AES-256-GCM under a key derived
with Argon2id (time 3, 64 MiB, 4 threads) from a separate backup passphrase (at least 12 characters). Anyone with the
file and the passphrase owns the account, so keep them apart. Restore into an empty data directory with
`gramium -restore <file>`; the restored account uses the master-key login method with a new password. Never run the
same account on two computers at once: both would send messages from one identity.

## Releases

Release files carry a GitHub build attestation:

```
gh attestation verify gramium-linux-amd64 --repo antikorskiy/gramium
```

It proves where a file was built, not that the source is safe.

## Discovery

Both are on by default, and always off behind a proxy.

- **LSD** (`/lan`): announces peer ID and TCP port to `239.255.71.82:47821` every 30 s.
  Everyone on the local network sees that you run Gramium. Turn it off on public Wi-Fi.
  Only the sender's private or link-local IPv4 address is dialled.
- **PeX** (`/pex`, `/gramium/pex/1.0.0`): returns up to 20 addresses of connected Gramium nodes.
  Contacts are never listed. In the public network only public addresses pass.
  A hostile peer can make you try up to 5 addresses per round, and can bias whom you meet.

LSD is not BitTorrent's BEP 14 and does not interoperate with it.

## Own bootstrap and relay node

On a host with a public IP:

```
gramium --data-dir=./node --port=4001
/bootstrap public off
/addr
```

On each client: `/bootstrap public off`, then `/bootstrap add /ip4/PUBLIC_IP/tcp/4001/p2p/ID`, then restart.
The node must stay running. Open TCP port 4001 in its firewall.
`/status` shows the routing table size. `/ping <contact>` shows lookup and connection results.

## Compatibility

Peers with different protocol versions cannot exchange messages. Messages stay queued for up to 7 days.

## Bridges (`internal/tunnel`)

Bridges are custom and **unaudited**; not tested against real DPI (TSPU, GFW).

- `obfs`: no fixed bytes. The client hello is an ephemeral X25519 key XOR-masked with a key derived from the server's public key and a salt, a lengths mask, a 16-byte MAC bound to the current hour, and random padding. The server accepts only a valid MAC and a salt not seen in the last 3 hours (replay cache, 1M entries). Records are AES-GCM with masked lengths and random padding. Session keys mix an ephemeral and the server's static DH.
- `ws`: optional TLS (pinned self-signed certificate or a normal one), then WebSocket, then the same handshake. A request that is not a tunnel request gets a decoy page or a reverse-proxied real site.
- Failed handshakes are drained silently and closed, so a probe learns nothing. Hello timeout 15 s.
- The exit refuses loopback, private, link-local and multicast targets (resolved first, then the checked IP is dialled) unless `-allow-private`.
- Chains: each hop learns only the next hop; the last learns the target. The first hop sees your IP; a single hop that is also your contact's host can correlate both sides.
- Not done: uTLS (Go's TLS ClientHello is distinguishable), Reality-style handshake borrowing, QUIC/UDP. Operators see timing and volume. A bridge key file (`bridge.key`, mode 0600) must stay secret; a leaked key lets anyone impersonate the bridge.

## Relay book

Per contact, up to 8 relays are kept (`relay_book`): ones the contact advertises in its metadata, ones seen in its addresses, ones you add. When a direct dial fails, up to 5 are tried (contact's list first, then relays that worked for others), each for 15 s. A contact is untrusted: advertised relays with loopback, private or link-local addresses are dropped, so a contact cannot make you probe your LAN. A relay sees that you and the contact talk (both peer IDs, timing, sizes), not the content. A contact who advertises hostile relays can only make delivery slower or route it through a node it controls; content stays protected by the second layer.
