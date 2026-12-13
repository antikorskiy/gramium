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
- There are no read receipts and no group chats.

## Network model

- Public (default): public libp2p bootstrap nodes and the shared DHT.
- Private (`/bootstrap public off`): only your bootstrap nodes, DHT prefix `/gramium`.
  This separates traffic. It is **not** access control. Anyone who knows an address can join.
- Proxy: outbound TCP only, DHT client mode, reachable only through a relay.

## Helping the network

Every directly connected node is a DHT server and enables the libp2p relay and AutoNAT services.
There is no switch. Behind a proxy the node is a DHT client and relays nothing.

- A node behind NAT also announces itself as a DHT server. Others fail to dial it, which slows lookups,
  including lookups of other people in the public network.
- The relay starts only when libp2p confirms a public address. Strangers then use your bandwidth,
  within libp2p's default per-connection time and data limits.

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
