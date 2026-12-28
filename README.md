# Gramium — Decentralized Messenger

**Gramium** is a serverless, end-to-end encrypted messenger for the terminal, built on libp2p (Go).
Peers find each other through a Kademlia DHT, the local network or peer exchange. Messages go directly between devices,
inside a second post-quantum encryption layer. Offline delivery, groups, file transfer, proxies, bridges and relay fallbacks need no central server.

The interface is a full-screen terminal UI (plus a plain line mode). The GUI is not implemented.
The codebase contains commented fragments for the **Tox** protocol. Tox support is **disabled**; do not remove those fragments.

**Status: not audited.** The second layer, the bridge protocol and the group log are custom designs. See [docs/SECURITY.md](docs/SECURITY.md).

---

## ✨ Everything Gramium does

### Identity and accounts
- **Peer ID** from an Ed25519 key. Two accepted forms: the usual 52-character form and a short 40-character form (the public key in Z85/base85). Both work everywhere, and the older 43-character base64url form is still accepted; the Profile window shows the full one first.
- **Three login methods**: master password, login + password, 12-word BIP-39 seed phrase (same seed = same identity). Passwords need 12+ characters; a forgotten password or phrase cannot be recovered. `/changepass` changes password or login.
- **Encrypted storage**: in-memory SQLite, saved atomically as AES-256-GCM with an Argon2id key (time 2, 64 MB, 4 threads), random nonce per save. Older databases migrate on first start (a `.bak` copy is kept).
- **Kill password** (`/killpass`): typed instead of the real one, it destroys all data and reports a normal "wrong password".
- **Screen lock** (`/lock`): locks after 15 minutes without input; unlock asks for the login secret again.
- **Encrypted backup** (`/backup`, `gramium -restore <file>`): separate passphrase, Argon2id (time 3, 64 MiB, 4).
- **`/decryptdb`** exports an unencrypted database (contains the private key). **`/purge`** deletes all data.

### Messaging
- Direct messages, queued and retried every 30 s for up to 7 days when the peer is offline, with delivery acknowledgements.
- **Disappearing messages** (`/timer`), local **search** with filters (`from:`, `since:`, `before:`), **delete** and **clear**, **forward** (`/forward`), history integrity check (`/verify`).
- **Read-only session** (`gramium -readonly`): for review and audit. Nothing is sent, received or saved; every command that changes data is refused; peers retry delivery later. Needs an existing account. Reading, search and `/export` work.
- **Key rotation** (`/rotate`): prepares a new identity key; after a restart contacts receive a move record signed by both keys, switch to the new ID, keep the chat and must verify the safety number again. You leave all groups and channels; creators of groups cannot rotate.
- **Export** (`/export <contact|#group|saved> [json|txt] [path]`): writes a chat as a PLAIN-TEXT file after a confirmation (mode 0600, no overwrite). There is no import: imported "incoming" messages could not be authenticated; use `/backup` to move data.
- **Saved** chat (`/saved`): notes to yourself; nothing leaves the computer.
- **Drafts** kept per chat across restarts (✎ marker; commands are never stored). **Pinned chats** (`/pin`, `/unpin`, Alt+P).
- **Contacts**: local names that peers cannot change, block/unblock, per-peer rate limits, custom profile (`/setmeta`) and headers (`/header`, up to 20).
- **Sound notification** (`/bell`): built-in original tone, no samples.
- **Metadata minimising**: `/privacy minimal` hides client version and OS; `/padding 1|4|16` sets the smallest record in KiB.

### Groups, files, offline delivery
- **Groups** up to 50 members: signed append-only event log replicated between members, roles (creator, admin, moderator, member), invitation links (single use, 7 days, optionally bound to one peer), history for new members, rename, edit, delete, leave. No server and no group key.
- **Channels** (`/channel`): like Telegram channels on the same signed log. Creator and admins manage; moderators act as editors (post, edit, delete); members are read-only subscribers. Welcome text shown first to new subscribers, up to 300 subscribers, invitation links as for groups. Subscribers are hidden from each other: a subscriber gets a per-channel pseudonym, the log holds only pseudonyms, the UI shows a count, and only the staff node that took the subscription knows the identity. Subscribers join by invitation only.
- **Polls and pins** in groups (not in channels, where a vote would expose the subscriber): `/group poll <group> <question> | <answer> | ...`, `/group vote`, `/group pin|unpin` (moderators and above pin). Votes are signed and visible to every member; they are not anonymous. A second vote replaces the first.
- **Markup in messages** (terminal UI, `/markdown on|off`): Markdown (bold, italic, strikethrough, `code`, fenced code blocks, headings, lists, task lists, quotes, rules, tables, links shown with their address), `++underline++`, `==highlight==`, `||spoilers||` (hidden as blocks; `/markdown spoilers on`), BBCode (`[b]`, `[i]`, `[u]`, `[s]`, `[code]`, `[spoiler]`, `[url=..]`) and basic HTML tags (`<b>`, `<i>`, `<u>`, `<s>`, `<code>`, `<br>`). **LaTeX math** in `$..$`, `\(..\)`, `$$..$$`, `\[..\]` is converted to Unicode (Greek letters, operators, relations, arrows, super/subscripts, fractions, roots, accents, `\mathbb`, matrices and cases); what is not understood stays as written. Alt+Enter or a pasted block makes a multi-line message. Text is sent as typed; only the receiver renders it, and all control characters are removed first.
- **File transfer** up to 100 MiB over a direct connection, to a contact or a group; received files are stored encrypted (`/files`).
- **Mailboxes**: a contact's always-on node holds sealed messages for you (X25519 + ML-KEM-1024, signed). Sealing keys rotate every 3 days. Messages are left in every mailbox you listed and kept at most 7 days.

### Cryptography
- libp2p Noise transport, plus a **second layer** inside it (`internal/pq`): X25519 + ML-KEM-1024, Ed25519 identity signatures, HKDF-SHA256, AES-256-GCM, padding to 1 KiB. Fresh keys per stream.
- Optional **shared key per contact** (`/key`) mixed into the key derivation: still protects if the public-key algorithms are broken.
- **Key check** in every chat title: a short code and ten emoji derived from both peer IDs; `/safety` shows 60 digits; `/safety <contact> history` shows the local trust log (verification, name changes).

### Networking and discovery
- Kademlia DHT, bootstrap management (`/bootstrap`), private network mode (`/bootstrap public off`), `/ping`, `/addr`, `/ip`, `/status`, `/diag` (connection check with explanations).
- **LSD**: UDP multicast `239.255.71.82:47821` for local discovery without internet (`/lan`). **PeX**: nodes share addresses of connected Gramium nodes, never contacts (`/pex`).
- **Every node helps**: libp2p relay and AutoNAT services, DHT server once publicly reachable.
- **Metrics** window and `/metrics`: peers, speed, DHT, discovery, messages.
- Modes: `speed` (default) and `anonymity` (needs a proxy; no inbound connections) via `/switch`.

### Censorship resistance
- **Tor** (`/tor [port|off]`): points Gramium at a local Tor client (SOCKS5, 9050 or 9150). Tor is not bundled. I2P is not supported.
- **Proxy** (`/proxy`): SOCKS5 and HTTP(S) CONNECT; outbound-only, relays carry inbound traffic.
- **Bridges** (`gramium bridge`, `/bridge`): obfuscated-stream or TLS+WebSocket transports, chains of 1–5 hops, decoy site for probes. See below.
- **Relay book** (`/relays`): fallback relays collected per contact and used when direct dialing fails. See below.

### Terminal interface
- Full-screen UI with colours (`NO_COLOR=1` disables), mouse and keyboard control, tab completion, scrollback loading, bracketed paste, own line editor on login prompts, Profile window with copy (OSC 52 + system clipboard), QR codes as ASCII (`/qr`, also for IDs and invitation links).
- Cross-platform: Windows 10+, Linux, macOS, FreeBSD (amd64), Android via Termux.

## ⚠️ Privacy limits

- Without `/key`, authentication relies on Ed25519, which a large quantum computer could forge.
- The second layer uses Go standard-library algorithms in a custom protocol; **not audited**.
- No layer protects a compromised device. The decrypted database is in process memory and may reach swap or hibernation files.
- Version 3.0.0 cannot talk to older builds.
- In `speed` mode, peers and DHT nodes see your IP address. Group members and relays learn it too unless you use a proxy.
- `anonymity` mode requires a proxy and is **not** an audited anonymity system; peer ID is constant, timing is visible.
- DNS multiaddresses learned from peers may be resolved locally, outside the proxy.
- Contacts learn the relays that carry your address (relay book). `/privacy minimal` stops sending them.
- By default Gramium joins the public libp2p DHT. `/bootstrap public off` separates it; this is not access control.
- `/purge`, the kill password and `/cleanup` cannot guarantee erasure on SSDs, snapshots or backups.

Protocol and threat model: [docs/SECURITY.md](docs/SECURITY.md). Planned privacy features (cover traffic, key rotation, several devices): [docs/DESIGN-privacy.md](docs/DESIGN-privacy.md).

---

## 🚀 Installation and Build

### Prerequisites
- **Go** 1.26.5 or higher (see `go.mod`)

Supported: Windows 10+, Linux, macOS, FreeBSD (amd64); CI builds them. Android: build inside Termux.

### Build and test
```bash
git clone https://github.com/antikorskiy/gramium.git
cd gramium
go test ./...
go test -race ./...                 # needs a C compiler
go build -o gramium ./frontend      # Windows: gramium.exe
./build.sh                          # all platforms; Windows: build.bat
```

---

### Release
```bash
git tag v0.1.0
git push origin v0.1.0
```
CI tests, builds all targets and publishes a GitHub release with `checksums.txt`.
A tag with a hyphen (`v0.1.0-rc1`) makes a pre-release.

---

## 🧭 Usage

```bash
./gramium                 # full-screen interface
./gramium --plain         # line-by-line interface
./gramium --proxy=socks5://127.0.0.1:1080
./gramium --anonymity --proxy=socks5://127.0.0.1:9050   # Tor
./gramium --data-dir=./alice                            # second local profile
./gramium --port=4001                                   # fixed port: own bootstrap node
./gramium -restore backup.grmbak                        # restore a backup into an empty data dir
./gramium bridge -listen :443 -public host:443          # run a bridge (see below)
```

`-cli` is accepted for compatibility. The GUI is not implemented yet.

Passwords need at least 12 characters (existing shorter passwords still work). **A forgotten password or seed phrase cannot be recovered.**

## 🖥 Interface

| Key | Action |
|-----|--------|
| `Tab` / `Shift+Tab` | Next / previous chat |
| `Esc` | Console; cancel a prompt |
| `↑` / `↓`, mouse wheel | Scroll one line |
| `PgUp` / `PgDn` | Scroll 10 lines |
| `Ctrl+P` / `Ctrl+N` | Input history |
| `Ctrl+L` | Refresh |
| `Ctrl+C` | Save and quit |

Type text in a chat and press Enter to send. Commands work everywhere and keep the chat open.
Inside a chat, `/add <name>`, `/whois`, `/block` and `/unblock` apply to that contact. Set `NO_COLOR=1` to disable colours.

Windows needs Windows 10 or later. Linux, macOS, FreeBSD and Termux use any ANSI terminal.

## 🔌 Proxy

```
/proxy socks5://127.0.0.1:9050   # save and apply at once
/proxy                           # show
/proxy off                       # remove
```
The proxy is stored in the encrypted database and used from the first connection on the next start.
`--proxy=URL` overrides it for one run.

## 🛡 Censorship resistance

Bridges carry libp2p traffic through one or more hops that look like random bytes or like a TLS WebSocket site.

- Operator: `gramium bridge -listen :443 -public host:port` (transport `obfs`, default) or `-transport ws` (TLS + WebSocket; unknown requests get a decoy page or a reverse-proxied real site with `-decoy URL`). It prints a bridge line and keeps its key in `bridge.key`.
- User: `/bridge <line> [<line>...]`; several lines form a chain (max 5 hops, entry sees only the next hop, exit sees only the target). `/bridge off` disables it.
- Bridge mode is outbound only: no listening, no LAN discovery, no DHT serving. Contacts reach you through relays. Add bootstrap nodes by IP (`/bootstrap`), `/dns` addresses are skipped.
- Relay book: every contact gets a list of fallback relays, learned from the contact's own metadata and from addresses seen in use, ranked by success. If a direct dial fails, delivery retries through them. Inspect and edit with `/relays [<contact> [add|remove <multiaddr>]]`. Only TCP relays with public addresses are accepted from contacts (loopback, LAN and link-local relays are ignored); `add` accepts any valid address. Up to 8 per contact, 5 shared. `/privacy minimal` stops advertising yours.

Limits, stated plainly:
- Not tested against real DPI (TSPU, GFW). The protocol is custom and has had no independent crypto review.
- `ws` uses Go's TLS stack; its ClientHello is distinguishable from a browser's (no uTLS). It is not XTLS-Reality: it does not borrow a real site's handshake. Use a real domain and certificate (`-tls-cert`, `-tls-key`) for the best camouflage; a self-signed certificate is pinned instead.
- No QUIC/UDP transport yet.
- Active probing: bridges answer a failed handshake with silence, `ws` bridges with the decoy.
- Private, loopback and link-local targets are refused by bridges unless `-allow-private`.

## ⌨️ Commands

Mouse and keyboard both work: click a chat in the sidebar, scroll with the wheel, click in the input line to place the cursor,
click the "lines below" hint to jump to the newest message. Ctrl+←/→ move by word. `/mouse off` gives text selection back to the terminal
(with the mouse on, hold Shift while dragging to select). On old Windows consoles the mouse may not work; the keyboard always does.

Keyboard only is enough: Tab/Shift+Tab or Ctrl+↑/↓ switch chats, Alt+1..9 jump to a chat, Alt+N to the next unread one,
Alt+↑/↓ (or Ctrl+P/N) browse earlier commands, then ↑/↓ continue; PgUp/PgDn/↑/↓ scroll, Home/End on an empty line jump to the oldest/newest,
F1 shows help, Ctrl+K/U/W delete to end/start/word, Ctrl+←/→ or Alt+B/F move by word. The login prompts use the same editing keys.

Unsent text is kept per chat (a ✎ marks chats with a draft) and survives restarts; lines starting with `/` are never stored.

The **Profile** window (third entry in the sidebar, Alt+3) lists your Peer ID (full 52-character form first, then the short 40-character form), addresses, version, mode, data directory, mailboxes and contact count.
Select a field with ↑/↓ and press Enter, or click it, to copy it. Copying uses OSC 52 (most modern terminals) plus the system clipboard tool when present
(PowerShell on Windows, pbcopy, wl-copy, xclip, xsel, termux). Paste with Ctrl+V or Shift+Insert, or the terminal's own paste (bracketed paste is supported);
line breaks become spaces. If your terminal does not forward the mouse paste, hold Shift while selecting.

Tab completes commands (after `/`), contact names and `#groups`. Scrolling to the top of a chat loads older messages.

A peer ID has two forms, both accepted everywhere: the usual one (52 characters) and a short one (40 characters: the 32-byte public key in Z85, which uses `0-9 a-z A-Z` and `.-:+=^!/*?&<>()[]{}@%$#`). The older 43-character base64url form is still accepted. Quote the short form in a shell.
Invitations are `gramium:group/<binary data in base64url>`.

In a chat, a line without `/` is sent as a message. A line starting with `/` is a command and is never sent.

| Command | Description |
|---------|-------------|
| `/help`, `/exit` | Help; save and quit |
| `/status`, `/addr`, `/ip` | Node status; direct addresses; public IP (ipwho.is, HTTPS) |
| `/me`, `/setmeta <key> <value>` | Profile: `username`, `display_name`, `bio`, `status` |
| `/header [set <name> <value>\|del <name>\|clear]` | Custom headers, sent to contacts. Up to 20; name ≤32, value ≤128 bytes |
| `/changepass` | Change password or login (methods 1 and 2) |
| `/switch <speed\|anonymity>` | Network mode |
| `/add <name> <id>` | Add a contact: peer ID, `gramium:ID` or `/ip4/…/p2p/ID` |
| `/list`, `/whois <contact>`, `/remove <contact>` | Manage contacts |
| `/key <contact> [new\|set <code>\|off]` | Shared key; exchange it in person |
| `/block <contact>`, `/unblock <contact>` | Ignore a peer |
| `/send <contact> <text>` | Send or queue a message |
| `/history <contact> [n]`, `/verify` | History; integrity check |
| `/bootstrap list\|add\|remove` | Bootstrap nodes |
| `/bootstrap public on\|off` | Public libp2p network or private one |
| `/ping <contact>` | Check DHT lookup and connection |
| `/metrics` | Same data as the Metrics view |
| `/lan on\|off`, `/pex on\|off` | Multicast discovery; peer exchange (both on by default) |
| `/search <text>`, `/delete <id\|last>`, `/clear` | Search; delete locally |
| `/timer [off\|30s\|5m\|2h\|7d]` | Disappearing messages in a chat |
| `/safety [verified\|unverify]` | Compare safety numbers |
| `/qr [text\|addr <n>]` | QR code of your ID, any text or an address |
| `/sendfile <name\|#group> <path>` | Send a file |
| `/markdown [on\|off]`, `/markdown spoilers on\|off` | Render markup and LaTeX in messages; show spoilers |
| `/files [open <name>]` | Received files (stored encrypted) |
| `/group create\|list\|invite\|join\|add\|remove\|role\|rename\|edit\|del\|info\|leave` | Group chats |
| `/channel create <name>\|list\|welcome [#channel] <text\|off>` | Channels; `/channel info\|invite\|join\|add\|remove\|role\|rename\|edit\|del\|leave` work as in `/group` (moderator = editor; subscribers join by invitation and stay hidden) |
| `/mailbox add\|remove\|serve\|rotate\|list` | Offline delivery; `rotate` starts a new sealing key now (it also rotates every 3 days) |
| `/saved` | A private chat with yourself for notes: nothing leaves your computer; pinned by default |
| `/pin [chat]`, `/unpin [chat]` | Pin a chat to the top of the list (★); Alt+P does it for the open chat |
| `/cleanup` | Removes leftovers of deleted chats, plaintext copies of opened files and database exports, empties the log, compacts the database |
| `/killpass [off]` | A second password: typed instead of the real one it destroys all data and then reports "wrong password" |
| `/diag` | Checks the connection (peers, bootstrap, reachability, relays, mailboxes) and explains problems |
| `/lock [now\|off\|<minutes>]` | Locks the screen; it also locks after 15 minutes without input (asks for your login secret) |
| `/forward <#number> <to>` | Forward a message; numbers come from `/search` |
| `/search <text> [from:me\|from:them] [since:YYYY-MM-DD] [before:YYYY-MM-DD]` | Search with filters |
| `/padding [1\|4\|16]` | Smallest record you send, in KiB: hides message sizes, costs bandwidth |
| `/privacy [minimal\|normal]` | `minimal` hides client version and system from contacts |
| `/safety <contact> history` | Local record: verification, name changes of the contact |
| `/backup [file]` | Encrypted backup protected by its own passphrase; restore with `gramium -restore <file>` |
| `/bell on\|off` | Sound for new messages |
| `/decryptdb` | Export an **unencrypted** database, including the private key |
| `/purge` | Delete all data |

### Offline delivery

On the always-on node: `/add bob <bob-id>`, then `/mailbox serve on`.
On Bob's node: `/add box <address-from-/addr>`, then `/mailbox add box`, then send a message to each contact.

### Testing on one computer

Run two copies with different `--data-dir` values and add each other's `/ip4/127.0.0.1/...` address.

### Two peers on one network
Run `/addr` on one side. On the other: `/add alice /ip4/192.168.1.5/tcp/40000/p2p/12D3KooW…`, then `/send alice hi`.
The port changes on every start unless you set `--port`.

## ⬆️ Upgrading from an older build

The database is migrated on first start. The original file is kept as `encrypted-gramium.db.bak`.
Older builds could overwrite contact names with names sent by peers. **Check every contact's ID.**

## 🧩 Architecture

- `frontend/`: login and commands. It only calls the `core` API and renders `core.Event`.
- `internal/tui/`: the full-screen interface (standard library only).
- `core/`: `auth.go` (encryption), `store.go` (SQLite), `node.go` (libp2p), `protocol.go` (messages), `transport.go` (proxy).
- `internal/discovery/`: multicast discovery and peer-exchange format.
- `internal/qr/`: QR encoder.
- `internal/safe/`: atomic writes, lock, proxy dialer, sanitizing, rate limit, padding.
- `internal/tunnel/`: bridge protocol (obfuscated handshake, WebSocket, chains, server). `internal/relaybook/`: relay list rules.
- `internal/pq/`, `seal/`, `keyring/`, `grouplog/`, `filexfer/`, `vault/`, `backup/`, `link/`, `diag/`, `clip/`, `sound/`, `qfilter/`: second layer, mailbox sealing and key rotation, group log, file streams, encrypted files, backups, invitation links, diagnostics, clipboard, sound, search filter.

Encryption: Argon2id (time=2, 64 MB, 4 threads), AES-256-GCM, random nonce per save, atomic file replace.

Another interface (GUI) creates a `core.Node` with `Config.OnEvent`, calls `Start`, and calls `Stop` on exit.
Events arrive on background goroutines. Message text from peers is untrusted.

---

## 📄 License

This project is distributed under the **GNU General Public License v3.0** (GPL‑3.0).  
See the [LICENSE](LICENSE) file for full details.

---

## 🤝 Contributing & Contact

We welcome suggestions, bug reports, and pull requests.  
For communication with developers, please use the [Issues](https://github.com/antikorskiy/gramium/issues) section on GitHub.

---

**Gramium** — secure, simple, decentralized. Join the development!