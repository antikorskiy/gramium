# Gramium — Decentralized Messenger

**Gramium** is a secure, decentralized messenger built on libp2p.  
The project is under active development. The current version provides a fully functional **CLI interface** (GUI is disabled).  

The codebase contains commented fragments related to the **Tox** protocol, but **Tox support is completely disabled** and will be reconsidered in the future.

---

## ✨ Features

- **Encrypted local storage**: contacts, messages and keys are stored in an SQLite database encrypted with AES-256-GCM.
- **Three authentication methods**: master password, login + password, BIP-39 seed phrase (12 words).
- **Offline queue**: undelivered messages are retried every 30 seconds while Gramium runs, for up to 7 days.
- **Delivery acknowledgements** (protocol `/gramium/3.0.0`).
- **Second encryption layer inside Noise**: X25519 + ML-KEM-1024, identity signatures, AES-256-GCM, 1 KiB padding.
- **Optional shared key per contact** (`/key`): protects even if the public-key algorithms are broken.
- **Full-screen terminal UI**: chats, unread counters, colours; no extra programs needed.
- **Proxy support**: SOCKS5 and HTTP(S) CONNECT for peer connections and `/ip`.
- **Contacts**: local names that peers cannot change, blocking, rate limits for incoming messages.
- **Local discovery (LSD)**: UDP multicast `239.255.71.82:47821`; works without internet.
- **Peer exchange (PeX)**: Gramium nodes share addresses; contacts are never listed.
- **Every node helps the network**: relay service, and DHT server when publicly reachable.
- **Disappearing messages**, history search and deletion, safety numbers, sound notification.
- **File transfer** up to 100 MiB over a direct connection.
- **Group chats** up to 50 members: signed replicated history, roles, invitation links, no server.
- **Offline delivery** through a contact's always-on node (mailbox).
- **QR code** of your ID at start and in `/me`.
- **Metrics view**: peers, speed, DHT, discovery, messages.
- **libp2p** with Kademlia DHT and Noise transport encryption.

## ⚠️ Privacy limits

- Without `/key`, peer authentication relies on Ed25519, which a large quantum computer could forge.
- The second layer uses Go standard library algorithms, but its protocol is custom and **not audited**.
- No layer protects a compromised device.
- Version 3.0.0 cannot talk to older builds.
- In `speed` mode, peers and DHT nodes see your IP address.
- `anonymity` mode requires `--proxy` and does not listen for direct connections. It is **not** an audited anonymity system. Peer ID stays the same, and relays and peers see traffic timing.
- DNS multiaddresses learned from other peers may be resolved locally, outside the proxy.
- Being reachable behind a proxy depends on finding a public relay. Relays are limited and not guaranteed.
- While Gramium runs, the decrypted database is in process memory. The OS may still write it to swap or hibernation files.
- By default Gramium joins the public libp2p DHT. `/bootstrap public off` separates it, but is not access control.

Protocol, threat model and own bootstrap node: [docs/SECURITY.md](docs/SECURITY.md).
- `/purge` deletes files but cannot guarantee erasure on SSDs, snapshots or backups.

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

## ⌨️ Commands

Mouse and keyboard both work: click a chat in the sidebar, scroll with the wheel, click in the input line to place the cursor,
click the "lines below" hint to jump to the newest message. Ctrl+←/→ move by word. `/mouse off` gives text selection back to the terminal
(with the mouse on, hold Shift while dragging to select). On old Windows consoles the mouse may not work; the keyboard always does.

Keyboard only is enough: Tab/Shift+Tab or Ctrl+↑/↓ switch chats, Alt+1..9 jump to a chat, Alt+N to the next unread one,
Alt+↑/↓ (or Ctrl+P/N) browse earlier commands, then ↑/↓ continue; PgUp/PgDn/↑/↓ scroll, Home/End on an empty line jump to the oldest/newest,
F1 shows help, Ctrl+K/U/W delete to end/start/word, Ctrl+←/→ or Alt+B/F move by word. The login prompts use the same editing keys.

The **Profile** window (third entry in the sidebar, Alt+3) lists your Peer ID (full 52-character form first, then the short 43-character form), addresses, version, mode, data directory, mailboxes and contact count.
Select a field with ↑/↓ and press Enter, or click it, to copy it. Copying uses OSC 52 (most modern terminals) plus the system clipboard tool when present
(PowerShell on Windows, pbcopy, wl-copy, xclip, xsel, termux). Paste with Ctrl+V or Shift+Insert, or the terminal's own paste (bracketed paste is supported);
line breaks become spaces. If your terminal does not forward the mouse paste, hold Shift while selecting.

Tab completes commands (after `/`), contact names and `#groups`. Scrolling to the top of a chat loads older messages.

A peer ID has two forms, both accepted everywhere: the usual one (52 characters) and a packed one (43 characters, the public key in base64url).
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
| `/files [open <name>]` | Received files (stored encrypted) |
| `/group create\|list\|invite\|join\|add\|remove\|role\|rename\|edit\|del\|info\|leave` | Group chats |
| `/mailbox add\|remove\|serve\|rotate\|list` | Offline delivery; `rotate` starts a new sealing key now (it also rotates every 3 days) |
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