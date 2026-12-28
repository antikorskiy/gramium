// IMPORTANT NOTE: TOX SUPPPORT IS DISABLED, BUT DO NOT REMOVE THE COMMENTED CODE FRAGMENTS!!!
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/tyler-smith/go-bip39"
	"golang.org/x/term"

	"gramium/core"
	"gramium/internal/qr"
	"gramium/internal/safe"
	"gramium/internal/sound"
	"gramium/internal/tui"
)

const helpText = `
  BASIC
    /help                        show this help
    /exit                        save and quit
    /status                      node status
    /addr                        your direct addresses and a QR code
    /qr [text | addr <n>]        QR code of your ID, any text or an address
    /ip                          public IP and location (asks ipwho.is over HTTPS)
    /ping <name|id>              check DHT lookup and connection to a contact

  PROFILE
    /me                          your ID and profile
    /setmeta <key> <value>       keys: username, display_name, bio, status
    /header [set <n> <v>|del <n>|clear]  your custom headers, sent to contacts
    /changepass                  change password or login (not for seed phrase)
    /switch <speed|anonymity>    anonymity needs a proxy
    /proxy [url|off]             show, add or remove the saved proxy

  CONTACTS
    /add <name> <id> [id2]       id: peer ID (52, 40 or 43 characters) or /ip4/.../p2p/ID
    /list                        contacts and unknown senders
    /whois <name|id>             details
    /remove <name|id>            delete contact and history
    /key <name> [new|set <code>|off]  extra shared key for one contact
    /block <name|id>             ignore a peer
    /unblock <name|id>

  MESSAGES (in a chat, a line without / is sent; a line with / is never sent)
    /send <name|id|#group> <text>  send; queued and retried while the peer is offline
    /sendfile <name|#group> <path>  send a file (both online, direct connection)
    /files [open <name>]         received files (stored encrypted); open decrypts a copy
    /history <name|id> [n]       last n messages (default 20)
    /verify                      check history integrity
    /search <text>               search this chat, or all chats from the console
    /delete <id|last>            delete one message on this device (ids: /history, /search)
    /clear                       delete the history of this chat on this device
    /timer [off|30s|5m|2h|7d]    disappearing messages in this chat
    /safety [verified|unverify|history]  compare the safety number; history shows what is recorded
    /bridge [<line>...|off]      reach the network through bridges (censorship); several lines = several hops
    /rotate                            new identity key; contacts follow automatically (needs a restart)
    /tor [port|off]                    route everything through a local Tor client (SOCKS5, default 127.0.0.1:9050)
    /export <contact|#group|saved> [json|txt] [path]   save a chat as a PLAIN-TEXT file
    /relays [<contact> [add|remove <multiaddr>]]   fallback relays kept per contact (used when direct paths are blocked)
    /saved                       your private notes chat (nothing leaves this computer)
    /pin [chat] | /unpin [chat]  pin a chat to the top (Alt+P in the chat)
    /cleanup                     remove leftovers of deleted chats, plaintext copies; compact the database
    /killpass [off]              a second password that destroys all data instead of opening it
    /diag                        check the connection and explain problems
    /lock [now|off|<minutes>]    lock the screen (default: after 15 minutes idle)
    /forward <#number> <to>      forward a message (numbers are shown by /search)
    /padding [1|4|16]            smallest record you send, in KiB (hides message sizes)
    /privacy [minimal|normal]    hide client version and system from contacts
    /bell [on|off]               notification sound for new messages
    /mouse [on|off]              mouse in the terminal UI: click chats, wheel scrolls
    /markdown [on|off]           render markup in messages (see below); /markdown spoilers on|off
    (Alt+Enter or a pasted block makes a new line in a message)
    (in the console, name the contact first: /delete bob 5, /timer bob 1h)

  GROUPS (up to 50 members, signed replicated history)
    /group create <name> [contact]...   /group list
    /group invite <group> [contact|id]  single-use link; /group join <link>
    /group add|remove <group> <contact>
    /group role <group> <contact> member|moderator|admin
    /group rename|info|leave <group>
    /group edit <group> <id> <text>     /group del <group> <id>
    /group poll <group> <question> | <answer> | <answer>...   /group vote <group> <id> <n>   /group pin|unpin <group> <id>
    /channel create <name> | list | welcome [#channel] <text|off>   channels: editors post, subscribers read

  MARKUP in messages (shown by the terminal UI; the text is sent as written)
    **bold** *italic* ~~strike~~ ++underline++ ==mark== ||spoiler|| # heading  code: text in backticks (three for a block)
    - list  1. list  - [x] task  > quote  --- rule  | table | rows |  [text](url)  <b>..</b>  [b]..[/b]
    math: $x^2$  \(\alpha\)  $$\frac{a}{b}$$  \[\sum_{i=1}^n i\]  (Greek, operators, fractions, roots, matrices)

  OFFLINE DELIVERY
    /mailbox add|remove <contact>  let their node hold messages for you
    /mailbox serve on|off          hold messages for your contacts
    /mailbox rotate                new sealing key now (also every 3 days)
    /mailbox list
    /backup [file]                 encrypted backup; restore: gramium -restore <file>

  BOOTSTRAP
    /bootstrap list|add|remove [multiaddr]
    /bootstrap public on|off     use public libp2p nodes (off: private network)

  NETWORK
    /metrics                     peers, speed, DHT, discovery (in the full screen: Metrics)
    /lan [on|off]                find peers on the local network by multicast (LSD)
    /pex [on|off]                exchange peer addresses with connected Gramium nodes

  DANGEROUS
    /decryptdb                   write an UNENCRYPTED copy of the database
    /purge                       delete all data`

type cli struct {
	in      *bufio.Reader
	out     sync.Mutex
	node    *core.Node
	auth    *core.AuthManager
	logFile *os.File
	color   bool
	con     tui.Console // the plain terminal at login, then the TUI
	app     atomic.Pointer[tui.App]
	purged  bool

	limitMu sync.Mutex
	limits  map[string]int // messages shown per chat, grown by scrolling up
}

const (
	startMessages = 500
	maxMessages   = 20000
)

// More loads older messages of a chat.
func (c *cli) More(id string) {
	c.limitMu.Lock()
	defer c.limitMu.Unlock()
	if c.limits == nil {
		c.limits = make(map[string]int)
	}
	c.limits[id] = min(max(c.limits[id], startMessages)*2, maxMessages)
}

var prefixStyles = []struct {
	prefix string
	style  tui.Style
}{
	{"[OK]", tui.Good}, {"[ERROR]", tui.Bad}, {"[WARN", tui.Warn}, {"[QUEUED]", tui.Warn},
	{"[INFO]", tui.Info}, {"[AUTH]", tui.Info}, {"[START]", tui.Info}, {"[ID]", tui.Info},
}

func styleOf(text string) tui.Style {
	text = strings.TrimSpace(text)
	for _, p := range prefixStyles {
		if strings.HasPrefix(text, p.prefix) {
			return p.style
		}
	}
	return tui.Plain
}

func (c *cli) printf(format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	c.con.Print(styleOf(text), text)
}

func (c *cli) println(args ...any) {
	text := fmt.Sprintln(args...)
	c.con.Print(styleOf(text), text)
}

var ansi = map[tui.Style]string{tui.QR: "30;107", tui.Info: "36", tui.Good: "32", tui.Warn: "33", tui.Bad: "31", tui.Dim: "2"}

// plainConsole is the line-by-line interface used for login and with --plain.
type plainConsole struct{ c *cli }

func (p plainConsole) Print(style tui.Style, text string) {
	text = strings.TrimRight(text, "\n")
	if style == tui.Plain && p.c.color {
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			lines[i] = tui.Highlight(line)
		}
		text = strings.Join(lines, "\n")
	}
	if code := ansi[style]; code != "" && p.c.color {
		text = "\033[" + code + "m" + text + "\033[0m"
	}
	fmt.Println(text)
}

func (p plainConsole) Current() string { return "" }

func (p plainConsole) Ask(prompt string, secret bool) (string, error) {
	if secret {
		return p.c.readSecret(prompt + " ")
	}
	return p.c.readLine(prompt + " ")
}

func clearScreen() {
	fmt.Print("\033[2J\033[3J\033[H") // 3J also drops scrollback with secrets
}

func banner(color bool) {
	for i, line := range []string{
		" ██████╗ ██████╗  █████╗ ███╗   ███╗██╗██╗   ██╗███╗   ███╗\n",
		"██╔════╝ ██╔══██╗██╔══██╗████╗ ████║██║██║   ██║████╗ ████║\n",
		"██║  ███╗██████╔╝███████║██╔████╔██║██║██║   ██║██╔████╔██║\n",
		"██║   ██║██╔══██╗██╔══██║██║╚██╔╝██║██║██║   ██║██║╚██╔╝██║\n",
		"╚██████╔╝██║  ██║██║  ██║██║ ╚═╝ ██║██║╚██████╔╝██║ ╚═╝ ██║\n",
		" ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝ ╚═════╝ ╚═╝     ╚═╝\n",
		"                The decentralized network                  \n\n",
	} {
		if color {
			// A gradient from cyan through blue to magenta.
			line = fmt.Sprintf("\033[38;5;%dm%s\033[0m", []int{51, 45, 39, 33, 99, 135, 213}[i], line)
		}
		fmt.Print(line)
	}
}

// clean makes untrusted text safe for the terminal.
func clean(s string) string {
	return safe.Text(s, core.MaxMessageSize)
}

// edit reads a line with the terminal's own editing keys, character by character, so
// that Backspace works with any alphabet. It returns false if stdin is not a terminal.
func (c *cli) edit(prompt string, secret bool) (string, bool, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) || !term.IsTerminal(int(os.Stdout.Fd())) || c.in.Buffered() > 0 {
		return "", false, nil
	}
	state, err := term.MakeRaw(fd)
	if err != nil {
		return "", false, nil
	}
	defer term.Restore(fd, state)
	restore, _ := tui.EnableVT()
	defer restore()
	cols, _, _ := term.GetSize(int(os.Stdout.Fd()))
	text, err := tui.ReadLine(os.Stdin, os.Stdout, prompt, secret, cols)
	return text, true, err
}

func (c *cli) readLine(prompt string) (string, error) {
	if text, ok, err := c.edit(prompt, false); ok {
		return strings.TrimSpace(text), err
	}
	fmt.Print(prompt)
	line, err := c.in.ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (c *cli) readSecret(prompt string) (string, error) {
	if text, ok, err := c.edit(prompt, true); ok {
		return text, err
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) || c.in.Buffered() > 0 {
		return c.readLine(prompt)
	}
	fmt.Print(prompt)
	secret, err := term.ReadPassword(fd)
	fmt.Println()
	return string(secret), err
}

// credentials asks for the existing secret in the form the database was encrypted with.
func (c *cli) credentials(method int) (password, login string, err error) {
	switch method {
	case core.MethodPassword:
		password, err = c.con.Ask("[AUTH] Enter master key: ", true)
	case core.MethodLoginPassword:
		if login, err = c.con.Ask("[AUTH] Enter login: ", false); err != nil {
			return "", "", err
		}
		var pw string
		pw, err = c.con.Ask("[AUTH] Enter password: ", true)
		password = login + ";" + pw
	case core.MethodSeed:
		var phrase string
		phrase, err = c.con.Ask("[AUTH] Enter seed phrase (12 words): ", true)
		password = strings.ToLower(strings.Join(strings.Fields(phrase), " "))
	default: // 4: created by a bug in older builds with an empty password
		c.println("[WARNING] This database has an EMPTY password. Set one now with /changepass.")
	}
	return password, login, err
}

func (c *cli) newPassword(prompt string) (string, error) {
	for {
		first, err := c.con.Ask(prompt, true)
		if err != nil {
			return "", err
		}
		if len(first) < core.MinPasswordLength {
			c.printf("[ERROR] Use at least %d characters\n", core.MinPasswordLength)
			continue
		}
		second, err := c.con.Ask("Repeat: ", true)
		if err != nil {
			return "", err
		}
		if first == second {
			return first, nil
		}
		c.println("[ERROR] Passwords do not match")
	}
}

func (c *cli) create() (string, error) {
	c.println("[AUTH] Welcome to Gramium!")
	username, err := c.con.Ask("Enter your username (visible to peers you write to): ", false)
	if err != nil {
		return "", err
	}
	username = safe.Text(username, 64)
	if username == "" {
		username = "user"
	}
	c.println("\nWARNING! If you forget your authentication details, the account cannot be recovered.")
	c.println("\n  1. Master key (password)\n  2. Login + password\n  3. Seed phrase (BIP-39, 12 words)")
	method := 0
	for method < core.MethodPassword || method > core.MethodSeed {
		answer, err := c.con.Ask("Your choice (1-3): ", false)
		if err != nil {
			return "", err
		}
		method, _ = strconv.Atoi(answer)
	}

	var password string
	switch method {
	case core.MethodPassword:
		password, err = c.newPassword("Create a master key: ")
	case core.MethodLoginPassword:
		var login, pw string
		if login, err = c.con.Ask("Enter a login (email, phone, anything): ", false); err != nil {
			return "", err
		}
		pw, err = c.newPassword("Enter password: ")
		password = login + ";" + pw
	case core.MethodSeed:
		entropy, entropyErr := bip39.NewEntropy(128)
		if entropyErr != nil {
			return "", entropyErr
		}
		if password, err = bip39.NewMnemonic(entropy); err != nil {
			return "", err
		}
		c.printf("\nYour seed phrase (write it down):\n\n    %s\n\n", password)
		_, err = c.con.Ask("Press Enter to continue (the screen will be cleared)...", false)
	}
	if err != nil {
		return "", err
	}
	meta := &core.PeerMeta{Username: username, ClientName: "Gramium-Genesis-CLI", ClientVersion: "1.1.0", Status: "online"}
	if err := c.auth.CreateDatabase(password, meta, method); err != nil {
		return "", err
	}
	return password, nil
}

func (c *cli) onEvent(e core.Event) {
	if e.Kind == core.EventWarning {
		logrus.Warn(e.Text)
	}
	label := clean(e.Contact.Label())
	chat, group := e.Contact.PeerID, ""
	if e.Message.Group != "" {
		chat = "#" + e.Message.Group
		if g, err := c.node.FindGroup(chat); err == nil {
			group = "#" + clean(g.Name) + " "
		}
	}
	var style tui.Style
	var line string
	switch e.Kind {
	case core.EventMessage:
		style, line = tui.Info, fmt.Sprintf("[MESSAGE] %s[%s] %s", group, label, clean(e.Message.Text))
	case core.EventDelivered:
		style, line = tui.Good, "[OK] Queued message to "+label+" was sent"
		if e.Message.State == core.StateMailbox {
			line = "[OK] Queued message to " + label + " was left in the mailbox"
		}
	case core.EventFailed:
		style, line = tui.Bad, "[ERROR] Gave up on a queued message to "+label
	case core.EventWarning:
		style, line = tui.Warn, "[WARNING] "+clean(e.Text)
	case core.EventNotice:
		line = clean(e.Text)
		style = styleOf(line)
	}
	if app := c.app.Load(); app != nil {
		switch {
		case e.Kind == core.EventMessage:
			if c.node.Bell() {
				app.Ring()
			}
			app.Incoming(chat, true)
			if e.Contact.Name == "" && group == "" {
				app.Notify("", tui.Warn, "Message from "+label+"\nSave: /add <name> "+e.Contact.PeerID)
			}
		case e.Kind == core.EventWarning, e.Kind == core.EventNotice:
			app.Notify(e.Contact.PeerID, style, line)
		default:
			app.Incoming(chat, false)
			if e.Message.Group == "" { // one line per member would flood the chat
				app.Notify(chat, style, line)
			}
		}
		return
	}
	if e.Kind == core.EventDelivered && e.Message.Group != "" {
		return
	}
	c.out.Lock()
	defer c.out.Unlock()
	fmt.Println()
	if e.Kind == core.EventMessage && c.node.Bell() {
		if !sound.Play() {
			fmt.Print("\a")
		}
	}
	plainConsole{c}.Print(style, line)
	fmt.Print("> ")
}

// The methods below let the TUI drive the application.

func (c *cli) Contacts() ([]tui.Contact, error) {
	contacts, err := c.node.Contacts()
	if err != nil {
		return nil, err
	}
	var out []tui.Contact
	groups, err := c.node.Groups()
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		out = append(out, tui.Contact{ID: "#" + g.ID, Name: g.Name, Group: true})
	}
	for _, k := range contacts {
		if k.PeerID != "" {
			entry := tui.Contact{ID: k.PeerID, Name: k.ShortLabel(), Unknown: k.Name == "", Blocked: k.Blocked}
			if !c.node.IsSelf(k.PeerID) { // there is no one to compare with in the Saved chat
				entry.Fingerprint, entry.Emoji, entry.Verified = c.node.Fingerprint(k.PeerID)
			}
			out = append(out, entry)
		}
	}
	return tui.PinFirst(out, c.node.Pins()), nil
}

// Drafts, SetDraft and SetPinned make unsent text and pins work (tui.Drafter, tui.Pinner).
func (c *cli) Drafts() map[string]string { return c.node.Drafts() }

func (c *cli) SetDraft(id, text string) { c.node.SetDraft(id, text) }

func (c *cli) SetPinned(id string, on bool) error { return c.node.SetPinned(id, on) }

func (c *cli) History(id string) ([]tui.Message, error) {
	history := c.node.History
	if strings.HasPrefix(id, "#") {
		history = c.node.GroupHistory
	}
	c.limitMu.Lock()
	limit := max(c.limits[id], startMessages)
	c.limitMu.Unlock()
	messages, err := history(id, limit)
	if err != nil {
		return nil, err
	}
	out := make([]tui.Message, len(messages))
	for i, m := range messages {
		out[i] = tui.Message{Outgoing: m.Outgoing, Text: m.Text, Time: m.Time, Who: m.Sender}
		if m.Outgoing {
			out[i].Mark = marks[m.State]
		}
	}
	return out, nil
}

func (c *cli) Status() []string {
	s := c.node.GetStatus()
	route := "direct"
	if c.node.Proxy() != "" {
		route = "proxy"
	}
	return []string{c.node.GetMyMeta().Username, s.Mode, route, fmt.Sprintf("%d peers", s.ConnectedPeers)}
}

func (c *cli) Send(id, text string) error {
	if strings.HasPrefix(id, "#") {
		return c.node.SendGroup(id, text)
	}
	return c.node.QueueMessage(id, text)
}

func (c *cli) Command(line string, _ tui.Console) (bool, error) {
	cmd, rest := cut(line)
	if cmd == "/exit" {
		return true, nil
	}
	return c.run(cmd, rest)
}

var marks = map[core.MessageState]string{core.StateDelivered: "delivered", core.StatePending: "queued", core.StateFailed: "failed", core.StateSent: "unconfirmed", core.StateMailbox: "in mailbox"}

// RunCLI returns the process exit code.
func RunCLI(opts options) int {
	interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	restoreConsole, vtErr := tui.EnableVT()
	defer restoreConsole()
	ansiOK := interactive && vtErr == nil
	color := ansiOK && os.Getenv("NO_COLOR") == ""
	if ansiOK {
		fmt.Print("\033]0;Gramium\007") // window title
		clearScreen()
	}
	banner(color)
	fmt.Println("[INFO] Compile Gramium from the official source; do not run binaries built by others.")

	dir := opts.dataDir
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Printf("[ERROR] No home directory, use --data-dir: %v\n", err)
			return 1
		}
		dir = filepath.Join(home, ".gramium")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		fmt.Printf("[ERROR] Failed to create data directory: %v\n", err)
		return 1
	}
	dbPath := filepath.Join(dir, "encrypted-gramium.db")
	c := &cli{in: bufio.NewReader(os.Stdin), auth: core.NewAuthManager(dbPath), color: color}
	c.con = plainConsole{c}
	if opts.readOnly {
		if opts.restore != "" || !c.auth.AuthMetaExists() {
			fmt.Println("[ERROR] -readonly needs an existing account and cannot restore or create one")
			return 1
		}
		c.auth.ReadOnly = true
	}

	// Save and remove the plaintext working copy on Ctrl+C, kill or terminal close.
	var running atomic.Pointer[core.Node]
	state, stateErr := term.GetState(int(os.Stdin.Fd()))
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-signals
		// The TUI restores the terminal and saves on its own way out.
		if app := c.app.Load(); app != nil {
			app.Close()
			<-signals // a second signal forces the exit below
		}
		if stateErr == nil {
			term.Restore(int(os.Stdin.Fd()), state)
		}
		var err error
		if n := running.Load(); n != nil {
			err = n.Stop()
		} else {
			err = c.auth.CloseDatabase()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "\n[ERROR] Failed to save: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}()

	if err := c.auth.Lock(); err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return 1
	}
	defer c.auth.CloseDatabase()

	if f, err := os.OpenFile(filepath.Join(dir, "gramium.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err != nil {
		fmt.Printf("[WARN] Failed to open log file: %v\n", err)
	} else {
		c.logFile = f
		// Windows cannot delete an open file, so the log is closed before a wipe.
		c.auth.BeforeWipe = func() {
			logrus.SetOutput(io.Discard)
			log.SetOutput(io.Discard)
			f.Close()
		}
		logrus.SetOutput(f)
		logrus.SetFormatter(&logrus.TextFormatter{FullTimestamp: true})
		log.SetOutput(f)
	}

	var password string
	_, err := os.Stat(dbPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if opts.restore != "" {
			password, err = c.restore(opts.restore)
		} else {
			password, err = c.create()
		}
	case err == nil:
		var method int
		if method, err = c.auth.LoadAuthMeta(); err == nil {
			password, _, err = c.credentials(method)
		}
	}
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return 1
	}

	if ansiOK {
		clearScreen()
	}
	banner(color)
	if opts.readOnly {
		fmt.Println("[INFO] Read-only session: nothing is sent, received, saved or changed. Peers retry delivery later.")
	}
	fmt.Println("[INFO] Opening database and starting the network...")

	node, err := core.NewNode(&core.Config{
		Mode:     opts.mode,
		DBPath:   dbPath,
		ProxyURL: opts.proxy,
		Port:     opts.port,
		Version:  version,
		OnEvent:  c.onEvent,
		Auth:     c.auth,
		ReadOnly: opts.readOnly,
	}, password)
	if err != nil {
		fmt.Printf("[ERROR] Startup failed: %v\n", err)
		return 1
	}
	c.node = node
	running.Store(node)
	if _, err := node.SavedContact(); err != nil {
		c.printf("[WARN] Saved chat: %v\n", err)
	}

	code := 0
	if err := node.Start(); err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		code = 1
	} else if ansiOK && !opts.plain {
		if err := c.runTUI(); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			code = 1
		}
	} else {
		c.println("[START] Mode:", node.Mode())
		c.warnNetwork()
		c.printID()
		c.println("\n[INFO] Enter a command (/help for list)")
		c.loop()
	}
	if err := node.Stop(); err != nil && !c.auth.Wiped() {
		fmt.Printf("[ERROR] Failed to save database: %v\n", err)
		code = 1
	}
	if c.auth.Wiped() {
		fmt.Println("[ERROR] invalid password") // what a wrong password looks like
		return 1
	}
	if c.purged {
		fmt.Println("[OK] All data deleted.")
	}
	fmt.Println("[INFO] Goodbye!")
	return code
}

func (c *cli) runTUI() error {
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, state)
	// Raw mode resets console flags on some systems.
	restore, err := tui.EnableVT()
	defer restore()
	if err != nil {
		return err
	}

	app := tui.New(c, c.color)
	app.Commands = commandNames
	app.SetMouse(c.node.UIMouse())
	app.SetMarkdown(c.node.UIMarkdown(), c.node.UISpoilers())
	c.con = app
	c.warnNetwork()
	app.Print(tui.Dim, "Add a contact: /add <name> <id>   Proxy: /proxy   All commands: /help")
	c.printID() // last, so that the whole QR code is on screen
	c.app.Store(app)
	defer func() {
		c.app.Store(nil)
		c.con = plainConsole{c}
	}()
	// Libraries logging to stderr would corrupt the screen.
	stderr := os.Stderr
	if c.logFile != nil {
		os.Stderr = c.logFile
		defer func() { os.Stderr = stderr }()
	}
	return app.Run(os.Stdin, os.Stdout, func() (int, int, error) { return term.GetSize(int(os.Stdout.Fd())) })
}

func (c *cli) loop() {
	for {
		input, err := c.readLine("> ")
		if err != nil {
			return
		}
		if input == "" {
			continue
		}
		cmd, rest := cut(input)
		if cmd == "/exit" {
			return
		}
		quit, err := c.run(cmd, rest)
		if err != nil {
			fmt.Printf("[ERROR] %s\n", clean(err.Error()))
		}
		if quit {
			return
		}
	}
}

// cut splits off the first word and keeps the spacing of the rest.
func cut(s string) (string, string) {
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimSpace(s[i:])
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func suffix(m core.Message) string {
	if mark := marks[m.State]; mark != "" && m.Outgoing {
		return " (" + mark + ")"
	}
	return ""
}

func usage(text string) error {
	return errors.New("usage: " + text)
}

// readOnlyBlocked are the commands that change data on this computer and are not covered by the core guards.
var readOnlyBlocked = map[string]bool{"/purge": true, "/changepass": true, "/killpass": true}

func (c *cli) run(cmd, rest string) (quit bool, err error) {
	node := c.node
	if node.ReadOnly() && readOnlyBlocked[cmd] {
		return false, core.ErrReadOnly
	}
	args := strings.Fields(rest)
	// Inside a chat the contact may be left out.
	current := c.con.Current()
	if strings.HasPrefix(current, "#") {
		if err := checkGroupChat(cmd, args); err != nil {
			return false, err
		}
	} else if current != "" {
		switch {
		case cmd == "/add" && len(args) == 1:
			args = append(args, current)
		case cmd == "/delete" && len(args) == 1, cmd == "/timer" && len(args) <= 1 && isTimerArg(args),
			cmd == "/safety" && (len(args) == 0 || len(args) == 1 && isSafetyArg(args[0])):
			args = append([]string{current}, args...)
		case (cmd == "/whois" || cmd == "/block" || cmd == "/unblock" || cmd == "/clear") && len(args) == 0:
			args = []string{current}
		}
	}

	if cmd == "/sendfile" && c.con.Current() != "" && !c.isContact(args) {
		args, rest = append([]string{current}, args...), current+" "+rest
	}

	switch cmd {
	case "/group":
		return false, c.group(rest)

	case "/channel":
		return false, c.channel(rest)

	case "/sendfile":
		who, path := cut(rest)
		if who == "" || path == "" {
			return false, usage("/sendfile <contact> <path>")
		}
		if err := node.SendFile(who, unquote(path)); err != nil {
			return false, err
		}
		c.println("[INFO] Sending; keep Gramium running")

	case "/files":
		return false, c.files(args)

	case "/mailbox":
		return false, c.mailbox(args)

	case "/help":
		c.println(helpText)

	case "/proxy":
		return false, c.proxy(args)

	case "/export":
		return false, c.export(args)

	case "/tor":
		return false, c.tor(args)

	case "/rotate":
		return false, c.rotate()

	case "/me":
		m := node.GetMyMeta()
		//TOX DISABLED!!!
		//
		//if toxID, ok := ids["tox"]; ok {
		//    c.printf("[TOX] Tox ID: %s\n", toxID)
		//} else {
		//    c.println("[TOX] Tox is not running")
		//}
		//
		//TOX DISABLED!!!
		c.printf("[USER] Username: %s\n[DISPLAY] %s\n[BIO] %s\n[STATUS] %s\n[CLIENT] %s v%s\n",
			clean(m.Username), clean(m.DisplayName), clean(m.Bio), clean(m.Status), m.ClientName, m.ClientVersion)
		c.printID()

	case "/setmeta":
		key, value := cut(rest)
		if key == "" || value == "" {
			return false, usage("/setmeta <key> <value>")
		}
		if err := node.SetProfile(key, unquote(value)); err != nil {
			return false, err
		}
		c.println("[OK] Profile updated")

	case "/status":
		s := node.GetStatus()
		c.printf("Peer ID:    %s\nMode:       %s\nContacts:   %d\nConnected:  %d peers\nBootstrap:  %d ok, %d failed\n",
			s.PeerID, s.Mode, s.ContactsCount, s.ConnectedPeers, s.BootstrapOK, s.BootstrapFailed)
		network := "private"
		if s.PublicDHT {
			network = "public"
		}
		c.printf("Network:    %s DHT, %d peers in routing table\n", network, s.RoutingTable)
		for _, a := range s.ConnectedAddrs {
			c.println("    [ONLINE]", a)
		}
		for _, a := range s.FailedAddrs {
			c.println("    [OFFLINE]", a)
		}

	case "/addr":
		addrs := node.Addrs()
		if len(addrs) == 0 {
			c.println("[INFO] No addresses yet (behind a proxy a relay address may take a minute)")
		}
		for i, a := range addrs {
			c.printf("  %d. %s\n", i+1, a)
		}
		for i, a := range addrs {
			if !loopback(a) {
				c.printAddrQR(i+1, a)
			}
		}

	case "/qr":
		return false, c.qrCommand(rest)

	case "/ping":
		if len(args) != 1 {
			return false, usage("/ping <name|id>")
		}
		report, err := node.Ping(args[0])
		if err != nil {
			return false, err
		}
		for _, line := range report {
			c.println("[INFO]", clean(line))
		}

	case "/metrics":
		for _, line := range c.Metrics() {
			c.con.Print(line.Style, line.Text)
		}

	case "/lan", "/pex":
		return false, c.discoveryCommand(cmd, args)

	case "/search", "/delete", "/clear", "/timer", "/safety", "/bell", "/mouse", "/markdown", "/padding", "/privacy", "/diag", "/lock", "/forward", "/saved", "/pin", "/unpin", "/killpass", "/cleanup", "/bridge", "/relays":
		return false, c.historyCommand(cmd, rest, args)

	case "/bootstrap":
		sub, addr := cut(rest)
		switch {
		case sub == "public" && (addr == "on" || addr == "off"):
			if err := node.SetPublicBootstrap(addr == "on"); err != nil {
				return false, err
			}
			if addr == "off" {
				c.println("[OK] Private network: only your bootstrap nodes and direct addresses are used")
			} else {
				c.println("[OK] Public libp2p network enabled")
			}
		case sub == "list":
			peers, err := node.ListBootstrapPeers()
			if err != nil {
				return false, err
			}
			if len(peers) == 0 {
				if node.PublicBootstrap() {
					c.println("[INFO] None configured; libp2p default nodes are used")
				} else {
					c.println("[INFO] None configured and public nodes are off")
				}
			}
			for i, p := range peers {
				c.printf("  %d. %s\n", i+1, p)
				c.printAddrQR(i+1, p)
			}
		case sub == "add" && addr != "":
			if err := node.AddBootstrapPeer(addr); err != nil {
				return false, err
			}
			c.println("[OK] Added; used after restart or /switch")
		case sub == "remove" && addr != "":
			if err := node.RemoveBootstrapPeer(addr); err != nil {
				return false, err
			}
			c.println("[OK] Removed")
		default:
			return false, usage("/bootstrap list | add <addr> | remove <addr> | public on|off")
		}

	case "/changepass":
		return false, c.changePassword()

	case "/switch":
		if len(args) != 1 {
			return false, usage("/switch <speed|anonymity>")
		}
		if err := node.SwitchMode(args[0]); err != nil {
			return false, err
		}
		c.warnNetwork()
		c.println("[OK] Mode:", node.Mode())

	case "/add":
		if len(args) < 2 || len(args) > 3 {
			return false, usage("/add <name> <id1> [id2]")
		}
		var peerID, toxID string
		for _, id := range args[1:] {
			if strings.HasPrefix(id, "tox:") {
				toxID = strings.TrimPrefix(id, "tox:")
			} else {
				peerID = id
			}
		}
		if err := node.AddContact(args[0], peerID, toxID); err != nil {
			return false, err
		}
		c.println("[OK] Contact saved:", args[0])

	case "/list":
		contacts, err := node.Contacts()
		if err != nil {
			return false, err
		}
		if len(contacts) == 0 {
			c.println("[INFO] No contacts")
		}
		for _, k := range contacts {
			flags := ""
			if k.Blocked {
				flags = " [BLOCKED]"
			}
			status := k.Status
			if status == "" {
				status = "unknown"
			}
			c.printf("  - %s [%s] gramium:%s%s\n", clean(k.Label()), clean(status), k.PeerID, flags)
		}

	case "/whois":
		if len(args) != 1 {
			return false, usage("/whois <name|id>")
		}
		k, err := node.FindContact(args[0])
		if err != nil {
			return false, err
		}
		c.printf("[NAME] %s\n", clean(k.Label()))
		if k.PeerID != "" {
			c.printIDForms("ID", k.PeerID)
		}
		c.printf("Claims to be: %s %s\n", clean(k.Username), clean(k.DisplayName))
		c.printf("[BIO] %s\n[STATUS] %s\n[CLIENT] %s %s %s\n",
			clean(k.Bio), clean(k.Status), clean(k.ClientName), clean(k.ClientVersion), clean(k.ClientOS))
		if !k.LastSeen.IsZero() {
			c.println("[SEEN]", k.LastSeen.Format("2006-01-02 15:04"))
		}
		headers, err := node.ContactHeaders(k.ID)
		if err != nil {
			return false, err
		}
		for _, h := range headers {
			c.printf("[HEADER] %s: %s\n", clean(h.Name), clean(h.Value))
		}

	case "/header":
		return false, c.header(rest)

	case "/key":
		return false, c.sharedKey(args)

	case "/remove", "/block", "/unblock":
		if len(args) != 1 {
			return false, usage(cmd + " <name|id>")
		}
		if cmd == "/remove" {
			err = node.RemoveContact(args[0])
		} else {
			err = node.SetBlocked(args[0], cmd == "/block")
		}
		if err != nil {
			return false, err
		}
		c.println("[OK] Done")

	case "/send":
		//TOX DISABLED!!!
		//
		//if len(fields) < 4 {
		//
		//protocol := fields[1]
		//to := fields[2]
		//message := strings.Join(fields[3:], " ")
		//if protocol != "gramium" && protocol != "tox" {
		//    c.println("[ERROR] Protocol must be gramium or tox")
		//    continue
		//}
		//if err := node.SendMessage(to, []byte(message), protocol); err != nil {
		//c.printf("[OK] Message sent via %s\n", protocol)
		//
		//TOX DISABLED!!!
		to, message := cut(rest)
		if to == "" || message == "" {
			return false, usage("/send <name|id|#group> <message>")
		}
		if strings.HasPrefix(to, "#") {
			if err := node.SendGroup(to, unquote(message)); err != nil {
				return false, err
			}
			c.println("[OK] Queued for the group")
			return false, nil
		}
		res, err := node.SendMessage(to, []byte(unquote(message)), "gramium")
		if err != nil {
			return false, err
		}
		switch res.Message.State {
		case core.StateDelivered:
			c.println("[OK] Delivered")
		case core.StateMailbox:
			c.println("[OK] The peer is offline; left in the mailbox")
		case core.StateSent:
			c.println("[OK] Sent (old client, delivery not confirmed)")
		default:
			reason := "queued behind earlier messages"
			if res.Reason != nil {
				reason = res.Reason.Error()
			}
			c.println("[QUEUED] Will retry while Gramium runs:", clean(reason))
		}

	case "/history":
		if current := c.con.Current(); strings.HasPrefix(current, "#") && len(args) == 0 {
			args = []string{current}
		}
		if len(args) < 1 || len(args) > 2 {
			return false, usage("/history <name|id> [n]")
		}
		limit := 20
		if len(args) == 2 {
			if limit, err = strconv.Atoi(args[1]); err != nil || limit < 1 {
				return false, usage("/history <name|id> [n]")
			}
		}
		history := node.History
		if strings.HasPrefix(args[0], "#") {
			history = node.GroupHistory
		}
		messages, err := history(args[0], limit)
		if err != nil {
			return false, err
		}
		if len(messages) == 0 {
			c.println("[INFO] No messages with this contact")
		}
		for _, m := range messages {
			direction := "←"
			if m.Outgoing {
				direction = "→"
			}
			text := clean(m.Text)
			id := strconv.FormatInt(m.ID, 10)
			if m.Group != "" {
				id, text = m.Ref, clean(m.Sender)+": "+text
			}
			c.printf("  %s #%s [%s] %s%s\n", direction, id, m.Time.Format("2006-01-02 15:04"), text, suffix(m))
		}

	case "/verify":
		if err := node.VerifyIntegrity(); err != nil {
			return false, err
		}
		c.println("[OK] History integrity verified")

	case "/ip":
		info, err := node.GetIPInfo()
		if err != nil {
			return false, err
		}
		c.printf("[IP] %s (%s/%s/%s - %.4f,%.4f); TZ: %s; ISP: %s; AS: %d\n",
			info.Query, info.Country, info.RegionName, info.City, info.Lat, info.Lon, info.Timezone.ID, info.Connection.ISP, info.Connection.ASN)

	case "/decryptdb":
		c.println("[WARNING] The copy is NOT encrypted and contains your messages and private key.")
		c.println("[WARNING] It will be written to", node.DecryptedExportPath())
		answer, err := c.con.Ask("Continue? (y/N): ", false)
		if err != nil || !strings.EqualFold(answer, "y") {
			return false, err
		}
		password, err := c.currentPassword()
		if err != nil {
			return false, err
		}
		if err := node.ExportDecryptedDB(password); err != nil {
			return false, err
		}
		c.println("[OK] Exported to", node.DecryptedExportPath())

	case "/backup":
		if len(args) > 1 {
			return false, errors.New("usage: /backup [file]")
		}
		path := ""
		if len(args) == 1 {
			path = unquote(args[0])
		}
		c.println("[INFO] The backup holds all contacts, history and keys. It is protected by its own passphrase.")
		c.println("[INFO] Keep that passphrase: without it the backup cannot be opened. Store the file away from this computer.")
		password, err := c.currentPassword()
		if err != nil {
			return false, err
		}
		passphrase, err := c.newPassword("[BACKUP] New backup passphrase: ")
		if err != nil {
			return false, err
		}
		done, err := node.Backup(password, passphrase, path)
		if err != nil {
			return false, err
		}
		c.println("[OK] Backup written to", done)
		c.println("[INFO] Restore on an empty data directory: gramium -restore <file>")

	case "/purge":
		answer, err := c.con.Ask("[WARNING] Delete contacts, history and keys forever? (y/N): ", false)
		if err != nil || !strings.EqualFold(answer, "y") {
			return false, err
		}
		password, err := c.currentPassword()
		if err != nil {
			return false, err
		}
		if err := c.auth.VerifyPassword(password); err != nil {
			return false, err
		}
		// Windows cannot delete an open file.
		logrus.SetOutput(io.Discard)
		log.SetOutput(io.Discard)
		if c.logFile != nil {
			c.logFile.Close()
		}
		err = c.auth.PurgeDatabase(password)
		c.purged = err == nil
		return true, err

	default:
		return false, errors.New("unknown command, type /help")
	}
	return false, nil
}

// restore creates the account from a backup and returns the password it is now protected with.
func (c *cli) restore(path string) (string, error) {
	c.println("[AUTH] Restoring from", path)
	passphrase, err := c.con.Ask("[BACKUP] Backup passphrase: ", true)
	if err != nil {
		return "", err
	}
	password, err := c.newPassword("[AUTH] New master key for this computer: ")
	if err != nil {
		return "", err
	}
	if err := c.auth.RestoreBackup(unquote(path), passphrase, password); err != nil {
		return "", err
	}
	c.println("[OK] Account restored. Sign in with the new master key.")
	return password, nil
}

func (c *cli) currentPassword() (string, error) {
	method, err := c.auth.LoadAuthMeta()
	if err != nil {
		return "", err
	}
	password, _, err := c.credentials(method)
	return password, err
}

func (c *cli) changePassword() error {
	method, err := c.auth.LoadAuthMeta()
	if err != nil {
		return err
	}
	if method == core.MethodSeed {
		return errors.New("a seed phrase cannot be changed")
	}
	old, _, err := c.credentials(method)
	if err != nil {
		return err
	}
	if err := c.auth.VerifyPassword(old); err != nil {
		return err
	}
	var login string
	if method == core.MethodLoginPassword {
		if login, err = c.con.Ask("[AUTH] New login: ", false); err != nil {
			return err
		}
	}
	password, err := c.newPassword("[AUTH] New password: ")
	if err != nil {
		return err
	}
	if method == core.MethodLoginPassword {
		password = login + ";" + password
	}
	if err := c.auth.ChangePassword(old, password); err != nil {
		return err
	}
	if method == 4 {
		if err := c.auth.SaveAuthMeta(core.MethodPassword); err != nil {
			return err
		}
	}
	c.println("[OK] Password changed")
	return nil
}

// proxy shows, sets or removes the saved proxy.
func (c *cli) proxy(args []string) error {
	node := c.node
	switch {
	case len(args) == 0:
		if current := node.Proxy(); current != "" {
			c.println("[INFO] Proxy:", core.RedactProxy(current))
		} else {
			c.println("[INFO] No proxy. Add one: /proxy socks5://127.0.0.1:9050")
		}
		return nil
	case len(args) != 1:
		return usage("/proxy [socks5://host:port | http://host:port | off]")
	case args[0] == "off":
		if err := node.SetProxy(""); err != nil {
			return err
		}
		c.println("[OK] Proxy removed; connections are direct now")
		return nil
	}
	if err := node.SetProxy(args[0]); err != nil {
		return err
	}
	c.println("[OK] Proxy saved and applied:", core.RedactProxy(args[0]))
	c.warnNetwork()
	if u, err := url.Parse(args[0]); err == nil && !strings.HasPrefix(args[0], safe.BridgePrefix) {
		conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			c.println("[WARNING] The proxy does not answer; nothing will connect until it does")
		} else {
			conn.Close()
		}
	}
	return nil
}

// sharedKey shows, creates, stores or removes the pre-shared key of a contact.
func (c *cli) sharedKey(args []string) error {
	node := c.node
	switch {
	case len(args) == 1:
		has, err := node.HasSharedKey(args[0])
		if err != nil {
			return err
		}
		if has {
			c.println("[INFO] A shared key is set for this contact")
		} else {
			c.println("[INFO] No shared key. Create one: /key " + args[0] + " new")
		}
	case len(args) == 2 && args[1] == "new":
		code, err := node.NewSharedKey(args[0])
		if err != nil {
			return err
		}
		c.println("[OK] Give this code to the contact in person, NOT through any chat:")
		c.println("    ", code)
		c.printQR(code)
		c.println("[INFO] They run: /key <your name> set <code>. Messages fail until they do.")
	case len(args) == 3 && args[1] == "set":
		if err := node.SetSharedKey(args[0], args[2]); err != nil {
			return err
		}
		c.println("[OK] Shared key saved")
	case len(args) == 2 && args[1] == "off":
		if err := node.SetSharedKey(args[0], ""); err != nil {
			return err
		}
		c.println("[OK] Shared key removed")
	default:
		return usage("/key <name> [new | set <code> | off]")
	}
	return nil
}

// header lists or changes the headers sent to contacts.
func (c *cli) header(rest string) error {
	sub, args := cut(rest)
	name, value := cut(args)
	switch {
	case sub == "":
		headers := c.node.GetMyMeta().Headers
		if len(headers) == 0 {
			c.println("[INFO] No headers. Add one: /header set <name> <value>")
		}
		for _, h := range headers {
			c.printf("  %s: %s\n", clean(h.Name), clean(h.Value))
		}
		return nil
	case sub == "set" && name != "" && value != "":
		if err := c.node.SetHeader(name, unquote(value)); err != nil {
			return err
		}
	case sub == "del" && name != "" && value == "":
		if err := c.node.SetHeader(name, ""); err != nil {
			return err
		}
	case sub == "clear" && args == "":
		if err := c.node.ClearHeaders(); err != nil {
			return err
		}
	default:
		return usage("/header [set <name> <value> | del <name> | clear]")
	}
	c.println("[OK] Headers updated; contacts receive them with your next message")
	return nil
}

// printID shows the own ID and the same text as a QR code.
func (c *cli) printID() {
	c.printIDForms("Your ID", c.node.PeerID.String())
}

// printIDForms shows both written forms of a peer ID (52 and 40 characters), each with its QR code.
func (c *cli) printIDForms(label, id string) {
	plain, packed, err := core.IDForms(id)
	if err != nil {
		c.println("[WARNING] Bad ID:", err)
		return
	}
	for _, form := range []string{plain, packed} {
		c.con.Print(tui.Good, label+": "+form)
		c.printQR(form)
	}
}

// printQR shows text as a QR code in the console of this user only.
func (c *cli) printQR(text string) {
	code, err := qr.Encode(text)
	if err != nil {
		c.println("[WARNING] No QR code:", err)
		return
	}
	// Scanners need dark on light: black on white with colours, inverted characters without.
	for _, line := range code.Lines(c.color) {
		c.con.Print(tui.QR, line)
	}
}

// warnNetwork states the limits of the current network settings.
func (c *cli) warnNetwork() {
	if warning := safe.ProxyWarning(c.node.Proxy()); warning != "" {
		c.println("[WARNING]", warning)
	}
	if c.node.Mode() == core.ModeAnonymity {
		c.println("[WARNING] anonymity mode only hides your address behind the proxy; it does not make you anonymous")
	}
}

// commandNames are completed with Tab.
var commandNames = []string{"/add", "/addr", "/backup", "/bridge", "/relays", "/cleanup", "/diag", "/killpass", "/pin", "/saved", "/unpin", "/forward", "/lock", "/padding", "/privacy", "/bell", "/block", "/bootstrap", "/changepass", "/clear", "/decryptdb",
	"/delete", "/export", "/tor", "/rotate", "/files", "/group", "/channel", "/header", "/help", "/history", "/ip", "/key", "/lan", "/list", "/mailbox",
	"/markdown", "/me", "/metrics", "/mouse", "/pex", "/ping", "/proxy", "/purge", "/qr", "/remove", "/search", "/send", "/sendfile",
	"/setmeta", "/safety", "/status", "/switch", "/timer", "/unblock", "/verify", "/whois"}
