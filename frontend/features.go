package main

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gramium/internal/link"
	"gramium/internal/safe"
)

// loopback reports an address that only works on this computer.
func loopback(addr string) bool {
	return strings.HasPrefix(addr, "/ip4/127.") || strings.HasPrefix(addr, "/ip6/::1/")
}

// bestAddr is the number of the address most useful to share, or 0.
func bestAddr(addrs []string) int {
	best := 0
	for i, a := range addrs {
		if loopback(a) || len(a) > qrLimit {
			continue
		}
		if strings.Contains(a, "/tcp/") {
			return i + 1
		}
		if best == 0 {
			best = i + 1
		}
	}
	return best
}

func (c *cli) qrCommand(rest string) error {
	sub, arg := cut(rest)
	switch {
	case rest == "":
		c.printID()
	case sub == "addr":
		addrs := c.node.Addrs()
		n := bestAddr(addrs)
		if arg != "" {
			n, _ = strconv.Atoi(arg)
		}
		if n < 1 || n > len(addrs) {
			return errors.New("no such address; see /addr")
		}
		c.println(addrs[n-1])
		c.printQR(addrs[n-1])
	default:
		c.printQR(rest)
	}
	return nil
}

// qrLimit is what a QR code that fits a terminal can hold.
const qrLimit = 213

// qrLink is the invitation with the addresses that fit into the QR code.
func qrLink(text string) string {
	inv, err := link.DecodeInvite(text)
	if err != nil {
		return text
	}
	short, err := inv.Encode(qrLimit)
	if err != nil {
		return text
	}
	return short
}

// printAddrQR shows an address with its QR code, if one can hold it.
func (c *cli) printAddrQR(n int, addr string) {
	if len(addr) > qrLimit {
		c.printf("[INFO] Address %d is too long for a QR code\n", n)
		return
	}
	c.printf("[INFO] QR code of address %d:\n", n)
	c.printQR(addr)
}

// checkGroupChat limits the commands that take the contact from the open chat.
func checkGroupChat(cmd string, args []string) error {
	switch cmd {
	case "/add", "/delete", "/clear", "/timer", "/safety", "/whois", "/block", "/unblock":
		if len(args) == 0 || cmd == "/timer" && isTimerArg(args) {
			return errors.New("not available in a group chat")
		}
	}
	return nil
}

// isContact reports whether /sendfile already names its recipient.
func (c *cli) isContact(args []string) bool {
	if len(args) < 2 {
		return false
	}
	if strings.HasPrefix(args[0], "#") {
		return true
	}
	_, err := c.node.FindContact(args[0])
	return err == nil
}

const groupUsage = `/group create <name> [contact]... | list | join <link>
  /group info|leave <group>
  /group invite <group> [contact|id]   (with a contact or ID: only they can use it)
  /group add|remove <group> <contact>
  /group role <group> <contact> member|moderator|admin
  /group poll <group> <question> | <answer> | <answer> ...   2-10 answers; votes are visible to members
  /group vote <group> <id> <number>   /group pin|unpin <group> <id>   (pin: moderators and above)
  /group rename <group> <name>
  /group edit <group> <id> <text> | del <group> <id>
  In a group chat <group> is left out.`

// channel handles /channel: create, welcome and list; everything else is a /group command.
func (c *cli) channel(rest string) error {
	sub, tail := cut(rest)
	switch sub {
	case "create":
		args := strings.Fields(tail)
		if len(args) == 0 {
			return usage(channelUsage)
		}
		if len(args) != 1 {
			return usage(channelUsage)
		}
		g, err := c.node.CreateChannel(args[0], nil)
		if err != nil {
			return err
		}
		c.println("[OK] Created channel #" + clean(g.Name) + ". You are the owner; add editors with /group role, subscribers with /group invite (they stay hidden).")
		return nil
	case "list":
		groups, err := c.node.Groups()
		if err != nil {
			return err
		}
		found := false
		for _, g := range groups {
			if g.Channel {
				found = true
				c.printf("  #%s  id %s  (%d subscribers, you: %s)\n", clean(g.Name), g.ID[:12], len(g.Members), g.Role)
			}
		}
		if !found {
			c.println("[INFO] No channels")
		}
		return nil
	case "welcome":
		ref, text := "", tail
		if cur := c.con.Current(); strings.HasPrefix(cur, "#") && !strings.HasPrefix(tail, "#") {
			ref = cur
		} else {
			ref, text = cut(tail)
		}
		if ref == "" {
			return usage(channelUsage)
		}
		if text == "off" {
			text = ""
		}
		if err := c.node.SetWelcome(ref, unquote(text)); err != nil {
			return err
		}
		c.println("[OK] Welcome text updated")
		return nil
	case "", "help":
		return usage(channelUsage)
	}
	return c.group(rest) // info, invite, join, add, remove, role, rename, edit, del, leave
}

const channelUsage = `/channel create <name> | list | welcome [#channel] <text|off>
  other: /channel info|invite|join|add|remove|role|rename|edit|del|leave work as /group does
  roles: moderator = editor (posts, deletes), admin (also invites, removes subscribers)
  subscribers join by invitation only and stay hidden: nobody sees who else reads; no polls in channels`

func (c *cli) group(rest string) error {
	node := c.node
	sub, rest := cut(rest)
	current := c.con.Current()
	switch sub {
	case "list":
		groups, err := node.Groups()
		if err != nil {
			return err
		}
		if len(groups) == 0 {
			c.println("[INFO] No groups")
		}
		for _, g := range groups {
			kind := ""
			if g.Channel {
				kind = "channel, "
			}
			c.printf("  #%s  id %s  (%s%d members, you: %s)\n", clean(g.Name), g.ID[:12], kind, len(g.Members), g.Role)
		}
		return nil
	case "create":
		args := strings.Fields(rest)
		if len(args) == 0 {
			return usage(groupUsage)
		}
		g, err := node.CreateGroup(args[0], args[1:])
		if err != nil {
			return err
		}
		c.println("[OK] Created #" + clean(g.Name))
		return nil
	case "join":
		if rest == "" {
			return usage(groupUsage)
		}
		g, err := node.JoinGroup(unquote(rest))
		if err != nil {
			return err
		}
		c.println("[OK] Joined #" + clean(g.Name))
		return nil
	}

	// The other commands start with a group, unless its chat is open.
	ref := ""
	if strings.HasPrefix(current, "#") && !strings.HasPrefix(rest, "#") {
		ref = current
	} else {
		ref, rest = cut(rest)
	}
	if ref == "" {
		return usage(groupUsage)
	}
	args := strings.Fields(rest)
	var err error
	switch {
	case sub == "info" && len(args) == 0:
		g, err := node.FindGroup(ref)
		if err != nil {
			return err
		}
		c.println("#"+clean(g.Name), "id", g.ID)
		if g.Channel {
			c.println("[INFO] Channel: moderators, admins and the creator post; everyone else reads")
			c.printf("[INFO] %d subscribers (hidden; only the staff node that took a subscription knows who)\n", g.Subscribers)
		}
		if g.Welcome != "" {
			c.println("Welcome:", clean(g.Welcome))
		}
		for _, m := range g.Members {
			c.printf("  %s  %s, %s\n", m.PeerID, clean(m.Name), m.Role)
		}
		return nil
	case sub == "invite" && len(args) <= 1:
		who := ""
		if len(args) == 1 {
			who = args[0]
		}
		invitation, err := node.GroupInvite(ref, who)
		if err != nil {
			return err
		}
		if len(args) == 1 {
			c.println("[WARN] Only", clean(args[0]), "can use this link, but send it privately anyway")
		} else {
			c.println("[WARN] Send privately: whoever uses this link first joins and reads all history")
		}
		c.println(invitation)
		c.printQR(qrLink(invitation))
		c.println("[INFO] Single use, valid 7 days. Join with: /group join <link>")
		return nil
	case sub == "leave" && len(args) == 0:
		answer, askErr := c.con.Ask("Leave this group? The creator closes it for everybody. (y/N): ", false)
		if askErr != nil || !strings.EqualFold(answer, "y") {
			return askErr
		}
		err = node.LeaveGroup(ref)
	case (sub == "add" || sub == "remove") && len(args) == 1:
		err = node.SetMember(ref, args[0], sub == "add")
	case sub == "role" && len(args) == 2:
		err = node.SetRole(ref, args[0], args[1])
	case sub == "rename" && len(args) == 1:
		err = node.RenameGroup(ref, args[0])
	case sub == "poll" && strings.Contains(rest, "|"):
		parts := strings.Split(rest, "|")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		err = node.CreatePoll(ref, unquote(parts[0]), parts[1:])
	case sub == "vote" && len(args) == 2:
		n, convErr := strconv.Atoi(args[1])
		if convErr != nil {
			return usage(groupUsage)
		}
		err = node.VotePoll(ref, args[0], n)
	case (sub == "pin" || sub == "unpin") && len(args) == 1:
		err = node.PinMessage(ref, args[0], sub == "pin")
	case sub == "edit" && len(args) >= 2:
		id, text := cut(rest)
		err = node.ChangeGroupMessage(ref, id, text)
	case sub == "del" && len(args) == 1:
		err = node.ChangeGroupMessage(ref, args[0], "")
	default:
		return usage(groupUsage)
	}
	if err != nil {
		return err
	}
	c.println("[OK] Done")
	return nil
}

func (c *cli) mailbox(args []string) error {
	node := c.node
	const form = "/mailbox add|remove <contact> | serve on|off | rotate | list"
	switch {
	case len(args) == 2 && (args[0] == "add" || args[0] == "remove"):
		if err := node.SetMailbox(args[1], args[0] == "add"); err != nil {
			return err
		}
		c.println("[OK] Done. Contacts learn this with your next message to them.")
	case len(args) == 1 && args[0] == "rotate":
		if err := node.RotateMailKey(); err != nil {
			return err
		}
		c.println("[OK] New sealing key. Mail sealed to the old key still opens for 7 days, then the old key is deleted. Keys also rotate every 3 days.")
	case len(args) == 2 && args[0] == "serve" && (args[1] == "on" || args[1] == "off"):
		if err := node.SetMailServe(args[1] == "on"); err != nil {
			return err
		}
		c.println("[OK] Holding mail for contacts:", args[1])
	case len(args) == 0 || len(args) == 1 && args[0] == "list":
		boxes := node.Mailboxes()
		if len(boxes) == 0 {
			c.println("[INFO] You have no mailbox")
		}
		for _, b := range boxes {
			c.println("  " + clean(b.ShortLabel()))
		}
		c.printf("[INFO] Holding mail for contacts: %s (%d stored)\n", yes(node.MailServe()), node.MailStored())
	default:
		return usage(form)
	}
	return nil
}

func (c *cli) files(args []string) error {
	node := c.node
	if len(args) == 2 && args[0] == "open" {
		path, err := node.OpenFile(args[1])
		if err != nil {
			return err
		}
		c.println("[WARNING] A decrypted copy is at", path, "- /purge deletes it")
		return nil
	}
	if len(args) != 0 {
		return usage("/files [open <name>]")
	}
	names := node.ReceivedFiles()
	if len(names) == 0 {
		c.println("[INFO] No received files")
	}
	for _, name := range names {
		c.println("  " + clean(name))
	}
	return nil
}

// export writes a chat to a plain-text file after a warning.
func (c *cli) export(args []string) error {
	if len(args) == 0 || len(args) > 3 {
		return usage("/export <contact|#group|saved> [json|txt] [path]")
	}
	format, path := "txt", ""
	for _, a := range args[1:] {
		if a == "json" || a == "txt" {
			format = a
		} else {
			path = unquote(a)
		}
	}
	data, title, err := c.node.ExportChat(args[0], format)
	if err != nil {
		return err
	}
	if path == "" {
		name := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' {
				return r
			}
			return '_'
		}, strings.TrimPrefix(title, "#"))
		if len(name) > 40 {
			name = name[:40]
		}
		path = "gramium-export-" + name + "." + format
	}
	answer, askErr := c.con.Ask("The file will NOT be encrypted and anyone with access to it can read the chat. Write "+path+"? (y/N): ", false)
	if askErr != nil || !strings.EqualFold(answer, "y") {
		return askErr
	}
	if _, statErr := os.Stat(path); statErr == nil {
		return errors.New("the file exists; choose another path")
	}
	if err := safe.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	c.println("[OK] Wrote", path, "("+strconv.Itoa(len(data))+" bytes)")
	return nil
}

// tor points the proxy at a local Tor client. Gramium does not bundle Tor.
func (c *cli) tor(args []string) error {
	if len(args) > 1 {
		return usage("/tor [port|off]")
	}
	port := "9050" // the Tor daemon; Tor Browser uses 9150
	if len(args) == 1 {
		if args[0] == "off" {
			cur := c.node.Proxy()
			if !strings.HasPrefix(cur, "socks5://127.0.0.1:") {
				return errors.New("the current proxy is not a local Tor client; use /proxy off")
			}
			if err := c.node.SetProxy(""); err != nil {
				return err
			}
			c.println("[OK] Tor disabled; connections are direct now")
			return nil
		}
		if n, err := strconv.Atoi(args[0]); err != nil || n < 1 || n > 65535 {
			return usage("/tor [port|off]")
		}
		port = args[0]
	}
	addr := "127.0.0.1:" + port
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return errors.New("no Tor client answers on " + addr + ". Start Tor (daemon: 9050, Tor Browser: 9150) and retry")
	}
	conn.Close()
	if err := c.node.SetProxy("socks5://" + addr); err != nil {
		return err
	}
	c.println("[OK] Everything goes through Tor at", addr)
	c.println("[INFO] Gramium uses TCP only, which Tor carries. Inbound connections are off: contacts reach you through relays, so delivery is slower.")
	c.println("[INFO] Connect by IP bootstrap addresses (/bootstrap); /dns addresses are skipped through a proxy.")
	c.println("[WARN] Tor hides your IP, not your peer ID: contacts and relays still see the same ID. Use /switch anonymity for the strictest settings.")
	return nil
}

// rotate prepares a new identity key after a confirmation.
func (c *cli) rotate() error {
	if c.node.PendingRotation() {
		return errors.New("a rotation is already prepared: restart Gramium to finish it")
	}
	c.println("[WARN] This replaces your identity key and so your peer ID. After the restart:")
	c.println("  - contacts get a move record signed by both keys and switch to the new ID, but must verify your safety number again;")
	c.println("  - you leave every group and channel you joined (their IDs contain member keys): you must be invited again;")
	c.println("  - groups and channels you created block the rotation;")
	c.println("  - people who have not yet processed the move cannot reach you until they come online.")
	answer, err := c.con.Ask("Prepare a new identity? (yes/N): ", false)
	if err != nil || answer != "yes" {
		return err
	}
	left, err := c.node.RotateIdentity()
	if err != nil {
		return err
	}
	c.println("[OK] Prepared. RESTART Gramium now to switch to the new identity.")
	if len(left) > 0 {
		c.println("[INFO] You will leave:", strings.Join(left, ", "))
	}
	return nil
}
