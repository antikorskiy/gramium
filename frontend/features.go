package main

import (
	"errors"
	"strconv"
	"strings"

	"gramium/internal/link"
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
		g, err := c.node.CreateChannel(args[0], args[1:])
		if err != nil {
			return err
		}
		c.println("[OK] Created channel #" + clean(g.Name) + ". You are the owner; add editors with /group role, subscribers with /group invite.")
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

const channelUsage = `/channel create <name> [contact...] | list | welcome [#channel] <text|off>
  other: /channel info|invite|join|add|remove|role|rename|edit|del|leave work as /group does
  roles: member = subscriber (reads), moderator = editor (posts, deletes), admin (also manages subscribers)`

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
