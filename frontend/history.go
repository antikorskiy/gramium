package main

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"gramium/core"
	"gramium/internal/qfilter"
	"gramium/internal/safe"
	"gramium/internal/tunnel"
)

func isSafetyArg(s string) bool { return s == "verified" || s == "unverify" || s == "history" }

// isTimerArg reports whether the arguments are only a time, so the contact is the open chat.
func isTimerArg(args []string) bool {
	if len(args) == 0 {
		return true
	}
	_, err := safe.ParseTTL(args[0])
	return err == nil
}

// historyCommand handles search, deletion, timers, safety numbers and the bell.
func (c *cli) historyCommand(cmd, rest string, args []string) error {
	node := c.node
	switch cmd {
	case "/search":
		query, filter := searchFilters(unquote(rest))
		if query == "" && !filter.active() {
			return usage("/search <text> [from:me|from:them] [since:YYYY-MM-DD] [before:YYYY-MM-DD]")
		}
		limit := 50
		if filter.active() {
			limit = 1000
		}
		found, err := node.Search(query, c.con.Current(), limit)
		if err != nil {
			return err
		}
		found = filter.apply(found, 50)
		if len(found) == 0 {
			c.println("[INFO] Nothing found")
		}
		for i := len(found) - 1; i >= 0; i-- {
			m := found[i].Message
			direction := "<-"
			if m.Outgoing {
				direction = "->"
			}
			id, who := strconv.FormatInt(m.ID, 10), found[i].Contact.ShortLabel()
			if m.Group != "" {
				id, who = m.Ref, "#"+found[i].Group+" "+m.Sender
			}
			c.printf("  %s #%s [%s] %s: %s\n", direction, id, m.Time.Format("2006-01-02 15:04"), clean(who), clean(m.Text))
		}

	case "/delete":
		if len(args) != 2 {
			return usage("/delete <contact> <id|last>")
		}
		var id int64
		if args[1] != "last" {
			var err error
			if id, err = strconv.ParseInt(strings.TrimPrefix(args[1], "#"), 10, 64); err != nil || id < 1 {
				return usage("/delete <contact> <id|last>")
			}
		}
		if err := node.DeleteMessage(args[0], id); err != nil {
			return err
		}
		c.println("[OK] Deleted on this device; the other side keeps its copy")

	case "/clear":
		if len(args) != 1 {
			return usage("/clear <contact>")
		}
		answer, err := c.con.Ask("Delete this history? (y/N): ", false)
		if err != nil || !strings.EqualFold(answer, "y") {
			return err
		}
		count, err := node.ClearHistory(args[0])
		if err != nil {
			return err
		}
		c.println("[OK] Deleted messages:", count)

	case "/timer":
		if len(args) < 1 || len(args) > 2 {
			return usage("/timer <contact> [off|30s|5m|2h|7d]")
		}
		if len(args) == 2 {
			d, err := safe.ParseTTL(args[1])
			if err != nil {
				return err
			}
			if err := node.SetTimer(args[0], d); err != nil {
				return err
			}
		}
		d, err := node.Timer(args[0])
		if err != nil {
			return err
		}
		if d == 0 {
			c.println("[INFO] Disappearing messages are off")
			return nil
		}
		c.println("[INFO] New messages disappear after", d.Round(time.Second))
		c.println("[WARNING] The other side can keep a copy or a screenshot")

	case "/safety":
		if len(args) == 2 && args[1] == "history" {
			log, err := node.TrustLog(args[0])
			if err != nil {
				return err
			}
			if len(log) == 0 {
				c.println("[INFO] Nothing recorded yet")
			}
			for _, e := range log {
				c.printf("  %s  %s\n", e.Time.Format("2006-01-02 15:04"), clean(e.Event))
			}
			return nil
		}
		if len(args) < 1 || len(args) > 2 || len(args) == 2 && !isSafetyArg(args[1]) {
			return usage("/safety <contact> [verified|unverify|history]")
		}
		if len(args) == 2 {
			if err := node.SetVerified(args[0], args[1] == "verified"); err != nil {
				return err
			}
		}
		number, verified, err := node.SafetyNumber(args[0])
		if err != nil {
			return err
		}
		if peer, err := node.FindContact(args[0]); err == nil {
			fingerprint, emoji, _ := node.Fingerprint(peer.PeerID)
			c.println("Key code: ", fingerprint, "(shown in the chat title; must be identical on both sides)")
			c.println("Key emoji:", emoji)
		}
		c.println("Safety number:", number)
		c.printQR(number)
		if verified {
			c.println("[OK] Marked as verified")
		} else {
			c.println("[INFO] Compare it in person or in a call, then: /safety verified")
		}

	case "/markdown":
		switch {
		case len(args) == 1 && (args[0] == "on" || args[0] == "off"):
			if err := node.SetUIMarkdown(args[0] == "on"); err != nil {
				return err
			}
		case len(args) == 2 && args[0] == "spoilers" && (args[1] == "on" || args[1] == "off"):
			if err := node.SetUISpoilers(args[1] == "on"); err != nil {
				return err
			}
		case len(args) != 0:
			return usage("/markdown [on|off] | spoilers on|off")
		}
		if app := c.app.Load(); app != nil {
			app.SetMarkdown(node.UIMarkdown(), node.UISpoilers())
		}
		c.println("[INFO] Markup in messages:", yes(node.UIMarkdown()), "  spoilers shown:", yes(node.UISpoilers()))

	case "/mouse":
		if len(args) == 1 && (args[0] == "on" || args[0] == "off") {
			if err := node.SetUIMouse(args[0] == "on"); err != nil {
				return err
			}
			if app := c.app.Load(); app != nil {
				app.SetMouse(args[0] == "on")
			}
		} else if len(args) != 0 {
			return usage("/mouse [on|off]")
		}
		c.println("[INFO] Mouse:", yes(node.UIMouse()), "(off lets the terminal select text; with it on, hold Shift to select)")

	case "/bridge":
		current := node.Proxy()
		switch {
		case len(args) == 0:
			if strings.HasPrefix(current, safe.BridgePrefix) {
				c.println("[INFO] Bridges:", core.RedactProxy(current))
			} else {
				c.println("[INFO] No bridge. Get a line from a bridge operator (gramium bridge) and use /bridge <line> [<line>...]")
			}
			return nil
		case len(args) == 1 && args[0] == "off":
			if strings.HasPrefix(current, safe.BridgePrefix) {
				if err := node.SetProxy(""); err != nil {
					return err
				}
			}
			c.println("[OK] Bridges off; connections are direct now")
			return nil
		}
		line := safe.BridgePrefix + strings.Join(args, " ")
		hops, err := tunnel.ParseChain(strings.Join(args, " "))
		if err != nil {
			return err
		}
		if err := node.SetProxy(line); err != nil {
			return err
		}
		c.println("[OK] Using", len(hops), "bridge(s):", core.RedactProxy(line))
		c.println("[INFO] Bridge mode is outbound only: others reach you through relays, and LAN discovery and DHT serving are off.")
		if conn, err := net.DialTimeout("tcp", hops[0].Addr, 5*time.Second); err != nil {
			c.println("[WARNING] The first bridge does not answer; nothing will connect until it does")
		} else {
			conn.Close()
		}

	case "/relays":
		if len(args) == 0 {
			counts, pool := node.RelayCounts()
			contacts, err := node.Contacts()
			if err != nil {
				return err
			}
			for _, ct := range contacts {
				if k := counts[ct.PeerID]; k > 0 {
					c.printf("  %s: %d relay(s)\n", ct.Name, k)
				}
			}
			c.println("[INFO] Relays that worked for any contact:", pool)
			return nil
		}
		if len(args) == 3 && (args[1] == "add" || args[1] == "remove") {
			var err error
			if args[1] == "add" {
				err = node.AddRelay(args[0], args[2])
			} else {
				err = node.RemoveRelay(args[0], args[2])
			}
			if err != nil {
				return err
			}
			c.println("[OK] Done")
			return nil
		}
		if len(args) != 1 {
			return usage("/relays [<contact> [add|remove <multiaddr>]]")
		}
		list, err := node.Relays(args[0])
		if err != nil {
			return err
		}
		if len(list) == 0 {
			c.println("[INFO] No relays yet; they are collected on each contact and added with /relays", args[0], "add <multiaddr>")
		}
		for _, r := range list {
			c.printf("  %s [%s] ok=%d fail=%d\n", r.Addr, r.Source, r.OK, r.Fail)
		}

	case "/saved":
		saved, err := node.SavedContact()
		if err != nil {
			return err
		}
		if app := c.app.Load(); app != nil {
			app.Open(saved.PeerID)
		} else {
			c.println("[INFO] Notes: /send", saved.Name, "<text>; read them with /history", saved.Name)
		}

	case "/pin", "/unpin":
		target := c.con.Current()
		if len(args) == 1 {
			target = args[0]
		} else if len(args) > 1 || target == "" {
			return usage(cmd + " [name|id|#group]   (inside a chat the current chat is used)")
		}
		key := ""
		if strings.HasPrefix(target, "#") {
			g, err := node.FindGroup(target)
			if err != nil {
				return err
			}
			key = "#" + g.ID
		} else {
			k, err := node.FindContact(target)
			if err != nil {
				return err
			}
			key = k.PeerID
		}
		if err := node.SetPinned(key, cmd == "/pin"); err != nil {
			return err
		}
		c.println("[OK]", map[bool]string{true: "Pinned", false: "Unpinned"}[cmd == "/pin"])

	case "/cleanup":
		report, err := node.Cleanup()
		if err != nil {
			return err
		}
		if c.logFile != nil {
			c.logFile.Truncate(0)
		}
		export := ""
		if report.Exports {
			export = ", the decrypted database export"
		}
		c.printf("[OK] Removed: %d messages of deleted contacts, %d empty unknown contacts, %d leftover records, %d decrypted file copies%s.\n",
			report.Messages, report.Contacts, report.Rows, report.OpenedFiles, export)
		c.printf("[OK] Log emptied. Database: %s -> %s\n", size(float64(report.DatabaseBefore)), size(float64(report.DatabaseAfter)))

	case "/killpass":
		if len(args) == 1 && args[0] == "off" {
			password, err := c.currentPassword()
			if err != nil {
				return err
			}
			if err := c.auth.ClearKillPassword(password); err != nil {
				return err
			}
			c.println("[OK] Kill password removed")
			return nil
		}
		if len(args) != 0 {
			return usage("/killpass [off]")
		}
		c.println("[WARNING] The kill password is a second password. Typing it instead of your usual one does NOT open the app:")
		c.println("  it deletes the database, received files, backups made here and the log, and then says the password is wrong.")
		c.println("  It cannot be undone. It does not protect against someone who already copied your files, and it cannot reach")
		c.println("  backups you stored elsewhere. Typing it at any password prompt (including the screen lock) destroys the data.")
		if answer, err := c.con.Ask("Set a kill password? (y/N): ", false); err != nil || !strings.EqualFold(answer, "y") {
			return err
		}
		method, err := c.auth.LoadAuthMeta()
		if err != nil {
			return err
		}
		password, login, err := c.credentials(method)
		if err != nil {
			return err
		}
		kill, err := c.con.Ask("[KILL] Kill password: ", true)
		if err != nil {
			return err
		}
		if len([]rune(kill)) < core.MinKillLength {
			return fmt.Errorf("use at least %d characters", core.MinKillLength)
		}
		again, err := c.con.Ask("Repeat: ", true)
		if err != nil {
			return err
		}
		if again != kill {
			return errors.New("passwords do not match")
		}
		secret := kill
		switch method {
		case core.MethodLoginPassword:
			secret = login + ";" + kill // you enter your usual login and the kill password
		case core.MethodSeed:
			secret = strings.ToLower(strings.Join(strings.Fields(kill), " "))
		}
		if err := c.auth.SetKillPassword(password, secret); err != nil {
			return err
		}
		c.println("[OK] Kill password set. Test it only on a copy of your data directory: using it destroys everything.")
		switch method {
		case core.MethodLoginPassword:
			c.println("[INFO] Enter your usual login, and the kill password where the password is asked.")
		case core.MethodSeed:
			c.println("[INFO] Type the kill password where the seed phrase is asked.")
		}

	case "/diag":
		for _, f := range c.Diagnose() {
			c.printf("[%s] %s\n", f.Level, f.Text)
		}

	case "/lock":
		if len(args) == 1 && args[0] != "now" {
			minutes, err := strconv.Atoi(strings.TrimSuffix(args[0], "m"))
			if args[0] == "off" {
				minutes, err = 0, nil
			}
			if err != nil {
				return usage("/lock [now|off|<minutes>]")
			}
			if err := node.SetLockAfter(minutes); err != nil {
				return err
			}
		} else if len(args) > 1 {
			return usage("/lock [now|off|<minutes>]")
		}
		if len(args) == 1 && args[0] == "now" {
			if app := c.app.Load(); app != nil {
				app.Lock()
			} else {
				c.println("[INFO] Locking works in the full-screen interface")
			}
			return nil
		}
		if after := node.LockAfter(); after > 0 {
			c.printf("[INFO] The screen locks after %d minutes without input; /lock now locks it at once\n", int(after.Minutes()))
		} else {
			c.println("[INFO] Automatic lock is off")
		}

	case "/forward":
		first, target := cut(rest)
		to, _ := cut(target)
		id, err := strconv.ParseInt(strings.TrimPrefix(first, "#"), 10, 64)
		if err != nil || to == "" {
			return usage("/forward <message-number> <name|id|#group>   (numbers are shown by /search)")
		}
		m, from, err := node.MessageByID(id)
		if err != nil {
			return err
		}
		who := "me"
		if !m.Outgoing {
			who = from.ShortLabel()
		}
		if err := c.Send(to, "↪ forwarded from "+who+": "+m.Text); err != nil {
			return err
		}
		c.println("[OK] Forwarded; the text shows who wrote it, but the recipient cannot verify that")

	case "/padding":
		if len(args) == 1 {
			kib, err := strconv.Atoi(args[0])
			if err != nil {
				return usage("/padding [1|4|16]")
			}
			if err := node.SetPadding(kib); err != nil {
				return err
			}
		} else if len(args) != 0 {
			return usage("/padding [1|4|16]")
		}
		c.printf("[INFO] Every record you send is at least %d KiB (applies to new connections). Larger hides sizes better and costs bandwidth.\n", node.Padding()>>10)

	case "/privacy":
		if len(args) == 1 && (args[0] == "minimal" || args[0] == "normal") {
			if err := node.SetMinimalMeta(args[0] == "minimal"); err != nil {
				return err
			}
		} else if len(args) != 0 {
			return usage("/privacy [minimal|normal]")
		}
		if node.MinimalMeta() {
			c.println("[INFO] Metadata: minimal (contacts do not see your version or system)")
		} else {
			c.println("[INFO] Metadata: normal (contacts see client name, version and system)")
		}

	case "/bell":
		if len(args) == 1 && (args[0] == "on" || args[0] == "off") {
			if err := node.SetBell(args[0] == "on"); err != nil {
				return err
			}
		} else if len(args) != 0 {
			return usage("/bell [on|off]")
		}
		c.println("[INFO] Bell:", yes(node.Bell()))
	}
	return nil
}

type searchFilter struct{ qfilter.Filter }

func (f searchFilter) active() bool { return f.Active() }

func searchFilters(rest string) (string, searchFilter) {
	q, f := qfilter.Parse(rest, time.Local)
	return q, searchFilter{f}
}

// apply keeps matching results, newest first, up to limit.
func (f searchFilter) apply(found []core.Found, limit int) []core.Found {
	if !f.active() {
		return found
	}
	var out []core.Found
	for _, x := range found {
		if f.Match(x.Message.Outgoing, x.Message.Time) {
			out = append(out, x)
			if len(out) == limit {
				break
			}
		}
	}
	return out
}
