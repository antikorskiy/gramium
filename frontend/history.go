package main

import (
	"strconv"
	"strings"
	"time"

	"gramium/internal/safe"
)

func isSafetyArg(s string) bool { return s == "verified" || s == "unverify" }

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
		if rest == "" {
			return usage("/search <text>")
		}
		found, err := node.Search(unquote(rest), c.con.Current(), 50)
		if err != nil {
			return err
		}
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
		if len(args) < 1 || len(args) > 2 || len(args) == 2 && !isSafetyArg(args[1]) {
			return usage("/safety <contact> [verified|unverify]")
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
		c.println("Safety number:", number)
		c.printQR(number)
		if verified {
			c.println("[OK] Marked as verified")
		} else {
			c.println("[INFO] Compare it in person or in a call, then: /safety verified")
		}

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
