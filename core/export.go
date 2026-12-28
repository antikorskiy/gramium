package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"gramium/internal/safe"
)

// ExportChat renders a whole chat as JSON or text. ref is a contact, "#group" or "saved".
// The result is plain text: the caller must warn the user and write it with private permissions.
func (n *Node) ExportChat(ref, format string) (data []byte, title string, err error) {
	if format != "json" && format != "txt" {
		return nil, "", errors.New("format must be json or txt")
	}
	var msgs []Message
	switch {
	case ref == "saved":
		c, err := n.SavedContact()
		if err != nil {
			return nil, "", err
		}
		title = "Saved"
		msgs, err = n.historyOf(c, -1)
		if err != nil {
			return nil, "", err
		}
	case strings.HasPrefix(ref, "#"):
		g, err := n.FindGroup(ref)
		if err != nil {
			return nil, "", err
		}
		title = "#" + g.Name
		if msgs, err = n.GroupHistory(ref, 1<<30); err != nil {
			return nil, "", err
		}
	default:
		c, err := n.FindContact(ref)
		if err != nil {
			return nil, "", err
		}
		title = c.Name
		if title == "" {
			title = c.PeerID
		}
		if msgs, err = n.historyOf(c, -1); err != nil {
			return nil, "", err
		}
	}
	if format == "json" {
		type item struct {
			Time     string `json:"time"`
			Outgoing bool   `json:"outgoing"`
			Sender   string `json:"sender,omitempty"`
			Text     string `json:"text"`
			State    string `json:"state,omitempty"`
		}
		doc := struct {
			Chat     string `json:"chat"`
			Exported string `json:"exported"`
			Messages []item `json:"messages"`
		}{Chat: title, Exported: time.Now().UTC().Format(time.RFC3339), Messages: []item{}}
		for _, m := range msgs {
			doc.Messages = append(doc.Messages, item{Time: m.Time.UTC().Format(time.RFC3339), Outgoing: m.Outgoing, Sender: m.Sender, Text: m.Text})
		}
		data, err = json.MarshalIndent(doc, "", "  ")
		return data, title, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Chat: %s\nExported: %s\n\n", safe.Text(title, 200), time.Now().UTC().Format(time.RFC3339))
	for _, m := range msgs {
		who := m.Sender
		if who == "" {
			who = "them"
			if m.Outgoing {
				who = "me"
			}
		}
		// Peers control the text: strip control characters so the file cannot carry terminal escapes.
		fmt.Fprintf(&b, "[%s] %s: %s\n", m.Time.UTC().Format("2006-01-02 15:04:05"), safe.Text(who, 100), safe.Text(m.Text, 100000))
	}
	return []byte(b.String()), title, nil
}
