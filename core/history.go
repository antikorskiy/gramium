package core

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/protocol"

	"gramium/internal/safe"
)

// extProtocol is never spoken. Registering it tells peers that this node understands
// disappearing messages and groups; older builds would silently ignore those fields.
const extProtocol = protocol.ID("/gramium/ext/1.0.0")

const expiryInterval = 5 * time.Second

// deleteMessages removes the matching rows and repairs the hash chain.
func (n *Node) deleteMessages(where string, args ...any) (int64, error) {
	tx, err := n.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// Only rebuild a chain that was intact, so that earlier damage is not hidden.
	intact := verifyChain(tx) == nil
	res, err := tx.Exec("DELETE FROM messages WHERE "+where, args...)
	if err != nil {
		return 0, err
	}
	count, err := res.RowsAffected()
	if err != nil || count == 0 {
		return 0, err
	}
	if _, err := tx.Exec("DELETE FROM message_ttl WHERE message_id NOT IN (SELECT id FROM messages)"); err != nil {
		return 0, err
	}
	if intact {
		if err := rechain(tx); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, n.save()
}

// DeleteMessage removes one message on this device only. An id of 0 means the last one.
func (n *Node) DeleteMessage(identifier string, id int64) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	if id == 0 {
		err := n.DB.QueryRow("SELECT id FROM messages WHERE contact_id = ? ORDER BY id DESC LIMIT 1", c.ID).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("no messages to delete")
		}
		if err != nil {
			return err
		}
	}
	count, err := n.deleteMessages("id = ? AND contact_id = ?", id, c.ID)
	if err == nil && count == 0 {
		err = errors.New("no such message in this chat")
	}
	return err
}

// ClearHistory removes every message with a contact on this device only.
func (n *Node) ClearHistory(identifier string) (int64, error) {
	if n.readOnly() {
		return 0, ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return 0, err
	}
	return n.deleteMessages("contact_id = ?", c.ID)
}

// Found is a search result.
type Found struct {
	Message Message
	Contact Contact
	Group   string // group name; empty for a direct message
}

// Search looks for text, ignoring case, in one chat or in all of them; newest first.
// SQLite folds only ASCII case, so the comparison happens here.
func (n *Node) Search(query, identifier string, limit int) ([]Found, error) {
	contacts, err := n.Contacts()
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]Contact, len(contacts))
	for _, c := range contacts {
		byID[c.ID] = c
	}
	var only int64
	if strings.HasPrefix(identifier, "#") {
		return n.searchGroups(strings.ToLower(query), identifier, limit)
	} else if identifier != "" {
		c, err := n.FindContact(identifier)
		if err != nil {
			return nil, err
		}
		only = c.ID
	}
	rows, err := n.DB.Query(`SELECT id, contact_id, COALESCE(is_outgoing,0), COALESCE(message,''), COALESCE(timestamp,0), state
        FROM messages ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	query = strings.ToLower(query)
	var out []Found
	for rows.Next() && len(out) < limit {
		var m Message
		var ts int64
		if err := rows.Scan(&m.ID, &m.ContactID, &m.Outgoing, &m.Text, &ts, &m.State); err != nil {
			return nil, err
		}
		if only != 0 && m.ContactID != only {
			continue
		}
		m.Text, m.Time = string(safe.Unpad([]byte(m.Text))), time.Unix(ts, 0)
		if strings.Contains(strings.ToLower(m.Text), query) {
			out = append(out, Found{Message: m, Contact: byID[m.ContactID]})
		}
	}
	return out, rows.Err()
}

// ---- disappearing messages ----

// Timer is the lifetime of new messages sent to a contact; 0 means they stay.
func (n *Node) Timer(identifier string) (time.Duration, error) {
	c, err := n.FindContact(identifier)
	if err != nil {
		return 0, err
	}
	return n.timer(c.ID)
}

func (n *Node) timer(contactID int64) (time.Duration, error) {
	var seconds int64
	err := n.DB.QueryRow("SELECT seconds FROM contact_timers WHERE contact_id = ?", contactID).Scan(&seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return time.Duration(seconds) * time.Second, err
}

// SetTimer applies to messages written from now on. The other side cannot be forced to delete.
func (n *Node) SetTimer(identifier string, d time.Duration) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	if d != 0 && (d < safe.MinTTL || d > safe.MaxTTL) {
		return errors.New("timer is out of range")
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	if d == 0 {
		_, err = n.DB.Exec("DELETE FROM contact_timers WHERE contact_id = ?", c.ID)
	} else {
		_, err = n.DB.Exec("INSERT OR REPLACE INTO contact_timers (contact_id, seconds) VALUES (?, ?)", c.ID, int64(d/time.Second))
	}
	if err != nil {
		return err
	}
	return n.save()
}

func (n *Node) expireAfter(messageID int64, d time.Duration) error {
	_, err := n.DB.Exec("INSERT OR REPLACE INTO message_ttl (message_id, expires_at) VALUES (?, ?)",
		messageID, time.Now().Add(d).Unix())
	return err
}

// lifetime is the TTL to tell the receiver, or 0.
func (n *Node) lifetime(messageID int64) (int64, error) {
	var seconds int64
	err := n.DB.QueryRow(`SELECT t.expires_at - m.timestamp FROM message_ttl t JOIN messages m ON m.id = t.message_id
        WHERE m.id = ?`, messageID).Scan(&seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seconds, err
}

func (n *Node) deleteExpired() {
	now := time.Now().Unix()
	var due int
	if err := n.DB.QueryRow("SELECT COUNT(*) FROM message_ttl WHERE expires_at <= ?", now).Scan(&due); err != nil || due == 0 {
		return
	}
	if _, err := n.deleteMessages("id IN (SELECT message_id FROM message_ttl WHERE expires_at <= ?)", now); err != nil {
		n.emit(Event{Kind: EventWarning, Text: "failed to delete expired messages: " + err.Error()})
	}
}

// expiryLoop runs while the node runs; expired messages also go at the next start.
func (n *Node) expiryLoop() {
	defer n.wg.Done()
	ticker := time.NewTicker(expiryInterval)
	defer ticker.Stop()
	for {
		n.deleteExpired()
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ---- safety numbers ----

// SafetyNumber returns the number to compare with a contact and whether it was marked as checked.
func (n *Node) SafetyNumber(identifier string) (string, bool, error) {
	c, err := n.FindContact(identifier)
	if err != nil {
		return "", false, err
	}
	if c.PeerID == "" {
		return "", false, errors.New("contact has no Gramium peer ID")
	}
	var count int
	err = n.DB.QueryRow("SELECT COUNT(*) FROM verified WHERE peer_id = ?", c.PeerID).Scan(&count)
	return safe.SafetyNumber(n.PeerID.String(), c.PeerID), count > 0, err
}

// Fingerprint is the short key code for a conversation with peerID and whether it was verified.
// It also returns the same check as ten emoji.
func (n *Node) Fingerprint(peerID string) (code, emoji string, verified bool) {
	var count int
	n.DB.QueryRow("SELECT COUNT(*) FROM verified WHERE peer_id = ?", peerID).Scan(&count)
	me := n.PeerID.String()
	return safe.Fingerprint(me, peerID), safe.EmojiFingerprint(me, peerID), count > 0
}

func (n *Node) SetVerified(identifier string, verified bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	if verified {
		_, err = n.DB.Exec("INSERT OR IGNORE INTO verified (peer_id) VALUES (?)", c.PeerID)
	} else {
		_, err = n.DB.Exec("DELETE FROM verified WHERE peer_id = ?", c.PeerID)
	}
	if err != nil {
		return err
	}
	if verified {
		n.logTrust(c.PeerID, "marked as verified (safety number compared)")
	} else {
		n.logTrust(c.PeerID, "verification removed")
	}
	return n.save()
}

// ---- notifications ----

// UIMouse reports whether the terminal interface uses the mouse. On by default.
func (n *Node) UIMouse() bool { return n.setting("ui_mouse") != "off" }

func (n *Node) SetUIMouse(on bool) error {
	value := "off"
	if on {
		value = "on"
	}
	return n.setSetting("ui_mouse", value)
}

// UIMarkdown reports whether the terminal UI renders Markdown, LaTeX and other markup.
func (n *Node) UIMarkdown() bool { return n.setting("ui_markdown") != "off" }

func (n *Node) SetUIMarkdown(on bool) error {
	value := "off"
	if on {
		value = "on"
	}
	return n.setSetting("ui_markdown", value)
}

// UISpoilers reports whether ||spoilers|| are shown instead of hidden.
func (n *Node) UISpoilers() bool { return n.setting("ui_spoilers") == "on" }

func (n *Node) SetUISpoilers(on bool) error {
	value := "off"
	if on {
		value = "on"
	}
	return n.setSetting("ui_spoilers", value)
}

// Bell reports whether incoming messages should ring the terminal.
func (n *Node) Bell() bool { return n.setting("bell") != "off" }

func (n *Node) SetBell(on bool) error {
	value := "off"
	if on {
		value = "on"
	}
	return n.setSetting("bell", value)
}
