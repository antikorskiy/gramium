// IMPORTANT NOTE: TOX SUPPPORT IS DISABLED, BUT DO NOT REMOVE THE COMMENTED CODE FRAGMENTS!!!
package core

import (
	"fmt"
	"time"

	"gramium/internal/safe"
)

const maxTrustRows = 100

// TrustEntry is one line of the local record about a contact's identity.
type TrustEntry struct {
	Time  time.Time
	Event string
}

// A peer ID is the hash of the identity key, so a contact cannot change keys under the
// same ID: a new key is a new ID. What can change is what the contact says about
// itself, and what we have checked. Both are kept in a local log.
func (n *Node) logTrust(peerID, event string) {
	if peerID == "" {
		return
	}
	n.DB.Exec("INSERT INTO trust_log (peer_id, at, event) VALUES (?, ?, ?)", peerID, time.Now().Unix(), safe.Text(event, 200))
	n.DB.Exec(`DELETE FROM trust_log WHERE peer_id = ? AND id NOT IN
        (SELECT id FROM trust_log WHERE peer_id = ? ORDER BY id DESC LIMIT ?)`, peerID, peerID, maxTrustRows)
}

// noteIdentityChange records and announces a changed name of a saved contact.
func (n *Node) noteIdentityChange(contactID int64, m *PeerMeta) {
	c, err := n.contactWhere("id = ?", contactID)
	if err != nil || c.PeerID == "" {
		return
	}
	next := safe.Text(m.Username, 64)
	if c.Username == "" && c.Name != "" {
		n.logTrust(c.PeerID, "first profile received: "+next)
		return
	}
	if c.Name == "" || c.Username == next {
		return
	}
	text := fmt.Sprintf("name changed from %q to %q", c.Username, next)
	n.logTrust(c.PeerID, text)
	var verified int
	n.DB.QueryRow("SELECT COUNT(*) FROM verified WHERE peer_id = ?", c.PeerID).Scan(&verified)
	warning := fmt.Sprintf("%s: %s", c.ShortLabel(), text)
	if verified > 0 {
		warning += " (verified contact: ask them in person before trusting this)"
	}
	n.emit(Event{Kind: EventNotice, Text: safe.Text(warning, 300)})
}

// TrustLog lists what is recorded about a contact, newest first.
func (n *Node) TrustLog(identifier string) ([]TrustEntry, error) {
	c, err := n.FindContact(identifier)
	if err != nil {
		return nil, err
	}
	rows, err := n.DB.Query("SELECT at, event FROM trust_log WHERE peer_id = ? ORDER BY id DESC LIMIT ?", c.PeerID, maxTrustRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrustEntry
	for rows.Next() {
		var at int64
		var e TrustEntry
		if err := rows.Scan(&at, &e.Event); err != nil {
			return nil, err
		}
		e.Time = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- traffic shaping and metadata ----

// Padding is the smallest record this node sends, in bytes: 1, 4 or 16 KiB.
func (n *Node) Padding() int {
	switch n.setting("padding_kib") {
	case "4":
		return 4 << 10
	case "16":
		return 16 << 10
	}
	return 1 << 10
}

// SetPadding picks 1, 4 or 16 KiB. It applies to new connections.
func (n *Node) SetPadding(kib int) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	if kib != 1 && kib != 4 && kib != 16 {
		return fmt.Errorf("padding must be 1, 4 or 16 (KiB)")
	}
	return n.setSetting("padding_kib", fmt.Sprint(kib))
}

// MinimalMeta reports whether version and system are hidden from contacts.
func (n *Node) MinimalMeta() bool { return n.setting("meta_minimal") == "on" }

func (n *Node) SetMinimalMeta(on bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	value := "off"
	if on {
		value = "on"
	}
	return n.setSetting("meta_minimal", value)
}

// ---- screen lock ----

// LockAfter is the idle time after which the interface locks. Locked after 15 minutes unless changed.
func (n *Node) LockAfter() time.Duration {
	minutes := 15
	if v := n.setting("lock_minutes"); v != "" {
		fmt.Sscan(v, &minutes)
	}
	return time.Duration(max(minutes, 0)) * time.Minute
}

// SetLockAfter sets the idle time in minutes; zero turns the lock off.
func (n *Node) SetLockAfter(minutes int) error {
	if minutes < 0 || minutes > 24*60 {
		return fmt.Errorf("minutes must be 0 (off) to %d", 24*60)
	}
	return n.setSetting("lock_minutes", fmt.Sprint(minutes))
}

// MessageByID returns one direct message and its contact, for forwarding.
func (n *Node) MessageByID(id int64) (Message, Contact, error) {
	var m Message
	var ts int64
	err := n.DB.QueryRow(`SELECT id, contact_id, COALESCE(is_outgoing,0), COALESCE(message,''), COALESCE(timestamp,0), state
        FROM messages WHERE id = ?`, id).Scan(&m.ID, &m.ContactID, &m.Outgoing, &m.Text, &ts, &m.State)
	if err != nil {
		return m, Contact{}, fmt.Errorf("no message #%d", id)
	}
	m.Time = time.Unix(ts, 0)
	c, err := n.contactWhere("id = ?", m.ContactID)
	return m, c, err
}
