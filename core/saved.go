// IMPORTANT NOTE: TOX SUPPPORT IS DISABLED, BUT DO NOT REMOVE THE COMMENTED CODE FRAGMENTS!!!
package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"gramium/internal/safe"
)

// ---- Saved: a chat with yourself ----

// SavedContact returns the loopback chat, creating it on first use. It is an ordinary
// contact row whose peer ID is our own, so history, search, timers and /clear work as
// everywhere. Nothing written there leaves this computer.
func (n *Node) SavedContact() (Contact, error) {
	self := n.PeerID.String()
	c, err := n.ensureContact(self, false)
	if err != nil {
		return c, err
	}
	if c.Name == "" {
		for _, name := range []string{"Saved", "Saved-notes", "Saved-me"} {
			if _, err := n.DB.Exec("UPDATE contacts SET local_name = ? WHERE id = ? AND local_name IS NULL", name, c.ID); err == nil {
				break
			}
		}
		if n.setting("saved_pinned") == "" {
			n.SetPinned(self, true)
			n.setSetting("saved_pinned", "1")
		}
		if c, err = n.contactWhere("id = ?", c.ID); err != nil {
			return c, err
		}
	}
	return c, nil
}

// IsSelf reports whether the contact is the loopback chat.
func (n *Node) IsSelf(peerID string) bool { return peerID != "" && peerID == n.PeerID.String() }

// saveNote stores a message in the loopback chat: no network, delivered at once.
func (n *Node) saveNote(c Contact, data []byte) (Message, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return Message{}, err
	}
	msg, err := n.insertMessage(c.ID, true, string(data), hex.EncodeToString(id), StateDelivered)
	if err != nil {
		return msg, err
	}
	ttl, err := n.timer(c.ID)
	if err != nil {
		return msg, err
	}
	if ttl > 0 {
		if err := n.expireAfter(msg.ID, ttl); err != nil {
			return msg, err
		}
	}
	return msg, n.save()
}

// ---- pinned chats ----

// Pins lists pinned chats in pin order. A key is a peer ID, or "#" and a group ID.
func (n *Node) Pins() []string {
	rows, err := n.DB.Query("SELECT key FROM pinned ORDER BY pos")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil {
			out = append(out, k)
		}
	}
	return out
}

// SetPinned pins or unpins a chat. New pins go last.
func (n *Node) SetPinned(key string, on bool) error {
	var err error
	if on {
		_, err = n.DB.Exec("INSERT OR IGNORE INTO pinned (key, pos) VALUES (?, COALESCE((SELECT MAX(pos) FROM pinned), 0) + 1)", key)
	} else {
		_, err = n.DB.Exec("DELETE FROM pinned WHERE key = ?", key)
	}
	if err != nil {
		return err
	}
	return n.save()
}

// ---- drafts ----

const maxDraft = 4000 // characters

// Drafts returns the saved unsent text of every chat, by chat key.
func (n *Node) Drafts() map[string]string {
	out := make(map[string]string)
	rows, err := n.DB.Query("SELECT key, text FROM drafts")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, t string
		if rows.Scan(&k, &t) == nil {
			out[k] = t
		}
	}
	return out
}

// SetDraft stores unsent text, or deletes it when text is empty. It stays in memory until the
// next save (every change of the database, and on exit), so typing never rewrites the file.
func (n *Node) SetDraft(key, text string) {
	if text == "" {
		n.DB.Exec("DELETE FROM drafts WHERE key = ?", key)
		return
	}
	if utf8.RuneCountInString(text) > maxDraft {
		text = string([]rune(text)[:maxDraft])
	}
	n.DB.Exec("INSERT INTO drafts (key, text) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET text = excluded.text", key, text)
}

// ---- cleanup ----

// CleanupReport says what Cleanup removed.
type CleanupReport struct {
	Messages       int64 // of contacts that no longer exist
	Contacts       int64 // unknown senders with no messages
	Rows           int64 // leftovers of removed contacts, expired invitations, old replay records
	OpenedFiles    int   // plaintext copies made by /files open
	Exports        bool  // the plaintext database export folder
	DatabaseBefore int
	DatabaseAfter  int
}

func (n *Node) exec(total *int64, query string, args ...any) {
	if res, err := n.DB.Exec(query, args...); err == nil {
		if c, err := res.RowsAffected(); err == nil {
			*total += c
		}
	}
}

// Cleanup removes what nothing refers to any more and compacts the database. It never
// touches contacts you named, messages of existing chats, received files or backups.
func (n *Node) Cleanup() (CleanupReport, error) {
	if n.readOnly() {
		return CleanupReport{}, ErrReadOnly
	}
	var r CleanupReport
	n.DB.QueryRow("SELECT page_count * page_size FROM pragma_page_count, pragma_page_size").Scan(&r.DatabaseBefore)

	var err error
	if r.Messages, err = n.deleteMessages("contact_id NOT IN (SELECT id FROM contacts)"); err != nil {
		return r, err
	}
	self := n.PeerID.String()
	n.exec(&r.Contacts, `DELETE FROM contacts WHERE local_name IS NULL AND blocked = 0 AND peer_id IS NOT ?
        AND id NOT IN (SELECT contact_id FROM messages)`, self)
	for _, q := range []string{
		"DELETE FROM contact_headers WHERE contact_id NOT IN (SELECT id FROM contacts)",
		"DELETE FROM contact_timers WHERE contact_id NOT IN (SELECT id FROM contacts)",
		"DELETE FROM contact_mail WHERE contact_id NOT IN (SELECT id FROM contacts)",
		"DELETE FROM message_ttl WHERE message_id NOT IN (SELECT id FROM messages)",
		"DELETE FROM relay_book WHERE peer_id != '' AND peer_id NOT IN (SELECT peer_id FROM contacts WHERE peer_id IS NOT NULL)",
		"DELETE FROM verified WHERE peer_id NOT IN (SELECT peer_id FROM contacts WHERE peer_id IS NOT NULL)",
		"DELETE FROM trust_log WHERE peer_id NOT IN (SELECT peer_id FROM contacts WHERE peer_id IS NOT NULL)",
		"DELETE FROM group_invite_keys WHERE hash NOT IN (SELECT hash FROM group_invites)",
	} {
		n.exec(&r.Rows, q)
	}
	now := time.Now().Unix()
	n.exec(&r.Rows, "DELETE FROM group_invites WHERE expires < ?", now)
	n.exec(&r.Rows, "DELETE FROM mail_seen WHERE received < ?", now-int64((14*24*time.Hour).Seconds()))

	// Pins and drafts of chats that are gone. Group chats are matched by the groups we still see.
	live := map[string]bool{}
	if contacts, err := n.Contacts(); err == nil {
		for _, c := range contacts {
			live[c.PeerID] = true
		}
	}
	if groups, err := n.Groups(); err == nil {
		for _, g := range groups {
			live["#"+g.ID] = true
		}
	}
	for _, table := range []string{"pinned", "drafts"} {
		rows, err := n.DB.Query("SELECT key FROM " + table)
		if err != nil {
			continue
		}
		var gone []string
		for rows.Next() {
			var k string
			if rows.Scan(&k) == nil && !live[k] {
				gone = append(gone, k)
			}
		}
		rows.Close()
		for _, k := range gone {
			n.exec(&r.Rows, "DELETE FROM "+table+" WHERE key = ?", k)
		}
	}

	dir := filepath.Dir(n.Cfg.DBPath)
	if entries, err := os.ReadDir(filepath.Join(n.FilesDir(), "opened")); err == nil {
		r.OpenedFiles = len(entries)
	}
	safe.Shred(filepath.Join(n.FilesDir(), "opened"))
	if _, err := os.Stat(filepath.Join(dir, "decrypted")); err == nil {
		r.Exports = true
		safe.Shred(filepath.Join(dir, "decrypted"))
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, ".tmp-*"))
	for _, t := range leftovers {
		safe.Shred(t)
	}

	if _, err := n.DB.Exec("VACUUM"); err != nil {
		return r, errors.New("compacting failed: " + err.Error())
	}
	n.DB.QueryRow("SELECT page_count * page_size FROM pragma_page_count, pragma_page_size").Scan(&r.DatabaseAfter)
	return r, n.save()
}
