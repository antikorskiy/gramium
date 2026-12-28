package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"gramium/internal/identity"
)

// Key rotation. RotateIdentity prepares a new identity key and a signed move record (both keys sign)
// for every contact. The switch happens at the next start, so no live key is swapped under running code.
// After the restart the node sends the records from the new identity; a contact that verifies them
// replaces the old peer ID by the new one, keeps the chat, and marks the contact unverified.
const settingNextKey = "key_next"

// RotateIdentity prepares the rotation. It returns the groups and channels you will no longer belong to.
func (n *Node) RotateIdentity() (left []string, err error) {
	if n.readOnly() {
		return nil, ErrReadOnly
	}
	n.switchMu.Lock()
	defer n.switchMu.Unlock()
	if n.setting(settingNextKey) != "" {
		return nil, errors.New("a rotation is already prepared; restart Gramium to finish it")
	}
	mine, err := n.groupKey()
	if err != nil {
		return nil, err
	}
	n.groupMu.Lock()
	if err := n.loadGroups(); err != nil {
		n.groupMu.Unlock()
		return nil, err
	}
	for _, l := range n.groups {
		state := l.State()
		if bytes.Equal(l.Owner(), mine) {
			n.groupMu.Unlock()
			return nil, fmt.Errorf("you created #%s: its ID contains your key, so it cannot survive a rotation", state.Name)
		}
		if state.Role(mine) != 0 || n.chanKey(l.ID()) != nil {
			left = append(left, "#"+state.Name)
		}
	}
	n.groupMu.Unlock()

	next, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}
	oldRaw, err := n.PrivKey.Raw()
	if err != nil {
		return nil, err
	}
	nextRaw, err := next.Raw()
	if err != nil {
		return nil, err
	}
	if len(oldRaw) != ed25519.PrivateKeySize || len(nextRaw) != ed25519.PrivateKeySize {
		return nil, errors.New("unexpected key format")
	}
	move, err := identity.NewMove(ed25519.PrivateKey(oldRaw), ed25519.PrivateKey(nextRaw), time.Now())
	if err != nil {
		return nil, err
	}
	data, err := move.Marshal()
	if err != nil {
		return nil, err
	}
	contacts, err := n.Contacts()
	if err != nil {
		return nil, err
	}
	for _, c := range contacts {
		if c.PeerID == "" || c.PeerID == n.PeerID.String() {
			continue
		}
		if _, err := n.DB.Exec("INSERT OR REPLACE INTO move_pending (contact_id, data, at) VALUES (?, ?, ?)", c.ID, data, time.Now().Unix()); err != nil {
			return nil, err
		}
	}
	encoded, err := crypto.MarshalPrivateKey(next)
	if err != nil {
		return nil, err
	}
	// The key goes last: until it is stored nothing has changed.
	if err := n.setSetting(settingNextKey, base64.StdEncoding.EncodeToString(encoded)); err != nil {
		return nil, err
	}
	return left, nil
}

// PendingRotation reports whether a prepared rotation waits for a restart.
func (n *Node) PendingRotation() bool { return n.setting(settingNextKey) != "" }

// adoptNextKey replaces the stored key by a prepared one. It returns the key to use.
func (n *Node) adoptNextKey(current []byte) []byte {
	next := n.setting(settingNextKey)
	if next == "" {
		return current
	}
	raw, err := base64.StdEncoding.DecodeString(next)
	if err != nil {
		return current
	}
	if _, err := crypto.UnmarshalPrivateKey(raw); err != nil {
		return current
	}
	if err := n.AuthManager.SetPrivKey(raw); err != nil {
		return current
	}
	n.DB.Exec("DELETE FROM settings WHERE key = ?", settingNextKey)
	return raw
}

// flushMoves sends the move records that are still waiting. Called by the outbox loop.
func (n *Node) flushMoves() {
	rows, err := n.DB.Query("SELECT contact_id, data, at FROM move_pending")
	if err != nil {
		return
	}
	type job struct {
		id   int64
		data []byte
		at   int64
	}
	var jobs []job
	for rows.Next() {
		var j job
		if rows.Scan(&j.id, &j.data, &j.at) == nil {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, j := range jobs {
		if time.Since(time.Unix(j.at, 0)) > identity.MaxAge {
			n.DB.Exec("DELETE FROM move_pending WHERE contact_id = ?", j.id)
			continue
		}
		c, err := n.contactWhere("id = ?", j.id)
		if err != nil {
			n.DB.Exec("DELETE FROM move_pending WHERE contact_id = ?", j.id)
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			if _, err := n.deliver(c, envelope{Move: j.data}); err == nil {
				n.DB.Exec("DELETE FROM move_pending WHERE contact_id = ?", j.id)
			}
		}()
	}
	wg.Wait()
}

// applyMove processes a move record. Anyone can send one; it counts only if both keys signed it, the
// sender is one of the two keys, and the old key belongs to a contact.
func (n *Node) applyMove(sender peer.ID, data []byte) error {
	m, err := identity.Parse(data)
	if err != nil {
		return err
	}
	if err := m.Verify(time.Now()); err != nil {
		return err
	}
	oldID, err := keyPeer(m.Old)
	if err != nil {
		return err
	}
	newID, err := keyPeer(m.New)
	if err != nil {
		return err
	}
	if sender != oldID && sender != newID {
		return errors.New("the move was not sent by one of its keys")
	}
	n.receiveMu.Lock()
	defer n.receiveMu.Unlock()
	c, err := n.contactWhere("peer_id = ?", oldID.String())
	if errors.Is(err, ErrContactNotFound) {
		return nil // not our contact: nothing to do, and no reason to tell the sender
	}
	if err != nil {
		return err
	}
	if _, err := n.contactWhere("peer_id = ?", newID.String()); err == nil {
		return errors.New("the new ID is already in the contact list")
	}
	tx, err := n.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		"UPDATE contacts SET peer_id = ?, addr = '' WHERE peer_id = ?",
		"UPDATE relay_book SET peer_id = ? WHERE peer_id = ?",
		"UPDATE trust_log SET peer_id = ? WHERE peer_id = ?",
	} {
		if _, err := tx.Exec(q, newID.String(), oldID.String()); err != nil {
			return err
		}
	}
	// The key changed, so the safety number changed: verification starts again.
	if _, err := tx.Exec("DELETE FROM verified WHERE peer_id = ?", oldID.String()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	n.logTrust(newID.String(), "identity key moved; both keys signed it; compare the safety number again")
	if err := n.save(); err != nil {
		return err
	}
	name := c.Name
	if name == "" {
		name = oldID.String()
	}
	n.emit(Event{Kind: EventNotice, Text: "[WARN] " + safeLabel(name) + " moved to a new identity key. The chat continues; verify the safety number again."})
	return nil
}

func safeLabel(s string) string {
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}
