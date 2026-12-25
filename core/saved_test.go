package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSavedChat(t *testing.T) {
	n := startNode(t, createDB(t, "alice"), nil)
	saved, err := n.SavedContact()
	if err != nil || saved.Name != "Saved" || !n.IsSelf(saved.PeerID) {
		t.Fatal(saved, err)
	}
	if again, _ := n.SavedContact(); again.ID != saved.ID {
		t.Fatal("created twice")
	}
	if err := n.QueueMessage("Saved", "remember the milk"); err != nil {
		t.Fatal(err)
	}
	history, err := n.History("Saved", 10)
	if err != nil || len(history) != 1 || history[0].Text != "remember the milk" || history[0].State != StateDelivered {
		t.Fatal(history, err)
	}
	if err := n.VerifyIntegrity(); err != nil {
		t.Fatal(err)
	}
	if found, _ := n.Search("milk", "Saved", 10); len(found) != 1 {
		t.Fatal(found)
	}
	if err := n.RemoveContact("Saved"); err == nil {
		t.Fatal("the Saved chat was removed")
	}
	if got := n.GetStatus().ContactsCount; got != 0 {
		t.Fatalf("Saved counted as a contact: %d", got)
	}
	if pins := n.Pins(); len(pins) != 1 || pins[0] != saved.PeerID {
		t.Fatal("Saved is not pinned by default", pins)
	}
	n.Cleanup()
	if _, err := n.FindContact("Saved"); err != nil {
		t.Fatal("cleanup removed Saved:", err)
	}
}

func TestPinsAndDrafts(t *testing.T) {
	n := startNode(t, createDB(t, "alice"), nil)
	n.SetPinned("a", true)
	n.SetPinned("b", true)
	n.SetPinned("a", true)
	n.SetPinned("a", false)
	if pins := n.Pins(); len(pins) != 1 || pins[0] != "b" {
		t.Fatal(pins)
	}
	n.SetDraft("x", "half a thought")
	n.SetDraft("y", "second")
	n.SetDraft("y", "")
	if d := n.Drafts(); len(d) != 1 || d["x"] != "half a thought" {
		t.Fatal(d)
	}
}

func TestCleanup(t *testing.T) {
	path := createDB(t, "alice")
	n := startNode(t, path, nil)
	peer := startNode(t, createDB(t, "bob"), nil).GetPeerID()
	if err := n.AddContact("bob", peer, ""); err != nil {
		t.Fatal(err)
	}
	bob, _ := n.FindContact("bob")
	n.insertMessage(bob.ID, true, "kept", "k", StateDelivered)
	// Leftovers: an unknown sender with no messages, rows of a contact that is gone, stale pins and drafts.
	n.DB.Exec("INSERT INTO contacts (peer_id) VALUES ('12D3KooWUnknownSenderWithoutMessages')")
	n.DB.Exec("INSERT INTO contact_timers (contact_id, seconds) VALUES (9999, 60)")
	n.DB.Exec("INSERT INTO verified (peer_id) VALUES ('12D3KooWGone')")
	n.DB.Exec("INSERT INTO group_invites (hash, gid, expires) VALUES (x'01', 'g', 1)")
	n.DB.Exec("INSERT INTO mail_seen (peer, msg_id, received) VALUES ('p', 'm', 1)")
	n.SetPinned("#gone", true)
	n.SetDraft("12D3KooWGone", "orphan draft")
	n.SetPinned(bob.PeerID, true)
	n.SetDraft(bob.PeerID, "keep me")

	dir := filepath.Dir(path)
	os.MkdirAll(filepath.Join(dir, "files", "opened"), 0700)
	os.WriteFile(filepath.Join(dir, "files", "opened", "plain.txt"), []byte("x"), 0600)
	os.WriteFile(filepath.Join(dir, "files", "doc.gfe"), []byte("e"), 0600)

	r, err := n.Cleanup()
	if err != nil {
		t.Fatal(err)
	}
	if r.Contacts != 1 || r.Rows < 4 || r.OpenedFiles != 1 {
		t.Fatalf("%+v", r)
	}
	if h, _ := n.History("bob", 10); len(h) != 1 || h[0].Text != "kept" {
		t.Fatal("cleanup touched a live chat", h)
	}
	if err := n.VerifyIntegrity(); err != nil {
		t.Fatal(err)
	}
	if pins := n.Pins(); len(pins) != 1 || pins[0] != bob.PeerID {
		t.Fatal(pins)
	}
	if d := n.Drafts(); len(d) != 1 || d[bob.PeerID] != "keep me" {
		t.Fatal(d)
	}
	if _, err := os.Stat(filepath.Join(dir, "files", "opened")); !os.IsNotExist(err) {
		t.Fatal("plaintext copies survived")
	}
	if _, err := os.Stat(filepath.Join(dir, "files", "doc.gfe")); err != nil {
		t.Fatal("received file deleted")
	}
}
