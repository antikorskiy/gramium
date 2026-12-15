package core

import (
	"testing"
	"time"
)

func TestSearchDeleteAndExpiry(t *testing.T) {
	n := startNode(t, createDB(t, "alice"), nil)
	peer := startNode(t, createDB(t, "bob"), nil).GetPeerID()
	if err := n.AddContact("bob", peer, ""); err != nil {
		t.Fatal(err)
	}
	c, err := n.FindContact("bob")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, text := range []string{"Привет", "middle", "last"} {
		m, err := n.insertMessage(c.ID, true, text, text, StateDelivered)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.ID)
	}
	if found, err := n.Search("прив", "", 10); err != nil || len(found) != 1 || found[0].Contact.Name != "bob" {
		t.Fatal(found, err)
	}
	if err := n.DeleteMessage("bob", ids[1]); err != nil {
		t.Fatal(err)
	}
	if err := n.VerifyIntegrity(); err != nil {
		t.Fatal(err)
	}
	if err := n.expireAfter(ids[0], -time.Second); err != nil {
		t.Fatal(err)
	}
	n.deleteExpired()
	history, err := n.History("bob", 10)
	if err != nil || len(history) != 1 || history[0].Text != "last" {
		t.Fatal(history, err)
	}
	if err := n.VerifyIntegrity(); err != nil {
		t.Fatal(err)
	}
	if err := n.SetTimer("bob", time.Minute); err != nil {
		t.Fatal(err)
	}
	if d, err := n.Timer("bob"); err != nil || d != time.Minute {
		t.Fatal(d, err)
	}
	if count, err := n.ClearHistory("bob"); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestDisappearingDelivery(t *testing.T) {
	alice := startNode(t, createDB(t, "alice"), nil)
	bob := startNode(t, createDB(t, "bob"), nil)
	if err := alice.AddContact("bob", localAddr(t, bob), ""); err != nil {
		t.Fatal(err)
	}
	if err := alice.SetTimer("bob", time.Hour); err != nil {
		t.Fatal(err)
	}
	res, err := alice.SendMessage("bob", []byte("secret"), "gramium")
	if err != nil || res.Message.State != StateDelivered {
		t.Fatalf("state %v reason %v err %v", res.Message.State, res.Reason, err)
	}
	var seconds int64
	if err := bob.DB.QueryRow("SELECT expires_at - strftime('%s','now') FROM message_ttl").Scan(&seconds); err != nil {
		t.Fatal(err)
	}
	if seconds < 3500 || seconds > 3600 {
		t.Fatal(seconds)
	}
}
