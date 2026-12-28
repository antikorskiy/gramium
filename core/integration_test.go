package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"gramium/internal/identity"
)

// eventually polls until check holds, or fails the test.
func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func historyHas(n *Node, ref, part string) (Message, bool) {
	msgs, err := n.GroupHistory(ref, 100)
	if err != nil {
		return Message{}, false
	}
	for _, m := range msgs {
		if strings.Contains(m.Text, part) {
			return m, true
		}
	}
	return Message{}, false
}

// Three real nodes: a channel whose subscribers cannot see each other, with a welcome text,
// posts, a pin and an export.
func TestChannelBetweenTwoNodes(t *testing.T) {
	alice := startNode(t, createDB(t, "alice"), nil)
	bob := startNode(t, createDB(t, "bob"), nil)
	carol := startNode(t, createDB(t, "carol"), nil)

	if _, err := alice.CreateChannel("x", []string{"bob"}); err == nil {
		t.Fatal("a channel was created with named subscribers")
	}
	g, err := alice.CreateChannel("news", nil)
	if err != nil || !g.Channel {
		t.Fatalf("channel: %+v %v", g, err)
	}
	for _, sub := range []*Node{bob, carol} {
		invite, err := alice.GroupInvite("#news", "")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := sub.JoinGroup(invite); err != nil || !got.Channel {
			t.Fatalf("join: %+v %v", got, err)
		}
	}

	// Staff know two subscribers; a subscriber sees the count and the staff, never the others.
	if got, err := alice.FindGroup("#news"); err != nil || got.Subscribers != 2 {
		t.Fatalf("alice: %+v %v", got, err)
	}
	if got, err := bob.FindGroup("#news"); err != nil || got.Subscribers != 2 || len(got.Members) != 1 {
		t.Fatalf("bob: %+v %v", got, err)
	}
	carolKey, _ := carol.groupKey()
	bobKey, _ := bob.groupKey()
	bob.groupMu.Lock()
	for _, l := range bob.groups {
		for _, m := range l.State().Members {
			if bytes.Equal(m.Key, carolKey) || bytes.Equal(m.Key, bobKey) {
				bob.groupMu.Unlock()
				t.Fatal("an identity key is in the channel log")
			}
		}
	}
	bob.groupMu.Unlock()

	// A subscriber cannot post; the owner can.
	if err := bob.SendGroup("#news", "i am a reader"); err == nil {
		t.Fatal("a subscriber posted in a channel")
	}
	if err := alice.SendGroup("#news", "hello channel"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob reads the post", func() bool { _, ok := historyHas(bob, "#news", "hello channel"); return ok })
	eventually(t, "carol reads the post", func() bool { _, ok := historyHas(carol, "#news", "hello channel"); return ok })

	// Welcome text arrives as the first entry.
	if err := alice.SetWelcome("#news", "Welcome, reader"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob sees the welcome text", func() bool {
		msgs, err := bob.GroupHistory("#news", 100)
		return err == nil && len(msgs) > 0 && msgs[0].Ref == "welcome" && msgs[0].Text == "Welcome, reader"
	})
	if err := bob.SetWelcome("#news", "mine"); err == nil {
		t.Fatal("a subscriber changed the welcome text")
	}

	// Channels have no polls: a vote would show who subscribes.
	if err := alice.CreatePoll("#news", "Best colour?", []string{"red", "blue"}); err == nil {
		t.Fatal("a poll was created in a channel")
	}

	// A pin shows first on the subscriber's side; export holds the chat.
	post, ok := historyHas(alice, "#news", "hello channel")
	if !ok {
		t.Fatal("alice lost her post")
	}
	if err := alice.PinMessage("#news", post.Ref, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob sees the pin", func() bool { _, ok := historyHas(bob, "#news", "[pinned "); return ok })
	data, title, err := alice.ExportChat("#news", "txt")
	if err != nil || title != "#news" || !strings.Contains(string(data), "hello channel") {
		t.Fatalf("export: %q %v", data, err)
	}
	if _, _, err := alice.ExportChat("#news", "xml"); err == nil {
		t.Fatal("bad export format accepted")
	}

	// Removing a subscriber works through the private pseudonym map.
	if err := alice.SetMember("#news", bob.GetPeerID(), false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob is told he is out", func() bool {
		_, err := bob.FindGroup("#news")
		return err != nil
	})
	if got, err := alice.FindGroup("#news"); err != nil || got.Subscribers != 1 {
		t.Fatalf("alice after removal: %+v %v", got, err)
	}
}

// A read-only session sends nothing and refuses what arrives.
func TestReadOnlyNode(t *testing.T) {
	events := make(chan Event, 4)
	alice := startNode(t, createDB(t, "alice"), events)
	path := createDB(t, "viewer")
	am := NewAuthManager(path)
	viewer, err := NewNode(&Config{Mode: ModeSpeed, DBPath: path, ReadOnly: true, Auth: am}, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { viewer.Stop() })
	if err := viewer.Start(); err != nil {
		t.Fatal(err)
	}
	if err := viewer.AddContact("alice", localAddr(t, alice), ""); err != ErrReadOnly {
		t.Fatalf("add contact: %v", err)
	}
	// The other side sends to the viewer: the stream is refused, the message stays pending.
	if err := alice.AddContact("viewer", localAddr(t, viewer), ""); err != nil {
		t.Fatal(err)
	}
	res, _ := alice.SendMessage("viewer", []byte("are you there"), "gramium")
	if res.Message.State == StateDelivered {
		t.Fatal("a read-only node accepted a message")
	}
}

// A contact follows a signed identity move after the owner restarts with the new key.
func TestIdentityRotation(t *testing.T) {
	alicePath := createDB(t, "alice")
	alice := startNode(t, alicePath, nil)
	bob := startNode(t, createDB(t, "bob"), nil)
	oldID := alice.GetPeerID()
	if err := alice.AddContact("bob", localAddr(t, bob), ""); err != nil {
		t.Fatal(err)
	}
	if err := bob.AddContact("alice", localAddr(t, alice), ""); err != nil {
		t.Fatal(err)
	}
	if err := bob.SetVerified("alice", true); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage("bob", []byte("before"), "gramium"); err != nil {
		t.Fatal(err)
	}

	if _, err := alice.RotateIdentity(); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.RotateIdentity(); err == nil {
		t.Fatal("a second rotation was prepared")
	}
	alice.Stop()
	alice = startNode(t, alicePath, nil)
	if alice.GetPeerID() == oldID {
		t.Fatal("the identity did not change")
	}
	eventually(t, "bob follows alice to the new ID", func() bool {
		c, err := bob.FindContact("alice")
		return err == nil && c.PeerID == alice.GetPeerID()
	})
	if _, _, verified := bob.Fingerprint(alice.GetPeerID()); verified {
		t.Fatal("the contact stayed verified after a key change")
	}
	if msgs, err := bob.History("alice", 10); err != nil || len(msgs) != 1 || msgs[0].Text != "before" {
		t.Fatalf("history lost: %v %v", msgs, err)
	}
}

// A move record counts only when both keys signed it and the sender is one of them.
func TestMoveRejections(t *testing.T) {
	bob := startNode(t, createDB(t, "bob"), nil)
	oldKey, _, _ := crypto.GenerateEd25519Key(rand.Reader)
	newKey, _, _ := crypto.GenerateEd25519Key(rand.Reader)
	oldRaw, _ := oldKey.Raw()
	newRaw, _ := newKey.Raw()
	m, err := identity.NewMove(ed25519.PrivateKey(oldRaw), ed25519.PrivateKey(newRaw), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, _ := m.Marshal()
	oldID, _ := peer.IDFromPublicKey(oldKey.GetPublic())
	newID, _ := peer.IDFromPublicKey(newKey.GetPublic())
	other, _ := peer.Decode(startNode(t, createDB(t, "x"), nil).GetPeerID())

	if err := bob.applyMove(other, data); err == nil {
		t.Fatal("a move from a third party was accepted")
	}
	// Not a contact: nothing happens.
	if err := bob.applyMove(newID, data); err != nil {
		t.Fatal(err)
	}
	if err := bob.AddContact("carol", oldID.String(), ""); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), data...)
	bad[len(bad)/2] ^= 1
	if err := bob.applyMove(oldID, bad); err == nil {
		t.Fatal("a damaged move was accepted")
	}
	if c, _ := bob.FindContact("carol"); c.PeerID != oldID.String() {
		t.Fatal("contact changed by a bad move")
	}
	if err := bob.applyMove(oldID, data); err != nil {
		t.Fatal(err)
	}
	if c, _ := bob.FindContact("carol"); c.PeerID != newID.String() {
		t.Fatal("the valid move was not applied")
	}
}
