package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timeout: " + what)
}

// befriend saves two nodes in each other's contacts.
func befriend(t *testing.T, a *Node, aName string, b *Node, bName string) {
	t.Helper()
	if err := a.AddContact(bName, localAddr(t, b), ""); err != nil {
		t.Fatal(err)
	}
	if err := b.AddContact(aName, localAddr(t, a), ""); err != nil {
		t.Fatal(err)
	}
}

func TestFileTransfer(t *testing.T) {
	alice := startNode(t, createDB(t, "alice"), nil)
	bob := startNode(t, createDB(t, "bob"), nil)
	befriend(t, alice, "alice", bob, "bob")
	data := bytes.Repeat([]byte("0123456789"), 50000)
	source := filepath.Join(t.TempDir(), "report.bin")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := alice.SendFile("bob", source); err != nil {
		t.Fatal(err)
	}
	eventually(t, "file", func() bool {
		return len(bob.ReceivedFiles()) == 1
	})
	stored, err := os.ReadFile(filepath.Join(bob.FilesDir(), "report.bin.gfe"))
	if err != nil || bytes.Contains(stored, data[:1000]) {
		t.Fatal("file not stored encrypted", err)
	}
	opened, err := bob.OpenFile("report.bin")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(opened); err != nil || !bytes.Equal(got, data) {
		t.Fatal("decrypted copy differs", err)
	}
}

func TestGroup(t *testing.T) {
	alice := startNode(t, createDB(t, "alice"), nil)
	bob := startNode(t, createDB(t, "bob"), nil)
	carol := startNode(t, createDB(t, "carol"), nil)
	befriend(t, alice, "alice", bob, "bob")

	g, err := alice.CreateGroup("team", []string{"bob"})
	if err != nil {
		t.Fatal(err)
	}
	has := func(n *Node, text string) func() bool {
		return func() bool {
			n.syncGroups()
			history, err := n.GroupHistory(g.ID, 50)
			if err != nil {
				return false
			}
			for _, m := range history {
				if m.Text == text {
					return true
				}
			}
			return false
		}
	}
	if err := alice.SendGroup("#team", "before carol"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob gets it", has(bob, "before carol"))

	// Carol is nobody's contact and joins by link; she sees the history.
	link, err := alice.GroupInvite("team", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := carol.JoinGroup(link); err != nil {
		t.Fatal(err)
	}
	eventually(t, "carol reads history", has(carol, "before carol"))
	if _, err := startNode(t, createDB(t, "eve"), nil).JoinGroup(link); err == nil {
		t.Fatal("invitation used twice")
	}
	if err := bob.SendGroup("#team", "hi all"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "alice gets it", has(alice, "hi all"))
	eventually(t, "carol gets it", has(carol, "hi all"))

	if err := alice.SetMember("team", carol.GetPeerID(), false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "carol removed", func() bool {
		carol.syncGroups()
		groups, err := carol.Groups()
		return err == nil && len(groups) == 0
	})
	if err := carol.SendGroup("#team", "still here"); err == nil {
		t.Fatal("removed member wrote")
	}
}

func TestMailbox(t *testing.T) {
	alice := startNode(t, createDB(t, "alice"), nil)
	bobPath := createDB(t, "bob")
	bob := startNode(t, bobPath, nil)
	box := startNode(t, createDB(t, "box"), nil)
	befriend(t, alice, "alice", bob, "bob")
	befriend(t, bob, "bob", box, "box")
	if err := box.SetMailServe(true); err != nil {
		t.Fatal(err)
	}
	if err := bob.SetMailbox("box", true); err != nil {
		t.Fatal(err)
	}
	// Alice learns the mailbox from Bob's profile.
	if res, err := alice.SendMessage("bob", []byte("online"), "gramium"); err != nil || res.Message.State != StateDelivered {
		t.Fatal(res, err)
	}
	if err := bob.Stop(); err != nil {
		t.Fatal(err)
	}
	res, err := alice.SendMessage("bob", []byte("while you were away"), "gramium")
	if err != nil || res.Message.State != StateMailbox {
		t.Fatalf("state %v reason %v err %v", res.Message.State, res.Reason, err)
	}
	if box.MailStored() != 1 {
		t.Fatal("nothing stored")
	}
	bob = startNode(t, bobPath, nil)
	eventually(t, "mail", func() bool {
		bob.fetchMail()
		history, err := bob.History("alice", 10)
		return err == nil && len(history) == 2 && history[1].Text == "while you were away"
	})
	eventually(t, "acknowledged", func() bool { return box.MailStored() == 0 })
}
