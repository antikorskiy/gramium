package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPassword = "test-password"

func createDB(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db")
	am := NewAuthManager(path)
	meta := &PeerMeta{Username: name, ClientName: "test", ClientVersion: "1", Status: "online"}
	if err := am.CreateDatabase(testPassword, meta, MethodPassword); err != nil {
		t.Fatal(err)
	}
	if err := am.CloseDatabase(); err != nil {
		t.Fatal(err)
	}
	return path
}

func startNode(t *testing.T, path string, events chan Event) *Node {
	t.Helper()
	n, err := NewNode(&Config{Mode: ModeSpeed, DBPath: path, OnEvent: func(e Event) {
		if e.Kind == EventMessage && events != nil {
			events <- e
		}
	}}, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Stop() })
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	return n
}

func localAddr(t *testing.T, n *Node) string {
	t.Helper()
	for _, a := range n.Addrs() {
		if strings.HasPrefix(a, "/ip4/127.0.0.1/") {
			return a
		}
	}
	t.Fatalf("no loopback address in %v", n.Addrs())
	return ""
}

func TestStorage(t *testing.T) {
	path := createDB(t, "alice")
	n := startNode(t, path, nil)
	peer := startNode(t, createDB(t, "bob"), nil).GetPeerID()
	if err := n.AddContact("bob", peer, ""); err != nil {
		t.Fatal(err)
	}
	c, err := n.FindContact("BOB")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"one", "two"} {
		if _, err := n.insertMessage(c.ID, true, text, text, StateDelivered); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	if err := n.VerifyIntegrity(); err != nil {
		t.Fatal(err)
	}
	id := n.GetPeerID()
	if err := n.Stop(); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), workDirPrefix+"*")); len(left) != 0 {
		t.Fatalf("plaintext left behind: %v", left)
	}

	n = startNode(t, path, nil)
	history, err := n.History("bob", 10)
	if err != nil || len(history) != 2 || history[0].Text != "one" || n.GetPeerID() != id {
		t.Fatalf("history %v err %v", history, err)
	}
	if err := n.RemoveContact("bob"); err != nil {
		t.Fatal(err)
	}
	if err := n.VerifyIntegrity(); err != nil {
		t.Fatal(err)
	}
	if err := n.AuthManager.ChangePassword(testPassword, "another-password"); err != nil {
		t.Fatal(err)
	}
	if err := n.AuthManager.PurgeDatabase("another-password"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + authMetaSuffix, path + backupSuffix} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s survived purge", p)
		}
	}
}

func TestDeliveryAndSpoofing(t *testing.T) {
	events := make(chan Event, 4)
	alice := startNode(t, createDB(t, "alice"), nil)
	bob := startNode(t, createDB(t, "bob"), events)
	mallory := startNode(t, createDB(t, "bob"), nil) // claims the same name

	if err := alice.AddContact("bob", localAddr(t, bob), ""); err != nil {
		t.Fatal(err)
	}
	res, err := alice.SendMessage("bob", []byte("hello"), "gramium")
	if err != nil || res.Message.State != StateDelivered {
		t.Fatalf("state %v reason %v err %v", res.Message.State, res.Reason, err)
	}
	select {
	case e := <-events:
		if e.Message.Text != "hello" || e.Contact.Name != "" {
			t.Fatalf("event %+v", e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no message")
	}

	if err := mallory.AddContact("victim", localAddr(t, alice), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := mallory.SendMessage("victim", []byte("i am bob"), "gramium"); err != nil {
		t.Fatal(err)
	}
	c, err := alice.FindContact("bob")
	if err != nil || c.PeerID != bob.GetPeerID() {
		t.Fatalf("name was hijacked: %+v %v", c, err)
	}
}

func TestProxyIsSaved(t *testing.T) {
	path := createDB(t, "alice")
	n := startNode(t, path, nil)
	const proxy = "socks5://user:secret@127.0.0.1:1"
	if err := n.SetProxy(proxy); err != nil {
		t.Fatal(err)
	}
	if len(n.Addrs()) != 0 && strings.HasPrefix(n.Addrs()[0], "/ip4/") {
		t.Fatalf("listening directly behind a proxy: %v", n.Addrs())
	}
	if strings.Contains(RedactProxy(proxy), "secret") {
		t.Fatal("password shown")
	}
	n.Stop()
	n = startNode(t, path, nil)
	if n.Proxy() != proxy {
		t.Fatalf("proxy not restored: %q", n.Proxy())
	}
}
