package discovery

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAnnounce(t *testing.T) {
	id, port, ok := parseAnnounce(encodeAnnounce("12D3KooWabc", 4001))
	if !ok || id != "12D3KooWabc" || port != 4001 {
		t.Fatal(id, port, ok)
	}
	for _, bad := range []string{"", "GRAMIUM-LSD1\nid\n0\n", "GRAMIUM-LSD1\nid\n70000\n", "GRAMIUM-LSD1\na b\n1\n",
		"GRAMIUM-LSD1\n" + strings.Repeat("a", 200) + "\n1\n", "OTHER\nid\n1\n", "GRAMIUM-LSD1\nid\n1\nx"} {
		if _, _, ok := parseAnnounce([]byte(bad)); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestReadPeers(t *testing.T) {
	var wire bytes.Buffer
	if err := WritePeers(&wire, []string{
		"/ip4/8.8.8.8/tcp/4001/p2p/a", "/ip4/8.8.4.4/tcp/4001/p2p/a", // same peer twice
		"/ip4/192.168.1.2/tcp/1/p2p/b", "/ip4/127.0.0.1/tcp/1/p2p/c", "/ip4/100.64.0.1/tcp/1/p2p/d",
		"/dns4/example.com/tcp/1/p2p/e", "/ip4/8.8.8.8/tcp/1", "/ip6/2001:4860:4860::8888/tcp/1/p2p/f",
		"/ip6/::ffff:127.0.0.1/tcp/1/p2p/g",
	}); err != nil {
		t.Fatal(err)
	}
	data := wire.Bytes()
	public, err := ReadPeers(bytes.NewReader(data), false)
	if err != nil || len(public) != 2 {
		t.Fatal(public, err)
	}
	local, err := ReadPeers(bytes.NewReader(data), true)
	if err != nil || len(local) != 4 {
		t.Fatal(local, err)
	}
	if _, err := ReadPeers(strings.NewReader(`["`+strings.Repeat("a", 1<<16)+`"]`), true); err == nil {
		t.Fatal("oversized reply accepted")
	}
}

func FuzzReadPeers(f *testing.F) {
	f.Add([]byte(`["/ip4/8.8.8.8/tcp/1/p2p/a"]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, _ := ReadPeers(bytes.NewReader(data), false)
		if len(out) > MaxPexPeers {
			t.Fatal("limit ignored")
		}
		for _, s := range out {
			if a, ok := ParseAddress(s); !ok || !Shareable(a.IP, false) {
				t.Fatal(s)
			}
		}
	})
}

// Two nodes on one host must find each other where the system allows multicast.
func TestLSD(t *testing.T) {
	found := make(chan string, 16)
	a, err := StartLSD("nodeA", 1111, func(id string, addr netip.AddrPort) {
		if id == "nodeB" && addr.Port() == 2222 {
			found <- id
		}
	})
	if err != nil {
		t.Skip(err)
	}
	defer a.Close()
	b, err := StartLSD("nodeB", 2222, func(string, netip.AddrPort) {})
	if err != nil {
		t.Skip(err)
	}
	defer b.Close()
	select {
	case <-found:
	case <-time.After(3 * time.Second):
		t.Skip("multicast is not delivered here")
	}
}
