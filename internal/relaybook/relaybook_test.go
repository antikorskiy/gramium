package relaybook

import (
	"strings"
	"testing"
	"time"
)

const idA = "12D3KooWAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const idB = "12D3KooWBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

func TestValid(t *testing.T) {
	good := []string{"/ip4/203.0.113.5/tcp/4001/p2p/" + idA, "/dns4/relay.example.org/tcp/443/p2p/" + idA, "/ip6/2001:db8::1/tcp/4001/p2p/" + idA}
	for _, g := range good {
		if !Valid(g) {
			t.Errorf("%q rejected", g)
		}
	}
	bad := []string{"", "ip4/1.2.3.4/tcp/1/p2p/" + idA, "/ip4/1.2.3.4/udp/1/p2p/" + idA, "/ip4/1.2.3.4/tcp/x/p2p/" + idA,
		"/ip4/1.2.3.4/tcp/1/p2p/short", "/ip4/1.2.3.4/tcp/1/p2p/" + idA + "/p2p-circuit", "/unix/tmp/p2p/" + idA,
		"/ip4/1.2.3.4/tcp/1/p2p/" + idA + " x", strings.Repeat("/a", 200), "/ip4/1.2.3.4/tcp/1/p2p/" + idA + "/p2p/" + idB}
	for _, b := range bad {
		if Valid(b) {
			t.Errorf("%q accepted", b)
		}
	}
}

func TestCircuit(t *testing.T) {
	relay := "/ip4/203.0.113.5/tcp/4001/p2p/" + idA
	c := Circuit(relay, idB)
	if r, ok := RelayOf(c); !ok || r != relay {
		t.Fatal(r, ok)
	}
	if r, ok := RelayOf(relay + "/p2p-circuit"); !ok || r != relay {
		t.Fatal("bare circuit", r)
	}
	if _, ok := RelayOf(relay); ok {
		t.Fatal("not a circuit")
	}
	if ID(relay) != idA {
		t.Fatal(ID(relay))
	}
}

func TestRankAndTrim(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	mk := func(i int, src string, ok, fail int, last time.Time) Entry {
		return Entry{Addr: "/ip4/203.0.113." + string(rune('0'+i)) + "/tcp/1/p2p/" + idA, Source: src, OK: ok, Fail: fail, LastOK: last}
	}
	good := mk(1, "seen", 9, 1, now.Add(-time.Hour))
	dead := mk(2, "seen", 0, 8, time.Time{})
	fresh := mk(3, "shared", 0, 0, time.Time{})
	r := Rank([]Entry{dead, fresh, good}, now)
	if r[0].Addr != good.Addr || r[2].Addr != dead.Addr {
		t.Fatalf("%v", r)
	}
	var many []Entry
	for i := 0; i < 12; i++ {
		many = append(many, mk(i%10, "seen", i, 0, now))
		many[i].Addr = "/ip4/198.51.100." + string(rune('a'+i)) + "/tcp/1/p2p/" + idA
	}
	manual := mk(9, "manual", 0, 20, time.Time{})
	manual.Addr = "/ip4/192.0.2.1/tcp/1/p2p/" + idA
	kept := Trim(append(many, manual), now)
	if len(kept) != PerContact {
		t.Fatal(len(kept))
	}
	found := false
	for _, e := range kept {
		if e.Source == "manual" {
			found = true
		}
	}
	if !found {
		t.Fatal("a manual relay was evicted")
	}
}

func TestClean(t *testing.T) {
	var in []string
	for i := 0; i < 9; i++ {
		in = append(in, "/ip4/203.0.113."+string(rune(0x31+i))+"/tcp/4001/p2p/"+idA)
	}
	in = append(in, in[0], "junk", "/ip4/1.2.3.4/tcp/1/p2p/"+idB)
	out := Clean(in, idB)
	if len(out) != MaxShared {
		t.Fatal(len(out), out)
	}
	for _, a := range out {
		if ID(a) == idB {
			t.Fatal("excluded relay kept")
		}
	}
}

func TestPublic(t *testing.T) {
	for _, a := range []string{"/ip4/203.0.113.5/tcp/1/p2p/" + idA, "/dns4/relay.example.org/tcp/443/p2p/" + idA, "/ip6/2606:4700::1111/tcp/1/p2p/" + idA} {
		if !Public(a) {
			t.Errorf("%q rejected", a)
		}
	}
	for _, a := range []string{"/ip4/127.0.0.1/tcp/1/p2p/" + idA, "/ip4/10.0.0.1/tcp/1/p2p/" + idA, "/ip4/192.168.1.1/tcp/1/p2p/" + idA,
		"/ip4/169.254.1.1/tcp/1/p2p/" + idA, "/ip4/0.0.0.0/tcp/1/p2p/" + idA, "/ip6/::1/tcp/1/p2p/" + idA, "/ip6/fe80::1/tcp/1/p2p/" + idA,
		"/dns4/localhost/tcp/1/p2p/" + idA, "/dns4/nas.local/tcp/1/p2p/" + idA, "/ip6/::ffff:10.0.0.1/tcp/1/p2p/" + idA} {
		if Public(a) {
			t.Errorf("%q accepted", a)
		}
	}
}

func FuzzRelay(f *testing.F) {
	f.Add("/ip4/203.0.113.5/tcp/4001/p2p/" + idA)
	f.Add("/dns4/x/tcp/1/p2p/" + idA + "/p2p-circuit/p2p/" + idB)
	f.Fuzz(func(t *testing.T, s string) {
		if r, ok := RelayOf(s); ok && !Valid(r) {
			t.Fatal("RelayOf returned invalid", r)
		}
		Public(s)
		ID(s)
		for _, a := range Clean([]string{s, s}) {
			if !Valid(a) || !Public(a) {
				t.Fatal("Clean kept", a)
			}
		}
	})
}
