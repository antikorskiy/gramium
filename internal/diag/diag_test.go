package diag

import (
	"strings"
	"testing"
)

func has(f []Finding, level Level, part string) bool {
	for _, x := range f {
		if x.Level == level && strings.Contains(x.Text, part) {
			return true
		}
	}
	return false
}

func TestOffline(t *testing.T) {
	f := Check(Snapshot{PublicDHT: true, BootstrapFailed: 3, Reachability: "Unknown"})
	if !has(f, Bad, "No peers") || !has(f, Bad, "All 3 bootstrap") {
		t.Fatal(f)
	}
}

func TestHealthy(t *testing.T) {
	f := Check(Snapshot{PublicDHT: true, BootstrapOK: 3, BootstrapFailed: 0, Peers: 10, RoutingTable: 20, Reachability: "Public", Listen: 2, Mailboxes: 1})
	for _, x := range f {
		if x.Level == Bad || x.Level == Warn {
			t.Fatal(f)
		}
	}
}

func TestSingleBootstrapAndRelays(t *testing.T) {
	f := Check(Snapshot{PublicDHT: true, BootstrapOK: 1, BootstrapFailed: 2, Peers: 4, RelayedPeers: 3, RoutingTable: 5, Listen: 1})
	if !has(f, Warn, "Only one of 3") || !has(f, Warn, "relays") {
		t.Fatal(f)
	}
}

func TestProxyNoListenWarning(t *testing.T) {
	f := Check(Snapshot{Proxied: true, Peers: 2, PublicDHT: true, BootstrapOK: 2})
	if has(f, Warn, "listening") || !has(f, Info, "proxy") {
		t.Fatal(f)
	}
}
