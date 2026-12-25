// Package relaybook holds the rules for the per-contact list of relay nodes: what an
// address must look like, how entries are ranked, and how many are kept. The list lets a
// node reach a contact through a relay when direct paths are blocked.
package relaybook

import (
	"net/netip"
	"sort"
	"strings"
	"time"
)

const (
	// PerContact bounds the entries kept for one contact.
	PerContact = 8
	// MaxShared bounds the relays advertised to a contact.
	MaxShared = 5
	maxLen    = 220
)

// Entry is one relay known for a contact.
type Entry struct {
	Addr   string // /ip4/1.2.3.4/tcp/4001/p2p/<relay ID>, without the circuit part
	Source string // "shared" (the contact told us), "seen" (we saw it in use), "manual", "pool"
	Added  time.Time
	OK     int
	Fail   int
	LastOK time.Time
}

func idLike(s string) bool {
	if len(s) < 20 || len(s) > 80 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// Valid reports whether s is a usable relay address: an IP or DNS host, a TCP port and the relay's
// peer ID, with no circuit part. The caller still parses it with the multiaddr library.
func Valid(s string) bool {
	if len(s) == 0 || len(s) > maxLen || strings.ContainsAny(s, " \t\r\n\x00") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(s, "/"), "/")
	if !strings.HasPrefix(s, "/") || len(parts) < 5 {
		return false
	}
	switch parts[0] {
	case "ip4", "ip6", "dns", "dns4", "dns6":
	default:
		return false
	}
	if parts[1] == "" || parts[2] != "tcp" || parts[3] == "" {
		return false
	}
	for _, r := range parts[3] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(parts) == 6 && parts[4] == "p2p" && idLike(parts[5])
}

// Public reports whether the relay host is a public address or a DNS name. A contact is
// untrusted: without this check it could make us dial loopback or LAN addresses.
func Public(relay string) bool {
	parts := strings.Split(strings.TrimPrefix(relay, "/"), "/")
	if len(parts) < 2 {
		return false
	}
	switch parts[0] {
	case "dns", "dns4", "dns6":
		h := strings.ToLower(parts[1])
		return h != "localhost" && !strings.HasSuffix(h, ".local") && !strings.HasSuffix(h, ".localhost") && !strings.HasSuffix(h, ".internal")
	case "ip4", "ip6":
		a, err := netip.ParseAddr(parts[1])
		if err != nil {
			return false
		}
		a = a.Unmap()
		return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified()
	}
	return false
}

// RelayOf returns the relay part of a circuit address ".../p2p/<relay>/p2p-circuit[/p2p/<peer>]".
func RelayOf(circuit string) (string, bool) {
	at := strings.Index(circuit, "/p2p-circuit")
	if at < 0 {
		return "", false
	}
	relay := circuit[:at]
	return relay, Valid(relay)
}

// Circuit builds the address that reaches target through relay.
func Circuit(relay, target string) string { return relay + "/p2p-circuit/p2p/" + target }

// ID returns the relay's peer ID.
func ID(relay string) string {
	i := strings.LastIndex(relay, "/p2p/")
	if i < 0 {
		return ""
	}
	return relay[i+5:]
}

// score orders entries: recently working relays first, then by success ratio.
func (e Entry) score(now time.Time) float64 {
	total := float64(e.OK + e.Fail)
	ratio := 0.5 // unknown
	if total > 0 {
		ratio = float64(e.OK) / total
	}
	recent := 0.0
	if !e.LastOK.IsZero() {
		recent = 1 / (1 + now.Sub(e.LastOK).Hours()/24)
	}
	bonus := 0.0
	switch e.Source {
	case "manual":
		bonus = 0.3 // the user chose it
	case "shared":
		bonus = 0.1
	}
	return ratio + recent + bonus
}

// Rank sorts the entries, best first, without changing the input.
func Rank(entries []Entry, now time.Time) []Entry {
	out := append([]Entry(nil), entries...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].score(now) > out[j].score(now) })
	return out
}

// Trim keeps the best PerContact entries. Manual entries are never dropped for others.
func Trim(entries []Entry, now time.Time) []Entry {
	ranked := Rank(entries, now)
	if len(ranked) <= PerContact {
		return ranked
	}
	var out []Entry
	for _, e := range ranked {
		if e.Source == "manual" {
			out = append(out, e)
		}
	}
	for _, e := range ranked {
		if len(out) >= PerContact {
			break
		}
		if e.Source != "manual" {
			out = append(out, e)
		}
	}
	return Rank(out, now)
}

// Clean validates advertised addresses, drops duplicates and our own relays, and limits the count.
func Clean(advertised []string, exclude ...string) []string {
	skip := map[string]bool{}
	for _, id := range exclude {
		skip[id] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range advertised {
		if !Valid(a) || !Public(a) || seen[a] || skip[ID(a)] {
			continue
		}
		seen[a] = true
		out = append(out, a)
		if len(out) == MaxShared {
			break
		}
	}
	return out
}
