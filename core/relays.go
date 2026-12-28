package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gramium/internal/relaybook"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// The relay book keeps, for every contact, relay nodes that reached or may reach it. When direct
// paths are blocked, deliver tries these before giving up. peer_id ” is a pool of relays that
// worked for any contact.
const (
	relayTTL        = 10 * time.Minute
	relayTryTimeout = 15 * time.Second
	relayTries      = 5
)

// ownRelays lists the relays that currently carry our address.
func (n *Node) ownRelays() []string {
	h, _, _ := n.network()
	if h == nil {
		return nil
	}
	var found []string
	for _, a := range h.Addrs() {
		if r, ok := relaybook.RelayOf(a.String()); ok {
			found = append(found, r)
		}
	}
	return relaybook.Clean(found, h.ID().String())
}

// relayEntries reads the stored relays of one contact (” = shared pool).
func (n *Node) relayEntries(peerID string) []relaybook.Entry {
	rows, err := n.DB.Query("SELECT relay, source, added, ok, fail, last_ok FROM relay_book WHERE peer_id = ?", peerID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []relaybook.Entry
	for rows.Next() {
		var e relaybook.Entry
		var added, last int64
		if rows.Scan(&e.Addr, &e.Source, &added, &e.OK, &e.Fail, &last) != nil {
			continue
		}
		e.Added = time.Unix(added, 0)
		if last > 0 {
			e.LastOK = time.Unix(last, 0)
		}
		out = append(out, e)
	}
	return out
}

// addRelay stores a relay for a contact. An existing entry keeps its counters.
func (n *Node) addRelay(peerID, relay, source string) {
	if !relaybook.Valid(relay) {
		return
	}
	n.DB.Exec(`INSERT INTO relay_book (peer_id, relay, source, added, ok, fail, last_ok) VALUES (?, ?, ?, ?, 0, 0, 0)
        ON CONFLICT (peer_id, relay) DO NOTHING`, peerID, relay, source, time.Now().Unix())
	n.trimRelays(peerID)
}

func (n *Node) trimRelays(peerID string) {
	entries := n.relayEntries(peerID)
	if len(entries) <= relaybook.PerContact {
		return
	}
	keep := map[string]bool{}
	for _, e := range relaybook.Trim(entries, time.Now()) {
		keep[e.Addr] = true
	}
	for _, e := range entries {
		if !keep[e.Addr] {
			n.DB.Exec("DELETE FROM relay_book WHERE peer_id = ? AND relay = ?", peerID, e.Addr)
		}
	}
}

func (n *Node) relayResult(peerID, relay string, ok bool) {
	if ok {
		n.DB.Exec("UPDATE relay_book SET ok = ok + 1, last_ok = ? WHERE peer_id = ? AND relay = ?", time.Now().Unix(), peerID, relay)
		n.addRelay("", relay, "pool")
		n.DB.Exec("UPDATE relay_book SET ok = ok + 1, last_ok = ? WHERE peer_id = '' AND relay = ?", time.Now().Unix(), relay)
		return
	}
	n.DB.Exec("UPDATE relay_book SET fail = fail + 1 WHERE peer_id = ? AND relay = ?", peerID, relay)
}

// noteRelayHints is called after a meta exchange: it stores the relays the contact advertises and
// the relays we currently see in its addresses.
func (n *Node) noteRelayHints(contactID int64, m *PeerMeta) {
	var peerID string
	if n.DB.QueryRow("SELECT peer_id FROM contacts WHERE id = ?", contactID).Scan(&peerID) != nil || peerID == "" {
		return
	}
	self := n.PeerID.String()
	for _, r := range relaybook.Clean(m.Relays, self, peerID) {
		n.addRelay(peerID, r, "shared")
	}
	h, _, _ := n.network()
	pid, err := peer.Decode(peerID)
	if h == nil || err != nil {
		return
	}
	var seen []string
	for _, a := range h.Peerstore().Addrs(pid) {
		if r, ok := relaybook.RelayOf(a.String()); ok {
			seen = append(seen, r)
		}
	}
	for _, r := range relaybook.Clean(seen, self, peerID) {
		n.addRelay(peerID, r, "seen")
	}
}

// openStream opens the chat stream and, when that fails, retries through the stored relays.
func (n *Node) openStream(ctx context.Context, h host.Host, pid peer.ID, c Contact) (network.Stream, error) {
	allow := network.WithAllowLimitedConn(ctx, "gramium") // relayed connections are "limited"
	stream, err := h.NewStream(allow, pid, protocolID)
	if err == nil {
		return stream, nil
	}
	first := err
	now := time.Now()
	var queue []relaybook.Entry
	seen := map[string]bool{}
	for _, list := range [][]relaybook.Entry{n.relayEntries(c.PeerID), n.relayEntries("")} {
		for _, e := range relaybook.Rank(list, now) {
			if !seen[e.Addr] && relaybook.ID(e.Addr) != pid.String() {
				seen[e.Addr] = true
				queue = append(queue, e)
			}
		}
	}
	for i, e := range queue {
		if i == relayTries || ctx.Err() != nil {
			break
		}
		stream, err := n.viaRelay(ctx, h, pid, e.Addr)
		n.relayResult(c.PeerID, e.Addr, err == nil)
		if err == nil {
			return stream, nil
		}
	}
	return nil, first
}

func (n *Node) viaRelay(ctx context.Context, h host.Host, pid peer.ID, relay string) (network.Stream, error) {
	rinfo, err := peer.AddrInfoFromString(relay)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, relayTryTimeout)
	defer cancel()
	if err := h.Connect(ctx, *rinfo); err != nil {
		return nil, err
	}
	circuit, err := ma.NewMultiaddr(relaybook.Circuit(relay, pid.String()))
	if err != nil {
		return nil, err
	}
	h.Peerstore().AddAddr(pid, circuit, relayTTL)
	return h.NewStream(network.WithAllowLimitedConn(ctx, "gramium"), pid, protocolID)
}

// RelayInfo is one line of /relays.
type RelayInfo struct {
	Addr, Source string
	OK, Fail     int
}

// Relays lists the stored relays of a contact, best first.
func (n *Node) Relays(identifier string) ([]RelayInfo, error) {
	c, err := n.FindContact(identifier)
	if err != nil {
		return nil, err
	}
	var out []RelayInfo
	for _, e := range relaybook.Rank(n.relayEntries(c.PeerID), time.Now()) {
		out = append(out, RelayInfo{e.Addr, e.Source, e.OK, e.Fail})
	}
	return out, nil
}

// RelayCounts returns the number of relays per contact name, and the shared pool size.
func (n *Node) RelayCounts() (map[string]int, int) {
	counts := map[string]int{}
	rows, err := n.DB.Query(`SELECT c.peer_id, COUNT(*) FROM relay_book r JOIN contacts c ON c.peer_id = r.peer_id GROUP BY c.peer_id`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id string
			var k int
			if rows.Scan(&id, &k) == nil {
				counts[id] = k
			}
		}
	}
	return counts, len(n.relayEntries(""))
}

// AddRelay adds a relay by hand, e.g. one a friend gave you.
func (n *Node) AddRelay(identifier, relay string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	if strings.Contains(relay, "p2p-circuit") {
		r, ok := relaybook.RelayOf(relay)
		if !ok {
			return errors.New("bad relay address")
		}
		relay = r
	}
	if !relaybook.Valid(relay) {
		return errors.New("use /ip4/<ip>/tcp/<port>/p2p/<relay ID> (or /dns4/<name>/...)")
	}
	if _, err := ma.NewMultiaddr(relay); err != nil {
		return fmt.Errorf("bad address: %w", err)
	}
	n.addRelay(c.PeerID, relay, "manual")
	n.DB.Exec("UPDATE relay_book SET source = 'manual' WHERE peer_id = ? AND relay = ?", c.PeerID, relay)
	return nil
}

// RemoveRelay deletes a relay from a contact's list.
func (n *Node) RemoveRelay(identifier, relay string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	res, err := n.DB.Exec("DELETE FROM relay_book WHERE peer_id = ? AND relay = ?", c.PeerID, relay)
	if err != nil {
		return err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		return errors.New("no such relay")
	}
	return nil
}
