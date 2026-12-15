package core

import (
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/metrics"
	"github.com/libp2p/go-libp2p/core/network"

	"gramium/internal/safe"
)

// PeerDetail describes one connected peer. Agent is claimed by the peer.
type PeerDetail struct {
	ID       string
	Name     string // local contact name
	Addr     string
	Inbound  bool
	Relayed  bool
	Gramium  bool
	DHT      bool // in our routing table
	Agent    string
	Latency  time.Duration // 0: not measured
	Since    time.Duration
	Streams  int
	TotalIn  int64
	TotalOut int64
	RateIn   float64 // bytes per second
	RateOut  float64
}

// Metrics is a snapshot for a user interface.
type Metrics struct {
	Status       StatusInfo
	Uptime       time.Duration
	Proxied      bool
	DHTServer    bool // false behind a proxy: the DHT is client only there
	Reachability string
	LAN, PEX     bool // active now
	LANPeers     int  // heard in the last two minutes
	PEXServed    int64
	PEXLearned   int64
	PEXDialled   int64
	KnownPeers   int // entries in the peerstore
	Peers        []PeerDetail
	Listen       []string
	Protocols    map[string]metrics.Stats
	Traffic      metrics.Stats // stream data only, without handshake and multiplexer overhead

	Incoming, Delivered, Queued, Failed, Unconfirmed int
	DatabaseSize                                     int64
	Memory                                           uint64
	Goroutines                                       int
}

func (n *Node) Metrics() *Metrics {
	h, kad, _ := n.network()
	m := &Metrics{
		Status:       *n.GetStatus(),
		Uptime:       time.Since(n.started),
		Proxied:      n.Proxy() != "",
		DHTServer:    n.Proxy() == "",
		Reachability: "Unknown",
		Listen:       n.Addrs(),
		KnownPeers:   len(h.Peerstore().Peers()),
		Traffic:      n.bandwidth.GetBandwidthTotals(),
		Protocols:    make(map[string]metrics.Stats),
		PEXServed:    n.stats.pexServed.Load(),
		PEXLearned:   n.stats.pexLearned.Load(),
		PEXDialled:   n.stats.pexDialled.Load(),
		Goroutines:   runtime.NumGoroutine(),
	}
	for proto, s := range n.bandwidth.GetBandwidthByProtocol() {
		m.Protocols[string(proto)] = s
	}
	if v, ok := n.states.Load(h); ok {
		state := v.(*netState)
		if r, ok := state.reachability.Load().(string); ok {
			m.Reachability = r
		}
		m.LAN = state.lsd != nil
		m.PEX = !m.Proxied && n.Enabled("pex")
	}
	n.stats.lanMu.Lock()
	for _, seen := range n.stats.lanPeers {
		if time.Since(seen) < 2*time.Minute {
			m.LANPeers++
		}
	}
	n.stats.lanMu.Unlock()

	names := make(map[string]string)
	if contacts, err := n.Contacts(); err == nil {
		for _, c := range contacts {
			names[c.PeerID] = c.Name
		}
	}
	inTable := make(map[string]bool)
	for _, p := range kad.RoutingTable().ListPeers() {
		inTable[p.String()] = true
	}
	for _, pid := range h.Network().Peers() {
		conns := h.Network().ConnsToPeer(pid)
		if len(conns) == 0 {
			continue
		}
		conn := conns[0]
		stat := conn.Stat()
		traffic := n.bandwidth.GetBandwidthForPeer(pid)
		d := PeerDetail{
			ID:       pid.String(),
			Name:     names[pid.String()],
			Addr:     conn.RemoteMultiaddr().String(),
			Inbound:  stat.Direction == network.DirInbound,
			Relayed:  strings.Contains(conn.RemoteMultiaddr().String(), "/p2p-circuit"),
			Gramium:  speaks(h, pid, protocolID),
			DHT:      inTable[pid.String()],
			Latency:  h.Peerstore().LatencyEWMA(pid),
			Since:    time.Since(stat.Opened),
			Streams:  len(conn.GetStreams()),
			TotalIn:  traffic.TotalIn,
			TotalOut: traffic.TotalOut,
			RateIn:   traffic.RateIn,
			RateOut:  traffic.RateOut,
		}
		if agent, err := h.Peerstore().Get(pid, "AgentVersion"); err == nil {
			if text, ok := agent.(string); ok {
				d.Agent = safe.Text(text, 40)
			}
		}
		m.Peers = append(m.Peers, d)
	}
	// Contacts first, then Gramium nodes, then the rest; stable between refreshes.
	rank := func(d PeerDetail) int {
		switch {
		case d.Name != "":
			return 0
		case d.Gramium:
			return 1
		}
		return 2
	}
	sort.Slice(m.Peers, func(i, j int) bool {
		if a, b := rank(m.Peers[i]), rank(m.Peers[j]); a != b {
			return a < b
		}
		return m.Peers[i].ID < m.Peers[j].ID
	})

	n.DB.QueryRow(`SELECT
		COALESCE(SUM(is_outgoing = 0), 0),
		COALESCE(SUM(is_outgoing = 1 AND state = ?), 0),
		COALESCE(SUM(is_outgoing = 1 AND state = ?), 0),
		COALESCE(SUM(is_outgoing = 1 AND state = ?), 0),
		COALESCE(SUM(is_outgoing = 1 AND state IN (?, ?)), 0)
		FROM messages`, StateDelivered, StatePending, StateFailed, StateSent, StateMailbox).
		Scan(&m.Incoming, &m.Delivered, &m.Queued, &m.Failed, &m.Unconfirmed)
	if info, err := os.Stat(n.Cfg.DBPath); err == nil {
		m.DatabaseSize = info.Size()
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	m.Memory = mem.Alloc
	return m
}
