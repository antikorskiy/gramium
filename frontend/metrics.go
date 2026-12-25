package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gramium/core"
	"gramium/internal/diag"
	"gramium/internal/tui"
)

const maxPeerRows = 50

func size(bytes float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	i := 0
	for bytes >= 1024 && i < len(units)-1 {
		bytes /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f %s", bytes, units[i])
	}
	return fmt.Sprintf("%.1f %s", bytes, units[i])
}

func rate(bytes float64) string { return size(bytes) + "/s" }

func yes(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

// Metrics implements tui.Backend; /metrics prints the same lines.
func (c *cli) Metrics() []tui.Line {
	m := c.node.Metrics()
	s := m.Status
	var out []tui.Line
	section := func(title string) { out = append(out, tui.Line{Text: ""}, tui.Line{Text: title}) }
	row := func(format string, args ...any) {
		out = append(out, tui.Line{Text: "  " + fmt.Sprintf(format, args...)})
	}

	network := "private"
	if s.PublicDHT {
		network = "public"
	}
	route := "direct"
	if m.Proxied {
		route = "proxy"
	}

	section("NODE")
	row("Peer ID:      %s", s.PeerID)
	row("Uptime:       %s", m.Uptime.Round(time.Second))
	row("Mode:         %s, %s", s.Mode, route)
	row("Reachability: %s", m.Reachability)
	for _, a := range m.Listen {
		row("Address:      %s", clean(a))
	}

	section("SPEED (stream data)")
	row("Down: %-14s total %s", rate(m.Traffic.RateIn), size(float64(m.Traffic.TotalIn)))
	row("Up:   %-14s total %s", rate(m.Traffic.RateOut), size(float64(m.Traffic.TotalOut)))
	protocols := make([]string, 0, len(m.Protocols))
	for p := range m.Protocols {
		protocols = append(protocols, p)
	}
	sort.Strings(protocols)
	for _, p := range protocols {
		t := m.Protocols[p]
		row("%s: ↓ %s ↑ %s", clean(p), size(float64(t.TotalIn)), size(float64(t.TotalOut)))
	}

	section("DHT")
	mode, relay := "server", "enabled, serves once reachability is Public"
	if !m.DHTServer {
		mode, relay = "client (behind a proxy)", "off (behind a proxy)"
	}
	row("Network: %s   Mode: %s   Routing table: %d", network, mode, s.RoutingTable)
	row("Relay service: %s", relay)

	section("DISCOVERY")
	row("LSD (multicast): %s, heard %d in 2 min", yes(m.LAN), m.LANPeers)
	row("PeX: %s, served %d, learned %d, connected %d", yes(m.PEX), m.PEXServed, m.PEXLearned, m.PEXDialled)
	row("Peerstore: %d peers", m.KnownPeers)

	section("BOOTSTRAP")
	row("%d online, %d offline", s.BootstrapOK, s.BootstrapFailed)
	for _, a := range s.ConnectedAddrs {
		row("+ %s", clean(a))
	}
	for _, a := range s.FailedAddrs {
		row("- %s", clean(a))
	}

	section("MESSAGES")
	row("Contacts: %d", s.ContactsCount)
	row("Incoming: %d   Delivered: %d", m.Incoming, m.Delivered)
	row("Queued: %d   Failed: %d   Unconfirmed: %d", m.Queued, m.Failed, m.Unconfirmed)

	section("PROCESS")
	row("Memory: %s   Goroutines: %d   Database file: %s", size(float64(m.Memory)), m.Goroutines, size(float64(m.DatabaseSize)))

	var inbound, relayed, gramium int
	for _, p := range m.Peers {
		if p.Inbound {
			inbound++
		}
		if p.Relayed {
			relayed++
		}
		if p.Gramium {
			gramium++
		}
	}
	section(fmt.Sprintf("PEERS: %d (%d in, %d out, %d relayed, %d Gramium)",
		len(m.Peers), inbound, len(m.Peers)-inbound, relayed, gramium))
	for i, p := range m.Peers {
		if i == maxPeerRows {
			row("… and %d more", len(m.Peers)-maxPeerRows)
			break
		}
		tags := []string{"out"}
		if p.Inbound {
			tags[0] = "in"
		}
		for _, t := range []struct {
			on   bool
			name string
		}{{p.Relayed, "relay"}, {p.Gramium, "gramium"}, {p.DHT, "dht"}} {
			if t.on {
				tags = append(tags, t.name)
			}
		}
		title := p.ID
		if p.Name != "" {
			title = clean(p.Name) + " " + p.ID
		}
		row("%s [%s]", title, strings.Join(tags, ", "))
		latency := "-"
		if p.Latency > 0 {
			latency = p.Latency.Round(time.Millisecond).String()
		}
		row("    %s", clean(p.Addr))
		row("    %s · ping %s · %s · %d streams", clean(p.Agent), latency, p.Since.Round(time.Second), p.Streams)
		row("    ↓ %s (%s) ↑ %s (%s)", rate(p.RateIn), size(float64(p.TotalIn)), rate(p.RateOut), size(float64(p.TotalOut)))
	}
	return out
}

// discoveryCommand handles /lan and /pex.
func (c *cli) discoveryCommand(cmd string, args []string) error {
	node := c.node
	feature := strings.TrimPrefix(cmd, "/")
	switch {
	case len(args) == 0:
		c.println("[INFO]", feature+":", yes(node.Enabled(feature)))
	case len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		if err := node.SetDiscovery(feature, args[0] == "on"); err != nil {
			return err
		}
		c.println("[OK]", feature+":", args[0])
		if node.Proxy() != "" {
			c.println("[INFO] Behind a proxy local discovery and PeX stay off")
		}
	default:
		return usage(cmd + " [on|off]")
	}
	return nil
}

// Diagnose runs the connection checks on the current state.
func (c *cli) Diagnose() []diag.Finding {
	m := c.node.Metrics()
	s := m.Status
	snap := diag.Snapshot{
		Proxied: m.Proxied, Anonymity: s.Mode == core.ModeAnonymity, Reachability: m.Reachability,
		BootstrapOK: s.BootstrapOK, BootstrapFailed: s.BootstrapFailed, RoutingTable: s.RoutingTable,
		Peers: len(m.Peers), Listen: len(m.Listen), Mailboxes: len(c.node.Mailboxes()),
		MailboxServing: c.node.MailServe(), Queued: m.Queued, Failed: m.Failed, LANPeers: m.LANPeers, PublicDHT: s.PublicDHT,
	}
	for _, p := range m.Peers {
		if p.Relayed {
			snap.RelayedPeers++
		}
	}
	return diag.Check(snap)
}

// LockAfter and Unlock make the screen lock work (tui.Locker).
func (c *cli) LockAfter() time.Duration { return c.node.LockAfter() }

func (c *cli) Unlock(con tui.Console) error {
	method, err := c.auth.LoadAuthMeta()
	if err != nil {
		return err
	}
	password, _, err := c.credentials(method)
	if err != nil {
		return err
	}
	err = c.auth.VerifyPassword(password)
	if c.auth.Wiped() { // the kill password: leave, as if the password were wrong
		if app := c.app.Load(); app != nil {
			app.Close()
		}
	}
	return err
}

// Profile implements the optional tui profile source: everything worth copying.
func (c *cli) Profile() []tui.Field {
	s := c.node.GetStatus()
	var out []tui.Field
	add := func(label, value string) {
		if value = clean(value); value != "" {
			out = append(out, tui.Field{Label: label, Value: value})
		}
	}
	plain, packed, err := core.IDForms(s.PeerID)
	if err != nil {
		plain, packed = s.PeerID, ""
	}
	add("Peer ID (full, 52 characters)", plain)
	add("Peer ID (short, 40 characters, same key)", packed)
	for _, a := range c.node.Addrs() {
		add("Address", a)
	}
	add("Version", version)
	add("Mode", s.Mode)
	add("Data directory", filepath.Dir(c.node.Cfg.DBPath))
	for _, m := range c.node.Mailboxes() {
		name := m.Name
		if name == "" {
			name = m.PeerID
		}
		add("Mailbox", name)
	}
	add("Contacts", fmt.Sprint(s.ContactsCount))
	return out
}
