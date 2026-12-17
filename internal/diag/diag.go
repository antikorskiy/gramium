// Package diag turns a snapshot of the node's state into plain findings and advice.
package diag

import "fmt"

// Snapshot is what the checks look at.
type Snapshot struct {
	Proxied         bool
	Anonymity       bool
	Reachability    string // Public, Private or Unknown
	BootstrapOK     int
	BootstrapFailed int
	RoutingTable    int
	Peers           int
	RelayedPeers    int
	Listen          int
	Mailboxes       int
	MailboxServing  bool
	Queued          int
	Failed          int
	LANPeers        int
	PublicDHT       bool
}

// Level ranks a finding.
type Level string

const (
	OK   Level = "OK"
	Info Level = "INFO"
	Warn Level = "WARN"
	Bad  Level = "FAIL"
)

// Finding is one result.
type Finding struct {
	Level Level
	Text  string
}

// Check runs every check in a fixed order.
func Check(s Snapshot) []Finding {
	var out []Finding
	add := func(l Level, f string, a ...any) { out = append(out, Finding{l, fmt.Sprintf(f, a...)}) }

	switch {
	case s.Peers == 0 && s.BootstrapOK == 0:
		add(Bad, "No peers and no bootstrap node answers. Check the internet connection, the firewall and the proxy.")
	case s.Peers == 0:
		add(Warn, "Bootstrap nodes answer but no peer is connected yet; wait a minute.")
	default:
		add(OK, "%d peers connected.", s.Peers)
	}

	total := s.BootstrapOK + s.BootstrapFailed
	switch {
	case !s.PublicDHT && total == 0:
		add(Info, "Private network: it has no bootstrap nodes of its own unless you add some (/bootstrap).")
	case total > 0 && s.BootstrapOK == 0:
		add(Bad, "All %d bootstrap nodes are unreachable. Add others with /bootstrap or reach peers by address.", total)
	case total > 0 && s.BootstrapOK == 1 && total > 1:
		add(Warn, "Only one of %d bootstrap nodes is reachable; discovery depends on it. Add more with /bootstrap.", total)
	case total > 0:
		add(OK, "%d of %d bootstrap nodes reachable.", s.BootstrapOK, total)
	}

	switch s.Reachability {
	case "Public":
		add(OK, "Reachable from outside: you can serve as a relay and mailbox.")
	case "Private":
		add(Info, "Not reachable from outside (NAT or firewall). Contacts reach you through relays or by hole punching; that is normal.")
	default:
		add(Info, "Reachability is not known yet.")
	}

	if s.Listen == 0 && !s.Proxied {
		add(Warn, "No listening address. Others cannot connect to you directly.")
	}
	if s.Peers > 0 && s.RelayedPeers*2 > s.Peers {
		add(Warn, "%d of %d connections go through relays: slower and dependent on those relays.", s.RelayedPeers, s.Peers)
	}
	if !s.Proxied && s.RoutingTable == 0 && s.Peers > 0 {
		add(Warn, "The DHT routing table is empty, so searching for contacts by ID will fail.")
	}
	if s.Proxied {
		add(Info, "Behind a proxy: the DHT works as a client only and LAN discovery is off.")
	}
	if s.Mailboxes == 0 {
		add(Info, "You have no mailbox: messages to you wait in the sender's queue until you are online (7 days).")
	} else {
		add(OK, "%d mailbox(es) configured.", s.Mailboxes)
	}
	if s.Failed > 0 {
		add(Warn, "%d messages failed to deliver (expired after 7 days).", s.Failed)
	}
	if s.Queued > 20 {
		add(Warn, "%d messages are waiting for their contacts to come online.", s.Queued)
	}
	return out
}
