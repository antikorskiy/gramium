package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"

	"gramium/internal/discovery"
	"gramium/internal/safe"
)

const (
	pexProtocol = protocol.ID("/gramium/pex/1.0.0")
	pexInterval = 2 * time.Minute
	pexDials    = 5  // new connections per round
	pexMaxConns = 50 // PeX stops dialling above this
	maxLANPeers = 64
)

// netState is what belongs to one host and is dropped with it.
type netState struct {
	cancel       context.CancelFunc
	lsd          *discovery.LSD
	reachability atomic.Value // string
	wg           sync.WaitGroup
}

// discoveryStats are totals since start.
type discoveryStats struct {
	lanMu      sync.Mutex
	lanPeers   map[peer.ID]time.Time
	pexServed  atomic.Int64
	pexLearned atomic.Int64
	pexDialled atomic.Int64
	pexLimit   safe.RateLimiter
}

// dhtMode serves the DHT when the node is publicly reachable. Behind a proxy it only asks.
func dhtMode(private, proxied bool) dht.ModeOpt {
	switch {
	case proxied:
		return dht.ModeClient
	case private: // a small private network has no public nodes to tell it who can serve
		return dht.ModeAutoServer
	}
	return dht.ModeAuto
}

// startDiscovery starts LSD and PeX. Behind a proxy both stay off: they would dial outside it
// or reveal this node on the local network.
func (n *Node) startDiscovery(h host.Host, proxied, private bool) {
	ctx, cancel := context.WithCancel(n.ctx)
	state := &netState{cancel: cancel}
	n.states.Store(h, state)

	if sub, err := h.EventBus().Subscribe(new(event.EvtLocalReachabilityChanged)); err == nil {
		state.wg.Add(1)
		go func() {
			defer state.wg.Done()
			defer sub.Close()
			for {
				select {
				case <-ctx.Done():
					return
				case e, ok := <-sub.Out():
					if !ok {
						return
					}
					if changed, ok := e.(event.EvtLocalReachabilityChanged); ok {
						state.reachability.Store(changed.Reachability.String())
					}
				}
			}
		}()
	}
	if proxied {
		return
	}
	if n.Enabled("lan") {
		if err := n.startLAN(ctx, h, state); err != nil {
			n.emit(Event{Kind: EventWarning, Text: "local discovery is off: " + err.Error()})
		}
	}
	if n.Enabled("pex") {
		h.SetStreamHandler(pexProtocol, func(s network.Stream) { n.servePEX(h, s, private) })
		state.wg.Add(1)
		go func() {
			defer state.wg.Done()
			timer := time.NewTimer(15 * time.Second)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
				n.exchangePeers(ctx, h, private)
				timer.Reset(pexInterval)
			}
		}()
	}
}

func (n *Node) stopDiscovery(h host.Host) {
	v, ok := n.states.LoadAndDelete(h)
	if !ok {
		return
	}
	state := v.(*netState)
	state.cancel()
	if state.lsd != nil {
		state.lsd.Close()
	}
	state.wg.Wait()
}

// closeNetwork stops everything that belongs to one host.
func (n *Node) closeNetwork(h host.Host, kad *dht.IpfsDHT) error {
	n.stopDiscovery(h)
	kad.Close()
	return h.Close()
}

func (n *Node) startLAN(ctx context.Context, h host.Host, state *netState) error {
	var port uint16
	for _, a := range h.Network().ListenAddresses() {
		if parsed, ok := discovery.ParseAddress(a.String()); ok && parsed.IP.Is4() {
			port = parsed.Port
		}
	}
	if port == 0 {
		return errors.New("no IPv4 listening port")
	}
	// The callback may run before StartLSD returns.
	var lsd atomic.Pointer[discovery.LSD]
	found := func(id string, addr netip.AddrPort) {
		pid, err := peer.Decode(id)
		if err != nil || pid == h.ID() {
			return
		}
		known := h.Network().Connectedness(pid) == network.Connected
		n.stats.lanMu.Lock()
		last, seen := n.stats.lanPeers[pid]
		if !seen && len(n.stats.lanPeers) >= maxLANPeers {
			n.stats.lanMu.Unlock()
			return
		}
		n.stats.lanPeers[pid] = time.Now()
		n.stats.lanMu.Unlock()
		if seen && time.Since(last) < 10*time.Second || ctx.Err() != nil {
			return
		}
		info, err := peer.AddrInfoFromString(fmt.Sprintf("/ip4/%s/tcp/%d/p2p/%s", addr.Addr(), addr.Port(), pid))
		if err != nil {
			return
		}
		h.Peerstore().AddAddrs(pid, info.Addrs, peerstore.TempAddrTTL)
		if l := lsd.Load(); l != nil && !seen {
			go l.Reply()
		}
		if !known {
			go func() {
				dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				h.Connect(dialCtx, *info)
			}()
		}
	}
	l, err := discovery.StartLSD(h.ID().String(), port, found)
	if err != nil {
		return err
	}
	lsd.Store(l)
	state.lsd = l
	return nil
}

// servePEX sends addresses of connected Gramium peers. Contacts are never listed,
// so that a stranger cannot learn who we talk to.
func (n *Node) servePEX(h host.Host, s network.Stream, private bool) {
	defer s.Close()
	remote := s.Conn().RemotePeer()
	c, err := n.contactWhere("peer_id = ?", remote.String())
	if (err == nil && c.Blocked) || !n.stats.pexLimit.Allow(remote.String(), time.Now()) {
		s.Reset()
		return
	}
	contacts, err := n.Contacts()
	if err != nil {
		s.Reset()
		return
	}
	hidden := map[string]bool{remote.String(): true}
	for _, c := range contacts {
		hidden[c.PeerID] = true
	}
	var addrs []string
	for _, pid := range h.Network().Peers() {
		if len(addrs) == discovery.MaxPexPeers {
			break
		}
		if hidden[pid.String()] || !speaks(h, pid, pexProtocol) {
			continue
		}
		for _, a := range h.Peerstore().Addrs(pid) {
			text := strings.TrimSuffix(a.String(), "/p2p/"+pid.String())
			if parsed, ok := discovery.ParseAddress(text); ok && discovery.Shareable(parsed.IP, private) {
				addrs = append(addrs, text+"/p2p/"+pid.String())
				break
			}
		}
	}
	s.SetDeadline(time.Now().Add(10 * time.Second))
	if discovery.WritePeers(s, addrs) == nil {
		n.stats.pexServed.Add(1)
	}
}

func speaks(h host.Host, pid peer.ID, proto protocol.ID) bool {
	found, err := h.Peerstore().SupportsProtocols(pid, proto)
	return err == nil && len(found) > 0
}

// exchangePeers asks a few connected Gramium peers for more.
func (n *Node) exchangePeers(ctx context.Context, h host.Host, private bool) {
	asked, dialled := 0, 0
	for _, pid := range h.Network().Peers() { // map order: a different choice every round
		if asked == 3 || len(h.Network().Peers()) >= pexMaxConns {
			return
		}
		if !speaks(h, pid, pexProtocol) {
			continue
		}
		asked++
		streamCtx, cancel := context.WithTimeout(network.WithAllowLimitedConn(ctx, "pex"), 10*time.Second)
		s, err := h.NewStream(streamCtx, pid, pexProtocol)
		if err != nil {
			cancel()
			continue
		}
		s.SetDeadline(time.Now().Add(10 * time.Second))
		addrs, err := discovery.ReadPeers(s, private)
		s.Close()
		cancel()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			info, err := peer.AddrInfoFromString(addr)
			if err != nil || info.ID == h.ID() || h.Network().Connectedness(info.ID) == network.Connected {
				continue
			}
			n.stats.pexLearned.Add(1)
			if dialled == pexDials {
				continue
			}
			dialled++
			h.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.TempAddrTTL)
			dialCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			if h.Connect(dialCtx, *info) == nil {
				n.stats.pexDialled.Add(1)
			}
			stop()
		}
	}
}

// Enabled reports whether "lan" or "pex" discovery is on. Both are on by default.
func (n *Node) Enabled(feature string) bool {
	return n.setting(feature) != "off"
}

// SetDiscovery turns "lan" or "pex" on or off and restarts the network.
func (n *Node) SetDiscovery(feature string, on bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	if feature != "lan" && feature != "pex" {
		return errors.New("unknown discovery method")
	}
	value := "off"
	if on {
		value = "on"
	}
	return n.changeAndRestart(feature, value)
}

func (n *Node) setting(key string) string {
	var v string
	n.DB.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&v)
	return v
}

// changeAndRestart saves a network setting and applies it, restoring the old value on failure.
func (n *Node) changeAndRestart(key, value string) error {
	n.switchMu.Lock()
	defer n.switchMu.Unlock()
	old := n.setting(key)
	if err := n.setSetting(key, value); err != nil {
		return err
	}
	if err := n.restart(n.Mode(), n.Proxy(), !n.PublicBootstrap()); err != nil {
		return errors.Join(err, n.setSetting(key, old))
	}
	return nil
}
