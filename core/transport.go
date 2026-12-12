package core

import (
	"context"
	"errors"
	"net"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/transport"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"

	"gramium/internal/safe"
)

// proxyTransport is an outbound-only libp2p TCP transport that always dials through a proxy.
// The stock TCP transport ignores HTTP_PROXY and ALL_PROXY.
type proxyTransport struct {
	dial     safe.DialFunc
	upgrader transport.Upgrader
	rcmgr    network.ResourceManager
}

var _ transport.Transport = (*proxyTransport)(nil)

func proxyTransportConstructor(dial safe.DialFunc) func(transport.Upgrader, network.ResourceManager) (*proxyTransport, error) {
	return func(u transport.Upgrader, rcmgr network.ResourceManager) (*proxyTransport, error) {
		if rcmgr == nil {
			rcmgr = &network.NullResourceManager{}
		}
		return &proxyTransport{dial: dial, upgrader: u, rcmgr: rcmgr}, nil
	}
}

type proxyConn struct {
	net.Conn
	local, remote ma.Multiaddr
}

func (c *proxyConn) LocalMultiaddr() ma.Multiaddr  { return c.local }
func (c *proxyConn) RemoteMultiaddr() ma.Multiaddr { return c.remote }

func (t *proxyTransport) Dial(ctx context.Context, raddr ma.Multiaddr, p peer.ID) (transport.CapableConn, error) {
	netw, addr, err := manet.DialArgs(raddr)
	if err != nil {
		return nil, err
	}
	scope, err := t.rcmgr.OpenConnection(network.DirOutbound, true, raddr)
	if err != nil {
		return nil, err
	}
	if err := scope.SetPeer(p); err != nil {
		scope.Done()
		return nil, err
	}
	conn, err := t.dial(ctx, netw, addr)
	if err != nil {
		scope.Done()
		return nil, err
	}
	local, err := manet.FromNetAddr(conn.LocalAddr())
	if err != nil {
		conn.Close()
		scope.Done()
		return nil, err
	}
	upgraded, err := t.upgrader.Upgrade(ctx, t, &proxyConn{Conn: conn, local: local, remote: raddr}, network.DirOutbound, p, scope)
	if err != nil {
		conn.Close()
		scope.Done()
		return nil, err
	}
	return upgraded, nil
}

// CanDial accepts plain IP/TCP only; relayed addresses belong to the relay transport.
func (t *proxyTransport) CanDial(addr ma.Multiaddr) bool {
	ps := addr.Protocols()
	return len(ps) == 2 && (ps[0].Code == ma.P_IP4 || ps[0].Code == ma.P_IP6) && ps[1].Code == ma.P_TCP
}

func (t *proxyTransport) Listen(ma.Multiaddr) (transport.Listener, error) {
	return nil, errors.New("listening is disabled when a proxy is used")
}

func (t *proxyTransport) Protocols() []int { return []int{ma.P_TCP} }
func (t *proxyTransport) Proxy() bool      { return false }
