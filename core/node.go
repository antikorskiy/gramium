// IMPORTANT NOTE: TOX SUPPPORT IS DISABLED, BUT DO NOT REMOVE THE COMMENTED CODE FRAGMENTS!!!
package core

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/metrics"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/net/connmgr"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"

	"gramium/internal/grouplog"
	"gramium/internal/safe"
	"gramium/internal/tunnel"
)

const (
	ModeSpeed     = "speed"
	ModeAnonymity = "anonymity"

	MaxConnections = 100
)

type StatusInfo struct {
	PeerID          string
	Mode            string
	BootstrapTotal  int
	BootstrapOK     int
	BootstrapFailed int
	ConnectedAddrs  []string
	FailedAddrs     []string
	ContactsCount   int
	DHTStarted      bool
	ConnectedPeers  int
	PublicDHT       bool
	RoutingTable    int // peers the DHT can actually use for lookups
}

type PeerMeta struct {
	Username      string   `json:"username"`
	DisplayName   string   `json:"display_name,omitempty"`
	Bio           string   `json:"bio,omitempty"`
	AvatarHash    string   `json:"avatar_hash,omitempty"`
	ClientName    string   `json:"client_name"`
	ClientVersion string   `json:"client_version"`
	ClientOS      string   `json:"client_os,omitempty"`
	Status        string   `json:"status"`
	Features      []string `json:"features,omitempty"`
	Headers       []Header `json:"headers,omitempty"`
	SealKey       string   `json:"seal_key,omitempty"` // for messages left in a mailbox
	Mailboxes     []string `json:"mailboxes,omitempty"`
	Relays        []string `json:"relays,omitempty"` // relays that carry our address, for contacts to fall back on
}

type EventKind int

const (
	EventMessage   EventKind = iota // incoming message
	EventDelivered                  // a queued message was delivered
	EventFailed                     // a queued message expired
	EventWarning                    // Text describes the problem
	EventNotice                     // Text is the outcome of a background task
)

// Event is how the core reports to a user interface. It may arrive on any goroutine.
type Event struct {
	Kind    EventKind
	Text    string
	Contact Contact
	Message Message
}

type Config struct {
	Mode     string
	DBPath   string
	ProxyURL string
	Port     int    // fixed listening port; 0 picks a random one
	Version  string // build version told to contacts; empty keeps the stored one
	OnEvent  func(Event)
	Auth     *AuthManager // optional; reuse one that already holds the lock
	// ReadOnly runs a viewing session: nothing is sent, received or saved, and nothing can be changed.
	ReadOnly bool
}

// ErrReadOnly is returned by every operation that would send or change data in a read-only session.
var ErrReadOnly = errors.New("read-only session: nothing can be sent or changed (restart without -readonly)")

func (n *Node) readOnly() bool { return n.Cfg != nil && n.Cfg.ReadOnly }

// ReadOnly reports whether this is a read-only session.
func (n *Node) ReadOnly() bool { return n.readOnly() }

type Node struct {
	ctx    context.Context
	cancel context.CancelFunc
	Cfg    *Config
	DB     *sql.DB
	PeerID peer.ID

	PrivKey     crypto.PrivKey
	PubKey      crypto.PubKey
	AuthManager *AuthManager

	netMu    sync.RWMutex // guards host, dht, proxyURL and Cfg.Mode
	host     host.Host
	dht      *dht.IpfsDHT
	proxyURL string
	private  bool       // no public bootstrap nodes, separate DHT
	switchMu sync.Mutex // one network restart at a time

	states    sync.Map // host.Host -> *netState
	stats     discoveryStats
	bandwidth *metrics.BandwidthCounter
	started   time.Time

	metaMu sync.RWMutex
	mailMu sync.Mutex // guards the sealing key ring
	myMeta PeerMeta

	bootstrapMutex  sync.Mutex
	bootstrapStatus map[string]bool
	//TOX DISABLED!!!
	//
	//ToxNode      *ToxNode
	//ToxCancel    context.CancelFunc
	//
	//TOX DISABLED!!!

	stateMu  sync.Mutex
	stopped  bool
	wg       sync.WaitGroup
	stopOnce sync.Once
	stopErr  error

	sendLocks  sync.Map
	receiveMu  sync.Mutex
	streamMu   sync.Mutex
	streams    map[peer.ID]int
	peerLimit  safe.RateLimiter
	mailLimit  safe.RateLimiter
	groupLimit safe.RateLimiter

	groupMu    sync.Mutex
	joinKeys   sync.Map                 // gid -> crypto.PrivKey: pseudonym offered while joining
	groups     map[string]*grouplog.Log // loaded on first use
	groupWake  chan struct{}
	totalLimit safe.RateLimiter
}

// NewNode opens the database and starts networking. Call Stop to save and close.
func NewNode(cfg *Config, password string) (_ *Node, err error) {
	am := cfg.Auth
	if am == nil {
		am = NewAuthManager(cfg.DBPath)
	}
	am.ReadOnly = cfg.ReadOnly
	db, meta, err := am.OpenDatabase(password)
	if err != nil {
		return nil, fmt.Errorf("authentication error: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &Node{
		ctx:             ctx,
		cancel:          cancel,
		Cfg:             cfg,
		DB:              db,
		AuthManager:     am,
		myMeta:          *meta,
		bootstrapStatus: make(map[string]bool),
		streams:         make(map[peer.ID]int),
		bandwidth:       metrics.NewBandwidthCounter(),
		started:         time.Now(),
		stats: discoveryStats{
			lanPeers: make(map[peer.ID]time.Time),
			pexLimit: safe.RateLimiter{Max: 2, Window: time.Minute},
		},
		mailLimit:  safe.RateLimiter{Max: 60, Window: time.Minute},
		groupLimit: safe.RateLimiter{Max: 120, Window: time.Minute},
		groupWake:  make(chan struct{}, 1),
		peerLimit:  safe.RateLimiter{Max: MaxMessagesPerPeer, Window: 10 * time.Second},
		totalLimit: safe.RateLimiter{Max: maxMessagesTotal, Window: 10 * time.Second},
	}
	if cfg.Version != "" {
		n.myMeta.ClientVersion = cfg.Version
	}
	defer func() {
		if err != nil {
			cancel()
			am.CloseDatabase()
		}
	}()

	// Config.ProxyURL overrides the saved proxy for this run. Both are known before any connection.
	if n.proxyURL = cfg.ProxyURL; n.proxyURL == "" {
		err = db.QueryRow("SELECT value FROM settings WHERE key = 'proxy'").Scan(&n.proxyURL)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if err = checkMode(cfg.Mode, n.proxyURL); err != nil {
		return nil, err
	}
	var public string
	err = db.QueryRow("SELECT value FROM settings WHERE key = 'public_bootstrap'").Scan(&public)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	n.private = public == "off"
	dial, err := proxyDial(n.proxyURL)
	if err != nil {
		return nil, err
	}
	if err = n.loadHeaders(); err != nil {
		return nil, err
	}
	if err = n.loadOrGenerateKeys(); err != nil {
		return nil, err
	}
	if err = n.loadMail(); err != nil {
		return nil, err
	}
	h, kad, err := n.startNetwork(cfg.Mode, dial, n.private)
	if err != nil {
		return nil, err
	}
	n.host, n.dht = h, kad

	//TOX DISABLED!!!
	//
	//toxCtx, toxCancel := context.WithCancel(ctx)
	//toxNode, err := NewToxNode(toxCtx, n.DB, n.AuthManager, n.Cfg)
	//if err != nil {
	//    fmt.Println("[WARNING] Tox not started:", err)
	//    n.ToxCancel = toxCancel
	//} else {
	//    n.ToxNode = toxNode
	//    n.ToxCancel = toxCancel
	//}
	//
	//TOX DISABLED!!!
	return n, nil
}

func checkMode(mode, proxyURL string) error {
	switch mode {
	case ModeSpeed:
		return nil
	case ModeAnonymity:
		if proxyURL == "" {
			return errors.New("anonymity mode requires a proxy, for example Tor: socks5://127.0.0.1:9050")
		}
		return nil
	}
	return fmt.Errorf("unknown mode %q", mode)
}

// Start runs the background work. Set up the event handler in Config beforehand.
func (n *Node) Start() error {
	if err := n.VerifyIntegrity(); err != nil {
		n.emit(Event{Kind: EventWarning, Text: "integrity check failed: " + err.Error()})
	}
	if !n.begin() {
		return errors.New("node is stopped")
	}
	if n.readOnly() {
		n.wg.Done() // nothing runs in a read-only session: no retries, no sync, no expiry
		return nil
	}
	go n.outboxLoop()
	if n.begin() {
		go func() {
			defer n.wg.Done()
			// Identity move records go out soon after a restart that completed a rotation.
			select {
			case <-time.After(5 * time.Second):
				n.flushMoves()
			case <-n.ctx.Done():
			}
		}()
	}
	if n.begin() {
		go n.expiryLoop()
	}
	if n.begin() {
		go n.mailLoop()
	}
	if n.begin() {
		go n.groupLoop()
	}
	return nil
}

// Stop saves the database. It is safe to call more than once.
func (n *Node) Stop() error {
	n.stopOnce.Do(func() {
		n.stateMu.Lock()
		n.stopped = true
		n.stateMu.Unlock()
		n.cancel()

		//TOX DISABLED!!!
		//
		//if n.ToxNode != nil {
		//    n.ToxNode.Stop()
		//}
		//if n.ToxCancel != nil {
		//   n.ToxCancel()
		//}
		//
		//TOX DISABLED!!!

		h, kad, _ := n.network()
		n.closeNetwork(h, kad)
		n.wg.Wait()
		n.stopErr = n.AuthManager.CloseDatabase()
	})
	return n.stopErr
}

// begin registers a unit of background work unless the node is stopping.
func (n *Node) begin() bool {
	n.stateMu.Lock()
	defer n.stateMu.Unlock()
	if n.stopped {
		return false
	}
	n.wg.Add(1)
	return true
}

func (n *Node) emit(e Event) {
	if n.Cfg.OnEvent != nil {
		n.Cfg.OnEvent(e)
	}
}

func (n *Node) save() error {
	return n.AuthManager.Save()
}

func (n *Node) network() (host.Host, *dht.IpfsDHT, string) {
	n.netMu.RLock()
	defer n.netMu.RUnlock()
	return n.host, n.dht, n.Cfg.Mode
}

func (n *Node) Mode() string {
	_, _, mode := n.network()
	return mode
}

func (n *Node) loadOrGenerateKeys() error {
	data, err := n.AuthManager.GetPrivKey()
	if err != nil {
		return fmt.Errorf("failed to read private key: %w", err)
	}
	if data != nil {
		data = n.adoptNextKey(data) // a rotation prepared with /rotate takes effect now
		if n.PrivKey, err = crypto.UnmarshalPrivateKey(data); err != nil {
			return fmt.Errorf("failed to parse private key: %w", err)
		}
	} else {
		if n.PrivKey, _, err = crypto.GenerateEd25519Key(rand.Reader); err != nil {
			return err
		}
		if data, err = crypto.MarshalPrivateKey(n.PrivKey); err != nil {
			return err
		}
		if err := n.AuthManager.SetPrivKey(data); err != nil {
			return fmt.Errorf("failed to save private key: %w", err)
		}
	}
	n.PubKey = n.PrivKey.GetPublic()
	n.PeerID, err = peer.IDFromPublicKey(n.PubKey)
	return err
}

// startNetwork builds a host and DHT. With a proxy it never listens or dials directly.
func (n *Node) startNetwork(mode string, dial safe.DialFunc, private bool) (host.Host, *dht.IpfsDHT, error) {
	cm, err := connmgr.NewConnManager(MaxConnections/2, MaxConnections, connmgr.WithGracePeriod(time.Minute))
	if err != nil {
		return nil, nil, err
	}
	opts := []libp2p.Option{
		libp2p.Identity(n.PrivKey),
		libp2p.Security(noise.ID, noise.New),
		libp2p.ConnectionManager(cm),
		libp2p.BandwidthReporter(n.bandwidth),
	}
	var h host.Host
	ready := make(chan struct{})
	var dhtOpts []dht.Option
	if dial != nil {
		opts = append(opts,
			libp2p.Transport(proxyTransportConstructor(dial)),
			libp2p.NoListenAddrs,
			libp2p.EnableRelay(), // NoListenAddrs turns relaying off; turn it back on
		)
		// Behind a proxy the only way to be reached is through a relay.
		opts = append(opts, libp2p.ForceReachabilityPrivate(), autoRelay(&h, ready))
	} else {
		opts = append(opts,
			libp2p.Transport(tcp.NewTCPTransport),
			libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", n.Cfg.Port), fmt.Sprintf("/ip6/::/tcp/%d", n.Cfg.Port)),
			libp2p.NATPortMap(),
			// Hole punching starts over a relayed connection, so it needs AutoRelay.
			libp2p.EnableHolePunching(),
			autoRelay(&h, ready),
		)
		// Every node helps the network. libp2p starts the relay once the node is confirmed
		// publicly reachable; the NAT service lets peers find out whether they are.
		opts = append(opts, libp2p.EnableRelayService(), libp2p.EnableNATService())
	}
	dhtOpts = append(dhtOpts, dht.Mode(dhtMode(private, dial != nil)))
	if private {
		// A separate protocol name keeps this DHT apart from the public one. It is not access control.
		dhtOpts = append(dhtOpts, dht.ProtocolPrefix(protocol.ID("/gramium")))
	}

	h, err = libp2p.New(opts...)
	if err != nil {
		return nil, nil, err
	}
	close(ready)
	if n.readOnly() {
		// Peers retry later: no message, file, mailbox or group data is received.
		refuse := func(s network.Stream) { s.Reset() }
		h.SetStreamHandler(protocolID, refuse)
		h.SetStreamHandler(fileProtocol, refuse)
		h.SetStreamHandler(mailboxProtocol, refuse)
		h.SetStreamHandler(groupProtocol, refuse)
	} else {
		h.SetStreamHandler(protocolID, n.handleStream)
		h.SetStreamHandler(fileProtocol, n.handleFile)
		h.SetStreamHandler(mailboxProtocol, n.handleMailbox)
		h.SetStreamHandler(groupProtocol, n.handleGroup)
	}
	h.SetStreamHandler(extProtocol, func(s network.Stream) { s.Reset() })

	kad, err := dht.New(h, dhtOpts...)
	if err != nil {
		h.Close()
		return nil, nil, err
	}
	if err := kad.Bootstrap(n.ctx); err != nil {
		kad.Close()
		h.Close()
		return nil, nil, err
	}
	n.startDiscovery(h, dial != nil, private)
	if n.begin() {
		go func() {
			defer n.wg.Done()
			n.connectBootstrap(h, dial != nil, private)
		}()
	}
	return h, kad, nil
}

// autoRelay reserves relay slots on connected peers when the node is not directly reachable.
func autoRelay(h *host.Host, ready <-chan struct{}) libp2p.Option {
	return libp2p.EnableAutoRelayWithPeerSource(func(ctx context.Context, num int) <-chan peer.AddrInfo {
		out := make(chan peer.AddrInfo, num)
		defer close(out)
		select {
		case <-ready:
		case <-ctx.Done():
			return out
		}
		for _, p := range (*h).Network().Peers() {
			if len(out) == num {
				break
			}
			out <- (*h).Peerstore().PeerInfo(p)
		}
		return out
	})
}

// connectBootstrap dials in parallel. If no configured node answers, it tries libp2p's defaults,
// unless public nodes are turned off.
func (n *Node) connectBootstrap(h host.Host, proxied, private bool) {
	configured, err := n.ListBootstrapPeers()
	if err != nil {
		n.emit(Event{Kind: EventWarning, Text: "failed to read bootstrap peers: " + err.Error()})
	}
	n.bootstrapMutex.Lock()
	n.bootstrapStatus = make(map[string]bool)
	n.bootstrapMutex.Unlock()

	var defaults []string
	publicIDs := make(map[peer.ID]bool)
	for _, a := range dht.DefaultBootstrapPeers {
		defaults = append(defaults, a.String())
		if info, err := peer.AddrInfoFromP2pAddr(a); err == nil {
			publicIDs[info.ID] = true
		}
	}
	lists := [][]string{configured, defaults}
	if private {
		// Older databases contain the public nodes in the user's own list; skip those too.
		var own []string
		for _, addr := range configured {
			if info, err := peer.AddrInfoFromString(addr); err == nil && !publicIDs[info.ID] {
				own = append(own, addr)
			}
		}
		lists = [][]string{own}
	}
	for _, list := range lists {
		var wg sync.WaitGroup
		var mu sync.Mutex
		connected := 0
		for _, addr := range list {
			// Resolving DNS locally would bypass the proxy.
			if proxied && strings.HasPrefix(addr, "/dns") {
				continue
			}
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(n.ctx, 20*time.Second)
				defer cancel()
				info, err := peer.AddrInfoFromString(addr)
				if err == nil {
					err = h.Connect(ctx, *info)
				}
				n.bootstrapMutex.Lock()
				n.bootstrapStatus[addr] = err == nil
				n.bootstrapMutex.Unlock()
				if err == nil {
					mu.Lock()
					connected++
					mu.Unlock()
				}
			}(addr)
		}
		wg.Wait()
		if connected > 0 || n.ctx.Err() != nil {
			return
		}
	}
	n.emit(Event{Kind: EventWarning, Text: "no bootstrap node is reachable; only direct addresses will work"})
}

func proxyDial(raw string) (safe.DialFunc, error) {
	if raw == "" {
		return nil, nil
	}
	return safe.ProxyDialer(raw)
}

// Proxy returns the proxy in use, which may contain a password. See RedactProxy.
func (n *Node) Proxy() string {
	n.netMu.RLock()
	defer n.netMu.RUnlock()
	return n.proxyURL
}

// RedactProxy hides the password of a proxy URL for display.
func RedactProxy(raw string) string {
	if text, ok := strings.CutPrefix(raw, safe.BridgePrefix); ok {
		return "bridge: " + tunnel.Redact(text)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "(invalid)"
	}
	return u.Redacted()
}

// restart replaces the network. The caller holds switchMu. On failure the old settings stay.
func (n *Node) restart(mode, proxyURL string, private bool) error {
	if err := checkMode(mode, proxyURL); err != nil {
		return err
	}
	dial, err := proxyDial(proxyURL)
	if err != nil {
		return err
	}
	oldHost, oldDHT, oldMode := n.network()
	oldProxy, oldPrivate := n.Proxy(), !n.PublicBootstrap()
	// A fixed port must be freed before it can be used again.
	closedFirst := n.Cfg.Port != 0
	if closedFirst {
		n.closeNetwork(oldHost, oldDHT)
	}
	h, kad, err := n.startNetwork(mode, dial, private)
	if err != nil {
		if closedFirst {
			oldDial, dialErr := proxyDial(oldProxy)
			if dialErr == nil {
				if h, kad, restoreErr := n.startNetwork(oldMode, oldDial, oldPrivate); restoreErr == nil {
					n.netMu.Lock()
					n.host, n.dht = h, kad
					n.netMu.Unlock()
				}
			}
		}
		return err
	}
	n.netMu.Lock()
	n.host, n.dht, n.Cfg.Mode, n.proxyURL, n.private = h, kad, mode, proxyURL, private
	n.netMu.Unlock()
	if closedFirst {
		return nil
	}
	return n.closeNetwork(oldHost, oldDHT)
}

// SwitchMode restarts networking in another mode.
func (n *Node) SwitchMode(mode string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.switchMu.Lock()
	defer n.switchMu.Unlock()
	if mode == n.Mode() {
		return nil
	}
	return n.restart(mode, n.Proxy(), !n.PublicBootstrap())
}

// SetProxy applies a proxy at once and saves it in the encrypted database. Empty removes it.
func (n *Node) SetProxy(raw string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.switchMu.Lock()
	defer n.switchMu.Unlock()
	if err := n.restart(n.Mode(), raw, !n.PublicBootstrap()); err != nil {
		return err
	}
	return n.setSetting("proxy", raw)
}

// PublicBootstrap reports whether the public libp2p nodes and DHT are used.
func (n *Node) PublicBootstrap() bool {
	n.netMu.RLock()
	defer n.netMu.RUnlock()
	return !n.private
}

// SetPublicBootstrap turns the public network on or off, restarting at once.
func (n *Node) SetPublicBootstrap(on bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.switchMu.Lock()
	defer n.switchMu.Unlock()
	if err := n.restart(n.Mode(), n.Proxy(), !on); err != nil {
		return err
	}
	value := "off"
	if on {
		value = "on"
	}
	return n.setSetting("public_bootstrap", value)
}

func (n *Node) setSetting(key, value string) error {
	if _, err := n.DB.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", key, value); err != nil {
		return err
	}
	return n.save()
}

// resolve gives the peerstore the addresses we know or can find for a contact.
func (n *Node) resolve(ctx context.Context, h host.Host, kad *dht.IpfsDHT, c Contact, pid peer.ID) error {
	if c.Addr != "" && !(n.Proxy() != "" && strings.HasPrefix(c.Addr, "/dns")) {
		if info, err := peer.AddrInfoFromString(c.Addr); err == nil && info.ID == pid {
			h.Peerstore().AddAddrs(pid, info.Addrs, peerstore.TempAddrTTL)
		}
	}
	if h.Network().Connectedness(pid) == network.Connected {
		return nil
	}
	lookup, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	info, err := kad.FindPeer(lookup, pid)
	if err == nil {
		h.Peerstore().AddAddrs(pid, info.Addrs, peerstore.TempAddrTTL)
	}
	return err
}

// Ping checks the two steps of reaching a contact: DHT lookup and connection.
func (n *Node) Ping(identifier string) ([]string, error) {
	c, err := n.FindContact(identifier)
	if err != nil {
		return nil, err
	}
	pid, err := peer.Decode(c.PeerID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(n.ctx, DeliveryTimeout)
	defer cancel()
	h, kad, _ := n.network()

	var report []string
	start := time.Now()
	if h.Network().Connectedness(pid) == network.Connected {
		report = append(report, "lookup: skipped, already connected")
	} else if err := n.resolve(ctx, h, kad, c, pid); err != nil {
		report = append(report, fmt.Sprintf("lookup: failed after %s: %v", time.Since(start).Round(time.Millisecond), err))
	} else {
		report = append(report, fmt.Sprintf("lookup: found in %s", time.Since(start).Round(time.Millisecond)))
	}
	start = time.Now()
	if err := h.Connect(network.WithAllowLimitedConn(ctx, "gramium"), peer.AddrInfo{ID: pid}); err != nil {
		return append(report, "connect: failed: "+err.Error()), nil
	}
	for _, conn := range h.Network().ConnsToPeer(pid) {
		report = append(report, fmt.Sprintf("connect: ok in %s via %s", time.Since(start).Round(time.Millisecond), conn.RemoteMultiaddr()))
	}
	return report, nil
}

func (n *Node) GetStatus() *StatusInfo {
	h, kad, mode := n.network()
	info := &StatusInfo{
		PeerID:         n.PeerID.String(),
		Mode:           mode,
		DHTStarted:     kad != nil,
		ConnectedPeers: len(h.Network().Peers()),
		PublicDHT:      n.PublicBootstrap(),
	}
	if kad != nil {
		info.RoutingTable = kad.RoutingTable().Size()
	}
	n.bootstrapMutex.Lock()
	for addr, ok := range n.bootstrapStatus {
		if ok {
			info.ConnectedAddrs = append(info.ConnectedAddrs, addr)
		} else {
			info.FailedAddrs = append(info.FailedAddrs, addr)
		}
	}
	n.bootstrapMutex.Unlock()
	sort.Strings(info.ConnectedAddrs)
	sort.Strings(info.FailedAddrs)
	info.BootstrapOK, info.BootstrapFailed = len(info.ConnectedAddrs), len(info.FailedAddrs)
	info.BootstrapTotal = info.BootstrapOK + info.BootstrapFailed
	n.DB.QueryRow("SELECT COUNT(*) FROM contacts WHERE local_name IS NOT NULL AND peer_id IS NOT ?", n.PeerID.String()).Scan(&info.ContactsCount)
	return info
}

// Addrs lists full multiaddresses that another node can /add directly.
func (n *Node) Addrs() []string {
	h, _, _ := n.network()
	var out []string
	for _, a := range h.Addrs() {
		out = append(out, a.String()+"/p2p/"+n.PeerID.String())
	}
	return out
}

func (n *Node) ListBootstrapPeers() ([]string, error) {
	rows, err := n.DB.Query("SELECT address FROM bootstrap_peers ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var peers []string
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return nil, err
		}
		peers = append(peers, addr)
	}
	return peers, rows.Err()
}

func (n *Node) AddBootstrapPeer(addr string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	if _, err := peer.AddrInfoFromString(addr); err != nil {
		return fmt.Errorf("invalid multiaddress: %w", err)
	}
	if _, err := n.DB.Exec("INSERT OR IGNORE INTO bootstrap_peers (address, added_at) VALUES (?, ?)", addr, time.Now().Unix()); err != nil {
		return err
	}
	return n.save()
}

func (n *Node) RemoveBootstrapPeer(addr string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	res, err := n.DB.Exec("DELETE FROM bootstrap_peers WHERE address = ?", addr)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return errors.New("no such bootstrap peer")
	}
	return n.save()
}

func (n *Node) myMetaCopy() PeerMeta {
	n.metaMu.RLock()
	meta := n.myMeta
	n.metaMu.RUnlock()
	if n.MinimalMeta() {
		meta.ClientName, meta.ClientVersion, meta.ClientOS = "gramium", "", ""
	} else {
		meta.Relays = n.ownRelays()
	}
	return meta
}

func (n *Node) GetMyMeta() *PeerMeta {
	meta := n.myMetaCopy()
	return &meta
}

// SetProfile changes one profile field and saves it.
func (n *Node) SetProfile(key, value string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	limits := map[string]int{"username": 64, "display_name": 64, "bio": 500, "status": 64}
	limit, ok := limits[key]
	if !ok {
		return errors.New("allowed keys: username, display_name, bio, status")
	}
	if len(value) > limit || safe.Text(value, limit) != value {
		return fmt.Errorf("%s must be printable and at most %d bytes", key, limit)
	}
	n.metaMu.Lock()
	defer n.metaMu.Unlock()
	meta := n.myMeta
	switch key {
	case "username":
		meta.Username = value
	case "display_name":
		meta.DisplayName = value
	case "bio":
		meta.Bio = value
	case "status":
		meta.Status = value
	}
	features, _ := json.Marshal(meta.Features)
	if _, err := n.DB.Exec(`UPDATE auth SET username = ?, display_name = ?, bio = ?, avatar_hash = ?, status = ?, features = ?`,
		meta.Username, meta.DisplayName, meta.Bio, meta.AvatarHash, meta.Status, string(features)); err != nil {
		return err
	}
	n.myMeta = meta
	return n.save()
}

func (n *Node) GetPeerID() string {
	return n.PeerID.String()
}

func (n *Node) GetIDs() map[string]string {
	ids := make(map[string]string)
	ids["gramium"] = "gramium:" + n.PeerID.String()
	//TOX DISABLED!!!
	//
	//if n.ToxNode != nil {
	//    ids["tox"] = n.ToxNode.GetToxID()
	//}
	//
	//TOX DISABLED!!!
	return ids
}

// DecryptedExportPath is where ExportDecryptedDB writes.
func (n *Node) DecryptedExportPath() string {
	return filepath.Join(filepath.Dir(n.Cfg.DBPath), "decrypted", "gramium.db")
}

// ExportDecryptedDB writes an unencrypted copy of everything, including the private key.
func (n *Node) ExportDecryptedDB(password string) error {
	path := n.DecryptedExportPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return n.AuthManager.ExportDecryptedDatabase(password, path)
}
