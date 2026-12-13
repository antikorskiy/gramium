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
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/net/connmgr"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"

	"gramium/internal/safe"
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
}

type EventKind int

const (
	EventMessage   EventKind = iota // incoming message
	EventDelivered                  // a queued message was delivered
	EventFailed                     // a queued message expired
	EventWarning                    // Text describes the problem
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
	OnEvent  func(Event)
	Auth     *AuthManager // optional; reuse one that already holds the lock
}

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
	switchMu sync.Mutex // one network restart at a time

	metaMu sync.RWMutex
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
	totalLimit safe.RateLimiter
}

// NewNode opens the database and starts networking. Call Stop to save and close.
func NewNode(cfg *Config, password string) (_ *Node, err error) {
	am := cfg.Auth
	if am == nil {
		am = NewAuthManager(cfg.DBPath)
	}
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
		peerLimit:       safe.RateLimiter{Max: MaxMessagesPerPeer, Window: 10 * time.Second},
		totalLimit:      safe.RateLimiter{Max: maxMessagesTotal, Window: 10 * time.Second},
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
	h, kad, err := n.startNetwork(cfg.Mode, dial)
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
	go n.outboxLoop()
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
		kad.Close()
		h.Close()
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
func (n *Node) startNetwork(mode string, dial safe.DialFunc) (host.Host, *dht.IpfsDHT, error) {
	cm, err := connmgr.NewConnManager(MaxConnections/2, MaxConnections, connmgr.WithGracePeriod(time.Minute))
	if err != nil {
		return nil, nil, err
	}
	opts := []libp2p.Option{
		libp2p.Identity(n.PrivKey),
		libp2p.Security(noise.ID, noise.New),
		libp2p.ConnectionManager(cm),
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
		opts = append(opts,
			libp2p.ForceReachabilityPrivate(),
			libp2p.EnableAutoRelayWithPeerSource(func(ctx context.Context, num int) <-chan peer.AddrInfo {
				out := make(chan peer.AddrInfo, num)
				defer close(out)
				select {
				case <-ready:
				case <-ctx.Done():
					return out
				}
				for _, p := range h.Network().Peers() {
					if len(out) == num {
						break
					}
					out <- h.Peerstore().PeerInfo(p)
				}
				return out
			}),
		)
		dhtOpts = append(dhtOpts, dht.Mode(dht.ModeClient))
	} else {
		opts = append(opts,
			libp2p.Transport(tcp.NewTCPTransport),
			libp2p.ListenAddrStrings("/ip4/0.0.0.0/tcp/0", "/ip6/::/tcp/0"),
			libp2p.NATPortMap(),
			libp2p.EnableHolePunching(),
		)
	}

	h, err = libp2p.New(opts...)
	if err != nil {
		return nil, nil, err
	}
	close(ready)
	h.SetStreamHandler(protocolID, n.handleStream)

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
	if n.begin() {
		go func() {
			defer n.wg.Done()
			n.connectBootstrap(h, dial != nil)
		}()
	}
	return h, kad, nil
}

// connectBootstrap dials in parallel. If no configured node answers, it tries libp2p's defaults.
func (n *Node) connectBootstrap(h host.Host, proxied bool) {
	configured, err := n.ListBootstrapPeers()
	if err != nil {
		n.emit(Event{Kind: EventWarning, Text: "failed to read bootstrap peers: " + err.Error()})
	}
	n.bootstrapMutex.Lock()
	n.bootstrapStatus = make(map[string]bool)
	n.bootstrapMutex.Unlock()

	var defaults []string
	for _, a := range dht.DefaultBootstrapPeers {
		defaults = append(defaults, a.String())
	}
	for _, list := range [][]string{configured, defaults} {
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
	u, err := url.Parse(raw)
	if err != nil {
		return "(invalid)"
	}
	return u.Redacted()
}

// restart replaces the network. The caller holds switchMu. On failure the old one keeps running.
func (n *Node) restart(mode, proxyURL string) error {
	if err := checkMode(mode, proxyURL); err != nil {
		return err
	}
	dial, err := proxyDial(proxyURL)
	if err != nil {
		return err
	}
	h, kad, err := n.startNetwork(mode, dial)
	if err != nil {
		return err
	}
	n.netMu.Lock()
	oldHost, oldDHT := n.host, n.dht
	n.host, n.dht, n.Cfg.Mode, n.proxyURL = h, kad, mode, proxyURL
	n.netMu.Unlock()
	oldDHT.Close()
	return oldHost.Close()
}

// SwitchMode restarts networking in another mode.
func (n *Node) SwitchMode(mode string) error {
	n.switchMu.Lock()
	defer n.switchMu.Unlock()
	if mode == n.Mode() {
		return nil
	}
	return n.restart(mode, n.Proxy())
}

// SetProxy applies a proxy at once and saves it in the encrypted database. Empty removes it.
func (n *Node) SetProxy(raw string) error {
	n.switchMu.Lock()
	defer n.switchMu.Unlock()
	if err := n.restart(n.Mode(), raw); err != nil {
		return err
	}
	if _, err := n.DB.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES ('proxy', ?)", raw); err != nil {
		return err
	}
	return n.save()
}

func (n *Node) GetStatus() *StatusInfo {
	h, kad, mode := n.network()
	info := &StatusInfo{
		PeerID:         n.PeerID.String(),
		Mode:           mode,
		DHTStarted:     kad != nil,
		ConnectedPeers: len(h.Network().Peers()),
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
	n.DB.QueryRow("SELECT COUNT(*) FROM contacts WHERE local_name IS NOT NULL").Scan(&info.ContactsCount)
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
	if _, err := peer.AddrInfoFromString(addr); err != nil {
		return fmt.Errorf("invalid multiaddress: %w", err)
	}
	if _, err := n.DB.Exec("INSERT OR IGNORE INTO bootstrap_peers (address, added_at) VALUES (?, ?)", addr, time.Now().Unix()); err != nil {
		return err
	}
	return n.save()
}

func (n *Node) RemoveBootstrapPeer(addr string) error {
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
	defer n.metaMu.RUnlock()
	return n.myMeta
}

func (n *Node) GetMyMeta() *PeerMeta {
	meta := n.myMetaCopy()
	return &meta
}

// SetProfile changes one profile field and saves it.
func (n *Node) SetProfile(key, value string) error {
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
