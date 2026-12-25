package tunnel

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Server is a bridge. It forwards TCP for clients that know its key.
type Server struct {
	Key *ecdh.PrivateKey
	// AllowPrivate lets clients reach loopback and private addresses. Off by default:
	// otherwise the bridge is a door into the network it sits in.
	AllowPrivate bool
	Profile      Profile
	// Dial connects onward. Default: plain TCP with a timeout.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Resolve looks up host names. Default: the system resolver.
	Resolve func(ctx context.Context, host string) ([]net.IP, error)
	// ProbeWait is how long a client that fails the handshake is kept busy before the
	// connection is dropped, so that failing looks like a server that never answers.
	ProbeWait time.Duration
	// HelloTimeout is how long a new connection may take to send its first bytes. Default 15 s.
	HelloTimeout time.Duration
	// Decoy answers every web request that is not a tunnel (ws only). Default: a plain page.
	Decoy http.Handler

	replay replayCache
	once   sync.Once
}

func (s *Server) init() {
	s.once.Do(func() {
		if s.Profile == (Profile{}) {
			s.Profile = DefaultProfile
		}
		if s.Dial == nil {
			s.Dial = (&net.Dialer{Timeout: 20 * time.Second}).DialContext
		}
		if s.Resolve == nil {
			s.Resolve = func(ctx context.Context, host string) ([]net.IP, error) {
				addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				var out []net.IP
				for _, a := range addrs {
					out = append(out, a.IP)
				}
				return out, err
			}
		}
		if s.HelloTimeout == 0 {
			s.HelloTimeout = 15 * time.Second
		}
		if s.ProbeWait == 0 {
			s.ProbeWait = time.Duration(8+randInt(12)) * time.Second
		}
	})
}

// Line returns the bridge line clients need.
func (s *Server) Line(transport, addr, path, sni string, pin []byte) string {
	return Hop{Transport: transport, Addr: addr, Path: path, SNI: sni, Pin: pin, Key: s.Key.PublicKey()}.Line()
}

// ServeObfs accepts raw connections until l is closed.
func (s *Server) ServeObfs(l net.Listener) error {
	s.init()
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

// ServeWS accepts TLS WebSocket connections on path; anything else gets the decoy.
func (s *Server) ServeWS(l net.Listener, cert tls.Certificate, path string) error {
	s.init()
	decoy := s.Decoy
	if decoy == nil {
		decoy = DefaultDecoy()
	}
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		if !isUpgrade(r) {
			decoy.ServeHTTP(w, r)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			decoy.ServeHTTP(w, r)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		ws, err := wsAcceptConn(conn, rw.Reader, r.Header.Get("Sec-WebSocket-Key"))
		if err != nil {
			conn.Close()
			return
		}
		s.handle(ws)
	})
	if path != "/" {
		mux.Handle("/", decoy)
	}
	srv := &http.Server{
		Handler:           mux,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		ReadHeaderTimeout: 20 * time.Second,
	}
	return srv.Serve(tls.NewListener(l, srv.TLSConfig))
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	sc, err := serverHandshake(c, s.Key, &s.replay, s.Profile, s.HelloTimeout)
	if err != nil {
		// Do not reveal anything: keep reading for a while, answer nothing, then drop.
		c.SetDeadline(time.Now().Add(s.ProbeWait))
		io.Copy(io.Discard, io.LimitReader(c, int64(4096+randInt(16384))))
		return
	}
	var n [1]byte
	sc.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(sc, n[:]); err != nil || n[0] == 0 {
		return
	}
	target := make([]byte, n[0])
	if _, err := io.ReadFull(sc, target); err != nil {
		return
	}
	sc.SetDeadline(time.Time{})
	out, status := s.connect(string(target))
	sc.Write([]byte{status})
	if out == nil {
		return
	}
	defer out.Close()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(out, sc)
	go pipe(sc, out)
	<-done
	<-done
}

func blocked(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast()
}

// connect opens the target. Names are resolved here and the checked address is the one dialed,
// so the name cannot change its mind between the check and the connection.
func (s *Server) connect(target string) (net.Conn, byte) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, statusFailed
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return nil, statusFailed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if ips, err = s.Resolve(ctx, host); err != nil || len(ips) == 0 {
		return nil, statusFailed
	}
	for _, ip := range ips {
		if !s.AllowPrivate && blocked(ip) {
			return nil, statusDenied
		}
	}
	for _, ip := range ips {
		if c, err := s.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), port)); err == nil {
			return c, statusOK
		}
	}
	return nil, statusFailed
}

// DefaultDecoy is a plain page; point Decoy at ProxyDecoy for a real site.
func DefaultDecoy() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
			return
		}
		io.WriteString(w, "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head>\n<body>\n<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed and working.</p>\n</body>\n</html>\n")
	})
}

// ProxyDecoy forwards web requests to a real site, so a probe sees real content.
func ProxyDecoy(site string) (http.Handler, error) {
	u, err := url.Parse(site)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("decoy must be an http(s) URL")
	}
	p := httputil.NewSingleHostReverseProxy(u)
	orig := p.Director
	p.Director = func(r *http.Request) { orig(r); r.Host = u.Host }
	return p, nil
}

// SelfSigned makes a certificate for name and its pin for a bridge line. Prefer a real
// certificate for a real domain: then the bridge is indistinguishable from the site.
func SelfSigned(name string) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{name},
	}
	if ip := net.ParseIP(name); ip != nil {
		tpl.DNSNames, tpl.IPAddresses = nil, []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sum[:], nil
}
