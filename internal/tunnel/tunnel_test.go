package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func echoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}

func obfsBridge(t *testing.T, mod func(*Server)) (*Server, string) {
	t.Helper()
	key, _ := GenerateKey()
	s := &Server{Key: key, AllowPrivate: true, ProbeWait: 300 * time.Millisecond, HelloTimeout: 300 * time.Millisecond}
	if mod != nil {
		mod(s)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go s.ServeObfs(l)
	return s, l.Addr().String()
}

func hopFor(s *Server, addr string) Hop {
	return Hop{Transport: "obfs", Addr: addr, Key: s.Key.PublicKey()}
}

func roundTrip(t *testing.T, c net.Conn, msg []byte) {
	t.Helper()
	go c.Write(msg)
	got := make([]byte, len(msg))
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatal("echo mismatch", err)
	}
}

func TestHandshakeAndData(t *testing.T) {
	key, _ := GenerateKey()
	a, b := net.Pipe()
	var replay replayCache
	var srv *Conn
	var srvErr error
	done := make(chan struct{})
	go func() { srv, srvErr = serverHandshake(b, key, &replay, DefaultProfile, time.Minute); close(done) }()
	cli, err := Client(a, key.PublicKey(), DefaultProfile)
	<-done
	if err != nil || srvErr != nil {
		t.Fatal(err, srvErr)
	}
	big := bytes.Repeat([]byte("0123456789abcdef"), 5000) // spans several records
	go cli.Write(big)
	got := make([]byte, len(big))
	if _, err := io.ReadFull(srv, got); err != nil || !bytes.Equal(got, big) {
		t.Fatal("c2s", err)
	}
	go srv.Write([]byte("pong"))
	small := make([]byte, 4)
	if _, err := io.ReadFull(cli, small); err != nil || string(small) != "pong" {
		t.Fatal("s2c", err)
	}
}

func TestWrongKeyAndReplay(t *testing.T) {
	good, _ := GenerateKey()
	other, _ := GenerateKey()
	a, b := net.Pipe()
	var replay replayCache
	errc := make(chan error, 1)
	go func() {
		_, err := serverHandshake(b, good, &replay, DefaultProfile, time.Minute)
		errc <- err
		b.Close()
	}()
	if _, err := Client(a, other.PublicKey(), DefaultProfile); err == nil {
		t.Fatal("client accepted a wrong server")
	}
	if <-errc == nil {
		t.Fatal("server accepted a client that used the wrong key")
	}

	// Replaying a recorded hello must fail.
	var rec bytes.Buffer
	a, b = net.Pipe()
	tee := &teeConn{Conn: a, w: &rec}
	go func() { serverHandshake(b, good, &replay, DefaultProfile, time.Minute) }()
	if _, err := Client(tee, good.PublicKey(), DefaultProfile); err != nil {
		t.Fatal(err)
	}
	a2, b2 := net.Pipe()
	go func() { a2.Write(rec.Bytes()) }()
	if _, err := serverHandshake(b2, good, &replay, DefaultProfile, time.Minute); err != errReplay {
		t.Fatalf("replay accepted: %v", err)
	}
}

type teeConn struct {
	net.Conn
	w io.Writer
}

func (c *teeConn) Write(p []byte) (int, error) { c.w.Write(p); return c.Conn.Write(p) }

func TestTamperedRecord(t *testing.T) {
	key, _ := GenerateKey()
	a, b := net.Pipe()
	flip := &flipConn{Conn: a}
	var replay replayCache
	ch := make(chan *Conn, 1)
	go func() { s, _ := serverHandshake(b, key, &replay, DefaultProfile, time.Minute); ch <- s }()
	cli, err := Client(flip, key.PublicKey(), DefaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	srv := <-ch
	flip.on = true
	go cli.Write([]byte("secret"))
	buf := make([]byte, 6)
	srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := srv.Read(buf); err == nil {
		t.Fatal("a modified record was accepted")
	}
}

type flipConn struct {
	net.Conn
	on bool
}

func (c *flipConn) Write(p []byte) (int, error) {
	if c.on && len(p) > 5 {
		p = append([]byte{}, p...)
		p[len(p)-1] ^= 1
	}
	return c.Conn.Write(p)
}

// The first bytes of a connection must carry no pattern: no constant byte, and close to
// uniform bits, over many runs.
func TestHelloLooksRandom(t *testing.T) {
	key, _ := GenerateKey()
	const runs, probe = 300, 48
	ones := make([]int, probe*8)
	same := make([]map[byte]int, probe)
	for i := range same {
		same[i] = map[byte]int{}
	}
	for r := 0; r < runs; r++ {
		a, b := net.Pipe()
		var rec bytes.Buffer
		go func() { io.Copy(io.Discard, b) }()
		time.AfterFunc(5*time.Millisecond, func() { a.Close() }) // nobody answers: stop after the hello
		Client(&teeConn{Conn: a, w: &rec}, key.PublicKey(), DefaultProfile)
		first := rec.Bytes()[:probe]
		for i, v := range first {
			same[i][v]++
			for bit := 0; bit < 8; bit++ {
				if v>>bit&1 == 1 {
					ones[i*8+bit]++
				}
			}
		}
	}
	for i, m := range same {
		for v, n := range m {
			if n > runs/4 {
				t.Fatalf("byte %d is 0x%02x in %d of %d runs", i, v, n, runs)
			}
		}
	}
	mean, dev := float64(runs)/2, math.Sqrt(float64(runs))/2
	for i, n := range ones {
		if math.Abs(float64(n)-mean) > 5.5*dev {
			t.Fatalf("bit %d is biased: %d of %d", i, n, runs)
		}
	}
}

func TestTunnelOneHopAndProbe(t *testing.T) {
	echo := echoServer(t)
	srv, addr := obfsBridge(t, nil)
	c, err := NewDialer([]Hop{hopFor(srv, addr)}).DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, []byte("hello through the bridge"))
	roundTrip(t, c, bytes.Repeat([]byte("x"), 100000))

	// A probe that does not know the key learns nothing: no bytes come back, the connection ends.
	p, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	p.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := p.Read(make([]byte, 64))
	if n != 0 || err == nil {
		t.Fatalf("a probe got %d bytes", n)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the bridge kept the probe open too long")
	}
}

func TestPrivateTargetsDenied(t *testing.T) {
	srv, addr := obfsBridge(t, func(s *Server) { s.AllowPrivate = false })
	_, err := NewDialer([]Hop{hopFor(srv, addr)}).DialContext(context.Background(), "tcp", "127.0.0.1:22")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatal(err)
	}
	// A name that resolves to a private address is refused as well, and the check uses the resolved address.
	srv2, addr2 := obfsBridge(t, func(s *Server) {
		s.AllowPrivate = false
		s.Resolve = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.1.2.3")}, nil }
	})
	if _, err := NewDialer([]Hop{hopFor(srv2, addr2)}).DialContext(context.Background(), "tcp", "example.org:443"); err == nil {
		t.Fatal("rebinding to a private address was allowed")
	}
}

type dialLog struct {
	mu   sync.Mutex
	list []string
}

func (d *dialLog) add(s string) { d.mu.Lock(); d.list = append(d.list, s); d.mu.Unlock() }

func TestTwoHopChain(t *testing.T) {
	echo := echoServer(t)
	var log1, log2 dialLog
	s2, addr2 := obfsBridge(t, func(s *Server) {
		s.Dial = func(ctx context.Context, n, a string) (net.Conn, error) {
			log2.add(a)
			return (&net.Dialer{}).DialContext(ctx, n, a)
		}
	})
	s1, addr1 := obfsBridge(t, func(s *Server) {
		s.Dial = func(ctx context.Context, n, a string) (net.Conn, error) {
			log1.add(a)
			return (&net.Dialer{}).DialContext(ctx, n, a)
		}
	})
	c, err := NewDialer([]Hop{hopFor(s1, addr1), hopFor(s2, addr2)}).DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, []byte("two hops"))
	if len(log1.list) != 1 || log1.list[0] != addr2 {
		t.Fatalf("the entry bridge saw %v: it must only see the next bridge", log1.list)
	}
	if len(log2.list) != 1 || log2.list[0] != echo {
		t.Fatalf("the exit saw %v", log2.list)
	}
	// A wrong key at the second hop fails the whole dial.
	bad := hopFor(s2, addr2)
	other, _ := GenerateKey()
	bad.Key = other.PublicKey()
	if _, err := NewDialer([]Hop{hopFor(s1, addr1), bad}).DialContext(context.Background(), "tcp", echo); err == nil {
		t.Fatal("a wrong key was accepted")
	}
}

func wsBridge(t *testing.T, decoy http.Handler) (*Server, Hop) {
	t.Helper()
	key, _ := GenerateKey()
	s := &Server{Key: key, AllowPrivate: true, ProbeWait: 300 * time.Millisecond, HelloTimeout: 300 * time.Millisecond, Decoy: decoy}
	cert, pin, err := SelfSigned("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go s.ServeWS(l, cert, "/tunnel")
	return s, Hop{Transport: "ws", Addr: l.Addr().String(), Path: "/tunnel", SNI: "www.example.com", Pin: pin, Key: key.PublicKey()}
}

func TestWebSocketBridgeAndDecoy(t *testing.T) {
	echo := echoServer(t)
	_, hop := wsBridge(t, nil)
	c, err := NewDialer([]Hop{hop}).DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, []byte("inside a websocket"))
	roundTrip(t, c, bytes.Repeat([]byte("y"), 200000))

	// A browser, or a censor's probe, sees an ordinary site; a wrong pin is refused.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + hop.Addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "nginx") || resp.Header.Get("Server") != "nginx" {
		t.Fatal("no decoy page", string(body))
	}
	resp, err = client.Get("https://" + hop.Addr + "/tunnel") // right path, not a tunnel
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		t.Fatal("upgraded without a WebSocket handshake")
	}
	badPin := hop
	badPin.Pin = bytes.Repeat([]byte{1}, 32)
	if _, err := NewDialer([]Hop{badPin}).DialContext(context.Background(), "tcp", echo); err == nil {
		t.Fatal("a wrong certificate pin was accepted")
	}
}

func TestWebSocketWithoutKeyGetsNothing(t *testing.T) {
	_, hop := wsBridge(t, nil)
	raw, err := net.Dial("tcp", hop.Addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "x"})
	defer tc.Close()
	ws, err := wsDial(tc, "x", "/tunnel") // a valid upgrade, but the client does not know the key
	if err != nil {
		t.Fatal(err)
	}
	ws.Write(bytes.Repeat([]byte("A"), 80))
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := ws.Read(make([]byte, 16)); n != 0 || err == nil {
		t.Fatalf("got %d bytes", n)
	}
}

func TestMixedChainWSThenObfs(t *testing.T) {
	echo := echoServer(t)
	_, wsHop := wsBridge(t, nil)
	s2, addr2 := obfsBridge(t, nil)
	c, err := NewDialer([]Hop{wsHop, hopFor(s2, addr2)}).DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, []byte("ws entry, obfs exit"))
}

func TestLines(t *testing.T) {
	key, _ := GenerateKey()
	h := Hop{Transport: "ws", Addr: "example.org:443", Path: "/a/b", SNI: "cdn.example.net", Pin: bytes.Repeat([]byte{7}, 32), Key: key.PublicKey()}
	got, err := ParseHop(h.Line())
	if err != nil || got.Addr != h.Addr || got.Path != "/a/b" || got.SNI != h.SNI || !bytes.Equal(got.Pin, h.Pin) || !got.Key.Equal(h.Key) {
		t.Fatal(got, err)
	}
	o := Hop{Transport: "obfs", Addr: "1.2.3.4:443", Key: key.PublicKey()}
	chain, err := ParseChain(o.Line() + " " + h.Line())
	if err != nil || len(chain) != 2 {
		t.Fatal(chain, err)
	}
	if r := Redact(o.Line() + "," + h.Line()); r != "obfs://1.2.3.4:443 -> ws://example.org:443" {
		t.Fatal(r)
	}
	for _, bad := range []string{"", "obfs://1.2.3.4:443", "obfs://host?k=AAAA", "tcp://1.2.3.4:1?k=" + b64.EncodeToString(key.PublicKey().Bytes()),
		"obfs://1.2.3.4:443?k=" + b64.EncodeToString(make([]byte, 31)), "ws://h:1/p?k=" + b64.EncodeToString(key.PublicKey().Bytes()) + "&fp=zz"} {
		if _, err := ParseChain(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, err := ParseChain(strings.Repeat(o.Line()+" ", 6)); err == nil {
		t.Fatal("too many hops accepted")
	}
}

func TestWebSocketFraming(t *testing.T) {
	// Server side reads frames written by the client side, including fragmentation and pings.
	srvRaw, cliRaw := net.Pipe()
	cli := newTestWS(cliRaw, true)
	srv := newTestWS(srvRaw, false)
	go func() {
		cli.writeFrame(9, []byte("ping!")) // answered by the server's reader, not delivered
		cli.writeFrame(2, []byte("hello "))
		cli.writeFrame(2, bytes.Repeat([]byte("z"), 70000)) // 64-bit length form
	}()
	got := make([]byte, 6+70000)
	srv.SetReadDeadline(time.Now().Add(5 * time.Second))
	go func() { // the pong comes back to the client
		buf := make([]byte, 1)
		cli.Read(buf)
	}()
	if _, err := io.ReadFull(srv, got); err != nil || string(got[:6]) != "hello " || got[6+69999] != 'z' {
		t.Fatal(err)
	}
}

func newTestWS(c net.Conn, client bool) *wsConn {
	return &wsConn{Conn: c, br: bufio.NewReader(c), client: client}
}
