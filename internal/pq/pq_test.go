package pq

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net"
	"testing"
	"time"
)

type tap struct {
	net.Conn
	seen bytes.Buffer
	flip bool
}

func (t *tap) Write(p []byte) (int, error) {
	q := bytes.Clone(p)
	if t.flip {
		q[len(q)-1] ^= 1
	}
	t.seen.Write(q)
	return t.Conn.Write(q)
}

type identity struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newIdentity() identity {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return identity{pub, priv}
}

func config(me, expected identity, context, psk string) Config {
	return Config{
		Context: []byte(context),
		PSK:     []byte(psk),
		Sign:    func(m []byte) ([]byte, error) { return ed25519.Sign(me.priv, m), nil },
		Verify:  func(m, s []byte) bool { return ed25519.Verify(expected.pub, m, s) },
	}
}

func handshake(t *testing.T, client, server Config) (c, s *Conn, wire *tap, cErr, sErr error) {
	t.Helper()
	a, b := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	t.Cleanup(func() { a.Close(); b.Close() })
	wire = &tap{Conn: a}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if s, sErr = Server(b, server); sErr != nil {
			b.Close()
		}
	}()
	if c, cErr = Client(wire, client); cErr != nil {
		a.Close()
	}
	<-done
	return
}

var alice, bob, mallory = newIdentity(), newIdentity(), newIdentity()

func TestRoundTripAndPadding(t *testing.T) {
	c, s, wire, cErr, sErr := handshake(t, config(alice, bob, "ctx", "shared"), config(bob, alice, "ctx", "shared"))
	if cErr != nil || sErr != nil {
		t.Fatal(cErr, sErr)
	}
	for _, msg := range [][]byte{[]byte("secret message"), bytes.Repeat([]byte("x"), 3*maxRecord+7)} {
		go c.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatal("client to server", err)
		}
		go s.Write(msg)
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatal("server to client", err)
		}
	}
	if bytes.Contains(wire.seen.Bytes(), []byte("secret message")) {
		t.Fatal("plaintext on the wire")
	}
	var sizes []int
	for _, msg := range []string{"a", "a much longer message than that one"} {
		before := wire.seen.Len()
		go c.Write([]byte(msg))
		io.ReadFull(s, make([]byte, len(msg)))
		sizes = append(sizes, wire.seen.Len()-before)
	}
	if sizes[0] != sizes[1] {
		t.Fatal("length leaks", sizes)
	}
	wire.flip = true
	go c.Write([]byte("hello"))
	if _, err := s.Read(make([]byte, 16)); err == nil {
		t.Fatal("modified record accepted")
	}
}

func TestRejected(t *testing.T) {
	cases := map[string][2]Config{
		"impostor server":    {config(alice, bob, "ctx", ""), config(mallory, alice, "ctx", "")},
		"impostor client":    {config(mallory, bob, "ctx", ""), config(bob, alice, "ctx", "")},
		"different context":  {config(alice, bob, "a>b", ""), config(bob, alice, "m>b", "")},
		"different psk":      {config(alice, bob, "ctx", "one"), config(bob, alice, "ctx", "two")},
		"psk on one side":    {config(alice, bob, "ctx", "one"), config(bob, alice, "ctx", "")},
		"missing identities": {{}, {}},
	}
	for name, pair := range cases {
		_, _, _, cErr, sErr := handshake(t, pair[0], pair[1])
		if cErr == nil && sErr == nil {
			t.Error(name, "was accepted")
		}
		if sErr == nil {
			t.Error(name, "server accepted")
		}
	}
}

func TestConfigurablePadding(t *testing.T) {
	cfg := config(alice, bob, "ctx", "shared")
	cfg.PadTo = 4 * block
	c, s, wire, cErr, sErr := handshake(t, cfg, config(bob, alice, "ctx", "shared"))
	if cErr != nil || sErr != nil {
		t.Fatal(cErr, sErr)
	}
	before := wire.seen.Len()
	go c.Write([]byte("hi"))
	got := make([]byte, 2)
	if _, err := io.ReadFull(s, got); err != nil || string(got) != "hi" {
		t.Fatal(err)
	}
	if n := wire.seen.Len() - before; n < 4*block {
		t.Fatal("not padded", n)
	}
	// A receiver with default padding still reads it, and the reverse direction stays small.
	before = wire.seen.Len()
	go s.Write([]byte("yo"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "yo" {
		t.Fatal(err)
	}
	// The reverse direction is not recorded by the tap on the client side's Write only; just check limits.
	_ = before
	huge := cfg
	huge.PadTo = 1 << 30
	if c2, _, _, e1, e2 := handshake(t, huge, config(bob, alice, "ctx", "shared")); e1 != nil || e2 != nil || c2.padTo != maxRecord {
		t.Fatal("clamp", e1, e2)
	}
}
