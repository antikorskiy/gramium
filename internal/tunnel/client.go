package tunnel

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Dialer opens connections through a chain of bridges; the first is the entry.
// Each bridge learns only the next address, never the final destination (except the last).
type Dialer struct {
	Hops    []Hop
	Profile Profile
	// Base dials the entry bridge. Default: plain TCP.
	Base func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewDialer builds a Dialer for the chain.
func NewDialer(hops []Hop) *Dialer { return &Dialer{Hops: hops, Profile: DefaultProfile} }

// DialContext matches net.Dialer.DialContext (only TCP).
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if len(d.Hops) == 0 {
		return nil, errors.New("tunnel: no bridge")
	}
	base := d.Base
	if base == nil {
		base = (&net.Dialer{Timeout: 20 * time.Second}).DialContext
	}
	conn, err := base(ctx, "tcp", d.Hops[0].Addr)
	if err != nil {
		return nil, fmt.Errorf("bridge unreachable: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	for i, hop := range d.Hops {
		if conn, err = d.hop(conn, hop); err != nil {
			return nil, err
		}
		target := addr
		if i+1 < len(d.Hops) {
			target = d.Hops[i+1].Addr
		}
		if err = connectRequest(conn, target); err != nil {
			conn.Close()
			return nil, err
		}
	}
	if ctx.Err() != nil {
		conn.Close()
		return nil, ctx.Err()
	}
	return conn, nil
}

// hop runs the outer transport and the encrypted layer of one bridge over c.
func (d *Dialer) hop(c net.Conn, h Hop) (net.Conn, error) {
	fail := func(err error) (net.Conn, error) { c.Close(); return nil, err }
	if h.Transport == "ws" {
		host, _, _ := net.SplitHostPort(h.Addr)
		name := h.SNI
		if name == "" {
			name = host
		}
		cfg := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
		if len(h.Pin) > 0 {
			// A pinned certificate may be self-signed and need not match the name.
			cfg.InsecureSkipVerify = true
			cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				if sum := sha256.Sum256(raw[0]); string(sum[:]) != string(h.Pin) {
					return errors.New("bridge certificate does not match the pin")
				}
				return nil
			}
		}
		t := tls.Client(c, cfg)
		if err := t.Handshake(); err != nil {
			return fail(err)
		}
		w, err := wsDial(t, name, h.Path)
		if err != nil {
			return fail(err)
		}
		c = w
	}
	s, err := Client(c, h.Key, d.Profile)
	if err != nil {
		return fail(err)
	}
	return s, nil
}

// Request and reply inside the encrypted layer: len(1) target, then one status byte.
const (
	statusOK      = 0
	statusFailed  = 1
	statusDenied  = 2
	maxTargetSize = 255
)

func connectRequest(c net.Conn, target string) error {
	if len(target) == 0 || len(target) > maxTargetSize {
		return errors.New("tunnel: bad target")
	}
	if _, err := c.Write(append([]byte{byte(len(target))}, target...)); err != nil {
		return err
	}
	var st [1]byte
	if _, err := io.ReadFull(c, st[:]); err != nil {
		return fmt.Errorf("bridge closed the connection: %w", err)
	}
	switch st[0] {
	case statusOK:
		return nil
	case statusDenied:
		return errors.New("bridge refused this destination (private addresses are blocked)")
	default:
		return errors.New("bridge could not reach the next hop")
	}
}
