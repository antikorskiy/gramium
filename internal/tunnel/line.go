// Package tunnel carries a TCP connection through one or more bridges. Each hop is an
// authenticated, encrypted layer whose bytes look random (no fixed header, random padding)
// and can ride directly on TCP ("obfs") or inside a TLS WebSocket that looks like an
// ordinary HTTPS site ("ws"). A bridge answers only to clients that know its key; anyone
// else sees nothing (obfs) or an ordinary web page (ws).
//
// A bridge line is   obfs://host:port?k=KEY
//
//	or   ws://host:port/path?k=KEY&sni=NAME&fp=PIN
//
// KEY is the bridge's public X25519 key (base64url). For ws, the connection uses TLS;
// PIN (base64url SHA-256 of the certificate) lets a self-signed certificate be used;
// without it the certificate must be valid for NAME (default: host). It uses only the
// standard library.
package tunnel

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Hop is one bridge.
type Hop struct {
	Transport string // "obfs" or "ws"
	Addr      string // host:port
	Path      string // ws only
	SNI       string // ws only: TLS server name; empty means the host
	Pin       []byte // ws only: SHA-256 of the certificate, or nil
	Key       *ecdh.PublicKey
}

// GenerateKey makes a new bridge key pair.
func GenerateKey() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

var b64 = base64.RawURLEncoding

// ParseHop reads one bridge line.
func ParseHop(line string) (Hop, error) {
	u, err := url.Parse(strings.TrimSpace(line))
	if err != nil || u.Host == "" {
		return Hop{}, errors.New("invalid bridge line")
	}
	h := Hop{Transport: u.Scheme, Addr: u.Host}
	if h.Transport != "obfs" && h.Transport != "ws" {
		return Hop{}, fmt.Errorf("unknown bridge transport %q (use obfs or ws)", u.Scheme)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || port == "" {
		return Hop{}, errors.New("bridge address must be host:port")
	}
	raw, err := b64.DecodeString(u.Query().Get("k"))
	if err != nil || len(raw) != 32 {
		return Hop{}, errors.New("bridge line needs k=<public key>")
	}
	if h.Key, err = ecdh.X25519().NewPublicKey(raw); err != nil {
		return Hop{}, errors.New("invalid bridge key")
	}
	if h.Transport == "ws" {
		h.Path = u.Path
		if h.Path == "" {
			h.Path = "/"
		}
		h.SNI = u.Query().Get("sni")
		if fp := u.Query().Get("fp"); fp != "" {
			if h.Pin, err = b64.DecodeString(fp); err != nil || len(h.Pin) != 32 {
				return Hop{}, errors.New("invalid fp (certificate pin)")
			}
		}
	}
	return h, nil
}

// Line formats the hop as a bridge line.
func (h Hop) Line() string {
	q := url.Values{"k": {b64.EncodeToString(h.Key.Bytes())}}
	if h.SNI != "" {
		q.Set("sni", h.SNI)
	}
	if len(h.Pin) > 0 {
		q.Set("fp", b64.EncodeToString(h.Pin))
	}
	u := url.URL{Scheme: h.Transport, Host: h.Addr, Path: h.Path, RawQuery: q.Encode()}
	return u.String()
}

// ParseChain reads bridge lines separated by spaces or commas, entry bridge first.
func ParseChain(text string) ([]Hop, error) {
	fields := strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' || r == '\t' })
	if len(fields) == 0 {
		return nil, errors.New("no bridge given")
	}
	if len(fields) > 5 {
		return nil, errors.New("at most 5 hops")
	}
	var out []Hop
	for _, f := range fields {
		h, err := ParseHop(f)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// Redact shows where a chain goes without keys, paths or pins.
func Redact(text string) string {
	hops, err := ParseChain(text)
	if err != nil {
		return "(invalid bridge)"
	}
	var parts []string
	for _, h := range hops {
		parts = append(parts, h.Transport+"://"+h.Addr)
	}
	return strings.Join(parts, " -> ")
}
