package safe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gramium/internal/tunnel"
)

// BridgePrefix starts a proxy setting that is a chain of Gramium bridges.
const BridgePrefix = "bridge:"

// DialFunc matches net.Dialer.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ProxyDialer returns a dialer that sends TCP through a socks5, socks5h, http or https proxy.
// Host names are passed to the proxy, so they are not resolved locally.
func ProxyDialer(raw string) (DialFunc, error) {
	// "bridge:" and bridge lines: one or more Gramium bridges instead of a SOCKS or HTTP proxy.
	if text, ok := strings.CutPrefix(raw, BridgePrefix); ok {
		hops, err := tunnel.ParseChain(text)
		if err != nil {
			return nil, err
		}
		return tunnel.NewDialer(hops).DialContext, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid proxy URL") // the parse error may echo credentials
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, errors.New("proxy URL must be scheme://host:port")
	}
	switch u.Scheme {
	case "socks5", "socks5h", "http", "https":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return nil, fmt.Errorf("proxy unreachable: %w", err)
		}
		deadline := time.Now().Add(30 * time.Second)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		conn.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })

		var out net.Conn = conn
		switch u.Scheme {
		case "socks5", "socks5h":
			err = socks5Connect(conn, u.User, addr)
		case "https":
			out = tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
			out, err = httpConnect(out, u.User, addr)
		case "http":
			out, err = httpConnect(conn, u.User, addr)
		}
		if !stop() && err == nil {
			err = ctx.Err()
		}
		if err != nil {
			conn.Close()
			return nil, err
		}
		conn.SetDeadline(time.Time{})
		return out, nil
	}, nil
}

func socks5Connect(c net.Conn, user *url.Userinfo, addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return err
	}
	method := byte(0x00)
	if user != nil {
		method = 0x02 // never fall back to no-auth: Tor uses credentials for stream isolation
	}
	if _, err := c.Write([]byte{5, 1, method}); err != nil {
		return err
	}
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return err
	}
	if rep[0] != 5 || rep[1] != method {
		return errors.New("socks5: authentication method rejected")
	}
	if user != nil {
		name := user.Username()
		pass, _ := user.Password()
		if len(name) > 255 || len(pass) > 255 {
			return errors.New("socks5: credentials too long")
		}
		msg := append([]byte{1, byte(len(name))}, name...)
		msg = append(append(msg, byte(len(pass))), pass...)
		if _, err := c.Write(msg); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			return err
		}
		if rep[1] != 0 {
			return errors.New("socks5: authentication failed")
		}
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip == nil {
		if len(host) > 255 {
			return errors.New("socks5: host name too long")
		}
		req = append(append(req, 3, byte(len(host))), host...)
	} else if v4 := ip.To4(); v4 != nil {
		req = append(append(req, 1), v4...)
	} else {
		req = append(append(req, 4), ip.To16()...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return err
	}
	if head[1] != 0 {
		return fmt.Errorf("socks5: connect failed with code %d", head[1])
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return err
		}
		skip = int(n[0])
	default:
		return errors.New("socks5: bad reply")
	}
	_, err = io.ReadFull(c, make([]byte, skip+2))
	return err
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func httpConnect(c net.Conn, user *url.Userinfo, addr string) (net.Conn, error) {
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if user != nil {
		pass, _ := user.Password()
		token := base64.StdEncoding.EncodeToString([]byte(user.Username() + ":" + pass))
		req += "Proxy-Authorization: Basic " + token + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http proxy: %s", resp.Status)
	}
	return &bufConn{Conn: c, r: r}, nil
}

// ProxyWarning reports a proxy setting that exposes its password on the network.
func ProxyWarning(raw string) string {
	if strings.HasPrefix(raw, BridgePrefix) {
		return "" // bridges are encrypted end to end
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.Scheme == "https" || u.Hostname() == "localhost" {
		return ""
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
		return ""
	}
	return "the proxy login and password cross the network unencrypted; use https:// or a local proxy"
}
