package tunnel

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// A minimal RFC 6455 WebSocket: binary messages only, which is all a tunnel needs.
// The handshake and framing are what a browser sends, so a passive observer sees an
// ordinary HTTPS WebSocket (the TLS layer is added by the caller).

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const maxFrame = 1 << 20

func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

type wsConn struct {
	net.Conn
	br     *bufio.Reader
	client bool

	wmu sync.Mutex
	rmu sync.Mutex
	// unread part of the current data frame
	left   int64
	mask   [4]byte
	masked bool
	mpos   int
}

// wsDial upgrades c to a WebSocket.
func wsDial(c net.Conn, host, path string) (net.Conn, error) {
	var k [16]byte
	rand.Read(k[:])
	key := base64.StdEncoding.EncodeToString(k[:])
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36\r\n" +
		"Accept: */*\r\nAccept-Language: en-US,en;q=0.9\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) {
		return nil, errors.New("tunnel: the bridge did not accept the WebSocket upgrade")
	}
	return &wsConn{Conn: c, br: br, client: true}, nil
}

// wsAcceptConn finishes an upgrade on a hijacked connection.
func wsAcceptConn(c net.Conn, br *bufio.Reader, key string) (net.Conn, error) {
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"
	if _, err := io.WriteString(c, resp); err != nil {
		return nil, err
	}
	return &wsConn{Conn: c, br: br}, nil
}

func isUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") &&
		r.Header.Get("Sec-WebSocket-Key") != "" && r.Header.Get("Sec-WebSocket-Version") == "13"
}

func (w *wsConn) writeFrame(op byte, p []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	head := []byte{0x80 | op, 0}
	n := len(p)
	switch {
	case n < 126:
		head[1] = byte(n)
	case n < 1<<16:
		head[1] = 126
		head = binary.BigEndian.AppendUint16(head, uint16(n))
	default:
		head[1] = 127
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	body := p
	if w.client {
		head[1] |= 0x80
		var m [4]byte
		rand.Read(m[:])
		head = append(head, m[:]...)
		body = make([]byte, n)
		for i := range p {
			body[i] = p[i] ^ m[i%4]
		}
	}
	_, err := w.Conn.Write(append(head, body...))
	return err
}

func (w *wsConn) Write(p []byte) (int, error) {
	sent := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 16384 {
			chunk = chunk[:16384]
		}
		if err := w.writeFrame(2, chunk); err != nil {
			return sent, err
		}
		sent += len(chunk)
		p = p[len(chunk):]
	}
	return sent, nil
}

// next reads frame headers until there is data to deliver.
func (w *wsConn) next() error {
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return err
		}
		op, masked, n := h[0]&0x0f, h[1]&0x80 != 0, int64(h[1]&0x7f)
		if h[0]&0x70 != 0 {
			return errors.New("tunnel: unsupported WebSocket extension")
		}
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return err
			}
			n = int64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return err
			}
			n = int64(binary.BigEndian.Uint64(b[:]))
		}
		if n < 0 || n > maxFrame {
			return errors.New("tunnel: WebSocket frame too large")
		}
		if masked == w.client { // clients must mask, servers must not
			return errors.New("tunnel: bad WebSocket masking")
		}
		var m [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, m[:]); err != nil {
				return err
			}
		}
		switch op {
		case 0, 1, 2: // continuation, text, binary: all carry tunnel bytes
			w.left, w.mask, w.masked, w.mpos = n, m, masked, 0
			if n == 0 {
				continue
			}
			return nil
		case 8:
			return io.EOF
		case 9, 10:
			payload := make([]byte, n)
			if _, err := io.ReadFull(w.br, payload); err != nil {
				return err
			}
			if op == 9 {
				if masked {
					for i := range payload {
						payload[i] ^= m[i%4]
					}
				}
				if err := w.writeFrame(10, payload); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("tunnel: unexpected WebSocket opcode %d", op)
		}
	}
}

func (w *wsConn) Read(p []byte) (int, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	if w.left == 0 {
		if err := w.next(); err != nil {
			return 0, err
		}
	}
	if int64(len(p)) > w.left {
		p = p[:w.left]
	}
	n, err := w.br.Read(p)
	if w.masked {
		for i := 0; i < n; i++ {
			p[i] ^= w.mask[(w.mpos+i)%4]
		}
	}
	w.mpos += n
	w.left -= int64(n)
	return n, err
}
