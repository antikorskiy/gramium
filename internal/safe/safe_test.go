package safe

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteFileAndLock(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	for _, s := range []string{"one", "two"} {
		if err := WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != "two" {
		t.Fatalf("got %q %v", got, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left: %v", entries)
	}

	unlock, err := Lock(p + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(p + ".lock"); err == nil {
		t.Fatal("second lock succeeded")
	}
	unlock()
	again, err := Lock(p + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	again()
}

func TestText(t *testing.T) {
	if got := Text("a\x1b[2J‮b\nc\u009b", 100); got != "a[2Jb c" {
		t.Fatalf("got %q", got)
	}
	if got := Text("привет", 5); got != "пр" {
		t.Fatalf("got %q", got)
	}
}

func TestRateLimiter(t *testing.T) {
	r := &RateLimiter{Max: 2, Window: time.Second}
	now := time.Unix(100, 0)
	if !r.Allow("a", now) || !r.Allow("a", now) || r.Allow("a", now) {
		t.Fatal("limit not applied")
	}
	if !r.Allow("b", now) || !r.Allow("a", now.Add(time.Second)) {
		t.Fatal("limit not released")
	}
}

func TestPad(t *testing.T) {
	for _, n := range []int{0, 1, 1020, 1021, 9000} {
		in := bytes.Repeat([]byte{'x'}, n)
		out, err := Pad(in)
		if err != nil || len(out)%1024 != 0 || !bytes.Equal(Unpad(out), in) {
			t.Fatalf("n=%d len=%d err=%v", n, len(out), err)
		}
	}
	if got := Unpad([]byte("plain")); string(got) != "plain" {
		t.Fatalf("got %q", got)
	}
}

func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		handle(c)
	}()
	return l.Addr().String()
}

func echoCheck(t *testing.T, proxyURL string) {
	t.Helper()
	dial, err := ProxyDialer(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", "example.invalid:4001")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("got %q %v", buf, err)
	}
}

func TestSOCKS5(t *testing.T) {
	var seen []byte
	addr := serve(t, func(c net.Conn) {
		read := func(n int) []byte { b := make([]byte, n); io.ReadFull(c, b); return b }
		read(3)
		c.Write([]byte{5, 2})
		read(1)
		read(int(read(1)[0]))
		read(int(read(1)[0]))
		c.Write([]byte{1, 0})
		read(4)
		seen = read(int(read(1)[0]))
		read(2)
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		io.Copy(c, c)
	})
	echoCheck(t, "socks5://user:pass@"+addr)
	if string(seen) != "example.invalid" {
		t.Fatalf("host was not passed to proxy: %q", seen)
	}
}

func TestHTTPConnect(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		req, err := http.ReadRequest(r)
		if err != nil || !strings.HasPrefix(req.Host, "example.invalid") {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		io.Copy(c, r)
	})
	echoCheck(t, "http://"+addr)
}

func TestProxyURLErrors(t *testing.T) {
	for _, bad := range []string{"ftp://h:1", "socks5://h", "::"} {
		if _, err := ProxyDialer(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestProxyWarning(t *testing.T) {
	for raw, warn := range map[string]bool{
		"http://u:p@example.com:80": true, "socks5://u:p@10.0.0.1:1080": true,
		"https://u:p@example.com:443": false, "http://u:p@127.0.0.1:80": false, "socks5://example.com:1": false,
	} {
		if (ProxyWarning(raw) != "") != warn {
			t.Error(raw)
		}
	}
}
