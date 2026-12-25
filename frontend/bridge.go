package main

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"gramium/internal/safe"
	"gramium/internal/tunnel"
)

// runBridge is "gramium bridge": a relay for people whose connection is censored. It needs
// no account. A bridge forwards TCP for clients that hold its key and looks like nothing
// (obfs) or like an ordinary HTTPS site (ws) to everyone else.
func runBridge(args []string) int {
	fs := flag.NewFlagSet("bridge", flag.ContinueOnError)
	listen := fs.String("listen", ":443", "address to listen on")
	public := fs.String("public", "", "address clients use, host:port (printed in the bridge line)")
	transport := fs.String("transport", "obfs", "obfs (random-looking bytes on TCP) or ws (TLS WebSocket behind an ordinary website)")
	keyFile := fs.String("key", "bridge.key", "private key file (created if missing)")
	certFile := fs.String("tls-cert", "", "ws: certificate (PEM) for your domain; without it a self-signed one is made and pinned")
	tlsKey := fs.String("tls-key", "", "ws: private key (PEM) for -tls-cert")
	name := fs.String("name", "", "ws: TLS server name clients present (default: the host of -public)")
	path := fs.String("path", "", "ws: secret path of the tunnel (default: derived from the key)")
	decoy := fs.String("decoy", "", "ws: https://site whose pages everyone else sees (default: a plain page)")
	allowPrivate := fs.Bool("allow-private", false, "let clients reach private and loopback addresses (needed to chain bridges inside one network)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	key, created, err := loadBridgeKey(*keyFile)
	if err != nil {
		fmt.Println("[ERROR]", err)
		return 1
	}
	srv := &tunnel.Server{Key: key, AllowPrivate: *allowPrivate}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Println("[ERROR]", err)
		return 1
	}
	if created {
		fmt.Println("[INFO] New bridge key written to", *keyFile, "- keep it private; anyone holding it can run this bridge")
	}
	host := *public
	if host == "" {
		host = "HOST:PORT"
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() { <-signals; l.Close() }()

	switch *transport {
	case "obfs":
		fmt.Println("[BRIDGE] Give this line to users (/bridge <line> in Gramium):")
		fmt.Println("   ", srv.Line("obfs", host, "", "", nil))
		err = srv.ServeObfs(l)
	case "ws":
		p := *path
		if p == "" {
			sum := sha256.Sum256(key.PublicKey().Bytes())
			p = "/" + base64.RawURLEncoding.EncodeToString(sum[:9])
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		sni := *name
		if sni == "" {
			sni, _, _ = net.SplitHostPort(host)
		}
		var cert tls.Certificate
		var pin []byte
		if *certFile != "" {
			if cert, err = tls.LoadX509KeyPair(*certFile, *tlsKey); err != nil {
				fmt.Println("[ERROR]", err)
				return 1
			}
		} else {
			if cert, pin, err = tunnel.SelfSigned(sni); err != nil {
				fmt.Println("[ERROR]", err)
				return 1
			}
		}
		if *decoy != "" {
			if srv.Decoy, err = tunnel.ProxyDecoy(*decoy); err != nil {
				fmt.Println("[ERROR]", err)
				return 1
			}
		}
		fmt.Println("[BRIDGE] Give this line to users (/bridge <line> in Gramium):")
		fmt.Println("   ", srv.Line("ws", host, p, sni, pin))
		if len(pin) > 0 {
			fmt.Println("[INFO] Self-signed certificate, pinned in the line. A real certificate for a real domain (-tls-cert) looks less unusual.")
		}
		err = srv.ServeWS(l, cert, p)
	default:
		fmt.Println("[ERROR] -transport must be obfs or ws")
		return 2
	}
	if err != nil && !strings.Contains(err.Error(), "closed") && err != http.ErrServerClosed {
		fmt.Println("[ERROR]", err)
		return 1
	}
	return 0
}

// loadBridgeKey reads the private key, or makes one.
func loadBridgeKey(path string) (*ecdh.PrivateKey, bool, error) {
	if data, err := os.ReadFile(path); err == nil {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, false, fmt.Errorf("%s is not a bridge key", path)
		}
		key, err := ecdh.X25519().NewPrivateKey(raw)
		return key, false, err
	} else if !os.IsNotExist(err) {
		return nil, false, err
	}
	key, err := tunnel.GenerateKey()
	if err != nil {
		return nil, false, err
	}
	text := base64.RawURLEncoding.EncodeToString(key.Bytes()) + "\n"
	return key, true, safe.WriteFile(path, []byte(text), 0600)
}
