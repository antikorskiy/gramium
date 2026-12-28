package main

import (
	"flag"
	"fmt"
	"os"

	"gramium/core"
)

// version is set by release builds: -ldflags "-X main.version=v1.2.3".
var version = "dev"

type options struct {
	proxy    string
	dataDir  string
	mode     string
	plain    bool
	port     int
	restore  string
	readOnly bool
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "bridge" {
		os.Exit(runBridge(os.Args[2:]))
	}
	proxy := flag.String("proxy", "", "proxy for this run only (save one with /proxy): socks5://, http:// or https://host:port")
	dataDir := flag.String("data-dir", "", "data directory (default ~/.gramium)")
	anonymity := flag.Bool("anonymity", false, "relay-only mode through --proxy (for example Tor)")
	flag.Bool("cli", true, "run in CLI mode (the only mode until the GUI exists)")
	plain := flag.Bool("plain", false, "line-by-line interface instead of the full-screen one")
	port := flag.Int("port", 0, "fixed listening port, for running your own bootstrap node")
	restore := flag.String("restore", "", "create the account from an encrypted backup file (only in an empty data directory)")
	readOnly := flag.Bool("readonly", false, "view-only session: nothing is sent, received, saved or changed (for review and audit)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("gramium", version)
		return
	}

	opts := options{port: *port, plain: *plain, restore: *restore, proxy: *proxy, dataDir: *dataDir, mode: core.ModeSpeed, readOnly: *readOnly}
	if *anonymity {
		opts.mode = core.ModeAnonymity
	}
	os.Exit(RunCLI(opts))
}
