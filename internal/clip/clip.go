// Package clip reads and writes the system clipboard through the tools each system has:
// PowerShell on Windows, pbcopy/pbpaste on macOS, wl-clipboard, xclip or xsel on Linux,
// Termux:API on Android. Nothing is linked in; if no tool exists, the calls fail.
package clip

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	timeout = 4 * time.Second
	// MaxSize limits what is read, so that a huge clipboard cannot fill memory.
	MaxSize = 64 << 10
)

// ErrUnavailable means no clipboard tool was found.
var ErrUnavailable = errors.New("no clipboard tool found (Linux: install wl-clipboard, xclip or xsel)")

type tool struct{ read, write []string }

const (
	psRead  = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $t=Get-Clipboard -Raw; if($t){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t))}"
	psWrite = "$t=[Console]::In.ReadToEnd(); Set-Clipboard -Value ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t.Trim())))"
)

func tools() []tool {
	switch runtime.GOOS {
	case "windows":
		return []tool{{
			read:  []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", psRead},
			write: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", psWrite},
		}}
	case "darwin":
		return []tool{{read: []string{"pbpaste"}, write: []string{"pbcopy"}}}
	}
	return []tool{
		{read: []string{"wl-paste", "-n"}, write: []string{"wl-copy"}},
		{read: []string{"xclip", "-selection", "clipboard", "-o"}, write: []string{"xclip", "-selection", "clipboard", "-i"}},
		{read: []string{"xsel", "-ob"}, write: []string{"xsel", "-ib"}},
		{read: []string{"termux-clipboard-get"}, write: []string{"termux-clipboard-set"}},
	}
}

func run(argv []string, stdin []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, left: 2*MaxSize + 16}
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// limitedWriter drops everything past its limit.
type limitedWriter struct {
	w    *bytes.Buffer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > l.left {
		p = p[:l.left]
	}
	l.left -= len(p)
	l.w.Write(p)
	return n, nil
}

// Read returns the clipboard text, at most MaxSize bytes, as valid UTF-8.
func Read() (string, error) {
	var last error = ErrUnavailable
	for _, t := range tools() {
		if _, err := exec.LookPath(t.read[0]); err != nil {
			continue
		}
		out, err := run(t.read, nil)
		if err != nil {
			last = err
			continue
		}
		if runtime.GOOS == "windows" {
			if out, err = base64.StdEncoding.DecodeString(strings.TrimSpace(string(out))); err != nil {
				return "", err
			}
		}
		if len(out) > MaxSize {
			out = out[:MaxSize]
		}
		return strings.ToValidUTF8(string(out), ""), nil
	}
	return "", last
}

// Write puts text on the clipboard.
func Write(text string) error {
	if !utf8.ValidString(text) || len(text) > MaxSize {
		return errors.New("text cannot be copied")
	}
	var last error = ErrUnavailable
	for _, t := range tools() {
		if _, err := exec.LookPath(t.write[0]); err != nil {
			continue
		}
		in := []byte(text)
		if runtime.GOOS == "windows" {
			in = []byte(base64.StdEncoding.EncodeToString(in))
		}
		if _, err := run(t.write, in); err != nil {
			last = err
			continue
		}
		return nil
	}
	return last
}

// Sanitize makes pasted text fit one input line: line breaks and tabs become spaces
// (a paste must not send anything), other control characters are dropped.
func Sanitize(text string) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range text {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			if !prevSpace {
				b.WriteByte(' ')
			}
			prevSpace = true
			continue
		case r < 0x20 || (r >= 0x7f && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return b.String()
}
