package qr

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSizes(t *testing.T) {
	id := "gramium:12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
	code, err := Encode(id)
	if err != nil || code.Size != 33 {
		t.Fatal(code, err)
	}
	for _, ink := range []bool{true, false} {
		lines := code.Lines(ink)
		if len(lines) != 19 {
			t.Fatal(len(lines))
		}
		for _, l := range lines {
			if utf8.RuneCountInString(l) != 37 {
				t.Fatalf("%q", l)
			}
		}
	}
	if _, err := Encode(strings.Repeat("a", 214)); err == nil {
		t.Fatal("too long accepted")
	}
}

// With QR_DUMP set, writes matrices that an external decoder can check.
func TestDump(t *testing.T) {
	dir := os.Getenv("QR_DUMP")
	if dir == "" {
		t.Skip("QR_DUMP is not set")
	}
	for n := 1; n <= 213; n++ {
		text := strings.Repeat("gramium:12D3KooW+/=?", 11)[:n]
		code, err := Encode(text)
		if err != nil {
			t.Fatal(n, err)
		}
		var b strings.Builder
		b.WriteString(text + "\n")
		for y := range code.Size {
			for x := range code.Size {
				if code.Dark(x, y) {
					b.WriteByte('1')
				} else {
					b.WriteByte('0')
				}
			}
			b.WriteByte('\n')
		}
		os.WriteFile(fmt.Sprintf("%s/%03d.txt", dir, n), []byte(b.String()), 0600)
	}
}
