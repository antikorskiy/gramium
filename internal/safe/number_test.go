package safe

import (
	"strings"
	"testing"
	"time"
)

func TestSafetyNumber(t *testing.T) {
	a := SafetyNumber("alice", "bob")
	if a != SafetyNumber("bob", "alice") || a == SafetyNumber("alice", "eve") || len(strings.Fields(a)) != 12 || len(a) != 71 {
		t.Fatal(a)
	}
}

func TestParseTTL(t *testing.T) {
	for in, want := range map[string]time.Duration{"off": 0, "30s": 30 * time.Second, "5m": 5 * time.Minute, "7d": 168 * time.Hour, "1w": 168 * time.Hour} {
		if got, err := ParseTTL(in); err != nil || got != want {
			t.Error(in, got, err)
		}
	}
	for _, bad := range []string{"", "5", "1s", "0m", "-5m", "31d", "5y", "99999999h", "m"} {
		if _, err := ParseTTL(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestFingerprint(t *testing.T) {
	a, b, m := "12D3KooWAlice", "12D3KooWBob", "12D3KooWMallory"
	if Fingerprint(a, b) != Fingerprint(b, a) {
		t.Fatal("not symmetric")
	}
	f := Fingerprint(a, b)
	if len(f) != 14 || f[4] != '-' || f[9] != '-' {
		t.Fatal(f)
	}
	// A man in the middle: Alice talks to Mallory as "Bob", Bob talks to Mallory as "Alice".
	if Fingerprint(a, m) == Fingerprint(m, b) {
		t.Fatal("swap not visible")
	}
	if Fingerprint(a, b) == Fingerprint(a, m) {
		t.Fatal("collision")
	}
}

func TestEmojiFingerprint(t *testing.T) {
	if len(emojis) != 64 {
		t.Fatal(len(emojis))
	}
	seen := map[string]bool{}
	for _, e := range emojis {
		if seen[e] || len([]rune(e)) != 1 {
			t.Fatalf("%q repeated or not one code point", e)
		}
		seen[e] = true
	}
	a, b, m := "12D3KooWAlice", "12D3KooWBob", "12D3KooWMallory"
	if EmojiFingerprint(a, b) != EmojiFingerprint(b, a) || len([]rune(EmojiFingerprint(a, b))) != 10 {
		t.Fatal(EmojiFingerprint(a, b))
	}
	if EmojiFingerprint(a, m) == EmojiFingerprint(m, b) {
		t.Fatal("swap not visible")
	}
}
