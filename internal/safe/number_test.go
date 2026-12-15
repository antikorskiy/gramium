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
