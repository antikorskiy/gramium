package keyring

import (
	"bytes"
	"testing"
	"time"
)

func TestRotatePruneKeys(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	r := New([]byte("k1"), t0)
	r.Rotate([]byte("k2"), t0.Add(3*24*time.Hour))
	r.Rotate([]byte("k3"), t0.Add(6*24*time.Hour))
	keys := r.Keys()
	if len(keys) != 3 || !bytes.Equal(keys[0], []byte("k3")) || !bytes.Equal(keys[2], []byte("k1")) {
		t.Fatalf("%q", keys)
	}
	// k1 retired at day 3, k2 at day 6. At day 11 with keep 7 days: k1 (8 days) goes.
	if n := r.Prune(t0.Add(11*24*time.Hour), 7*24*time.Hour); n != 1 {
		t.Fatal(n)
	}
	if keys = r.Keys(); len(keys) != 2 || false {
		t.Fatalf("%q", keys)
	}
	if n := r.Prune(t0.Add(30*24*time.Hour), 7*24*time.Hour); n != 1 || len(r.Keys()) != 1 {
		t.Fatal(n)
	}
	if string(r.Current) != "k3" {
		t.Fatal("current dropped")
	}
}

func TestDue(t *testing.T) {
	t0 := time.Unix(5000, 0)
	r := New([]byte("k"), t0)
	if r.Due(t0.Add(time.Hour), 24*time.Hour) || !r.Due(t0.Add(24*time.Hour), 24*time.Hour) {
		t.Fatal("due")
	}
}

func TestParseEncode(t *testing.T) {
	now := time.Unix(100, 0)
	r := New([]byte("a"), now)
	r.Rotate([]byte("b"), now.Add(time.Second))
	got, err := Parse(r.Encode(), nil, now)
	if err != nil || len(got.Keys()) != 2 || string(got.Current) != "b" {
		t.Fatal(err)
	}
	legacy, err := Parse("", []byte("old"), now)
	if err != nil || string(legacy.Current) != "old" {
		t.Fatal(err)
	}
	if _, err := Parse("", nil, now); err == nil {
		t.Fatal("empty accepted")
	}
	if _, err := Parse("{bad", nil, now); err == nil {
		t.Fatal("bad accepted")
	}
}
