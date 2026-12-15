package seal

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestSeal(t *testing.T) {
	private, err := NewPrivate()
	if err != nil {
		t.Fatal(err)
	}
	public, err := Public(private)
	if err != nil || len(public) != PublicSize {
		t.Fatal(err)
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	sign := func(m []byte) ([]byte, error) { return ed25519.Sign(key, m), nil }
	verify := func(m, s []byte) bool { return ed25519.Verify(pub, m, s) }
	ctx, psk, plain := []byte("a|b"), []byte("psk"), []byte("hello offline")
	sealed, err := Seal(public, sign, ctx, psk, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("plaintext visible")
	}
	got, err := Open(private, verify, ctx, psk, sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal(string(got), err)
	}
	other, _ := NewPrivate()
	otherPub, _, _ := ed25519.GenerateKey(nil)
	damaged := append([]byte(nil), sealed...)
	damaged[len(damaged)-1] ^= 1
	for name, open := range map[string]func() ([]byte, error){
		"other recipient": func() ([]byte, error) { return Open(other, verify, ctx, psk, sealed) },
		"other context":   func() ([]byte, error) { return Open(private, verify, []byte("c|b"), psk, sealed) },
		"wrong psk":       func() ([]byte, error) { return Open(private, verify, ctx, nil, sealed) },
		"damaged":         func() ([]byte, error) { return Open(private, verify, ctx, psk, damaged) },
		"truncated":       func() ([]byte, error) { return Open(private, verify, ctx, psk, sealed[:100]) },
		"other signer": func() ([]byte, error) {
			return Open(private, func(m, s []byte) bool { return ed25519.Verify(otherPub, m, s) }, ctx, psk, sealed)
		},
	} {
		if _, err := open(); err == nil {
			t.Error(name, "accepted")
		}
	}
	if _, err := Seal(public, sign, ctx, psk, make([]byte, MaxPlain+1)); err == nil {
		t.Fatal("too long accepted")
	}
}

func FuzzOpen(f *testing.F) {
	private, _ := NewPrivate()
	f.Add(make([]byte, 2000))
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := Open(private, func(_, _ []byte) bool { return true }, nil, nil, data); err == nil {
			t.Fatal("unauthenticated input opened")
		}
	})
}
