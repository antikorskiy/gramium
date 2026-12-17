package backup

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func kdf(pass string, salt []byte) []byte {
	sum := sha256.Sum256(append([]byte(pass), salt...))
	return sum[:]
}

func TestRoundTrip(t *testing.T) {
	image := bytes.Repeat([]byte("db"), 5000)
	data, err := Seal(image, "correct horse battery", 2, kdf)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("dbdb")) {
		t.Fatal("plaintext visible")
	}
	got, method, err := Open(data, "correct horse battery", kdf)
	if err != nil || method != 2 || !bytes.Equal(got, image) {
		t.Fatal(err, method)
	}
	if _, _, err := Open(data, "wrong passphrase!!", kdf); err != ErrOpen {
		t.Fatal(err)
	}
}

func TestTamper(t *testing.T) {
	data, _ := Seal([]byte("secret image"), "correct horse battery", 1, kdf)
	for _, i := range []int{0, len(magic), len(magic) + 1, len(data) / 2, len(data) - 1} {
		bad := append([]byte{}, data...)
		bad[i] ^= 1
		if _, _, err := Open(bad, "correct horse battery", kdf); err == nil {
			t.Fatalf("byte %d accepted", i)
		}
	}
	if _, _, err := Open(data[:20], "correct horse battery", kdf); err == nil {
		t.Fatal("truncated")
	}
}

func TestShortPassphrase(t *testing.T) {
	if _, err := Seal(nil, "short", 1, kdf); err == nil {
		t.Fatal("accepted")
	}
}

func TestFreshSalt(t *testing.T) {
	a, _ := Seal([]byte("x"), "correct horse battery", 1, kdf)
	b, _ := Seal([]byte("x"), "correct horse battery", 1, kdf)
	if bytes.Equal(a, b) {
		t.Fatal("same output")
	}
}
