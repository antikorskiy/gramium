package vault

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
)

func roundTrip(t *testing.T, key, data []byte) []byte {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, key)
	if err != nil {
		t.Fatal(err)
	}
	for rest := data; len(rest) > 0; { // uneven writes
		n := min(len(rest), 10007)
		if _, err := w.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRoundTripAndTampering(t *testing.T) {
	key := make([]byte, KeySize)
	rand.Read(key)
	for _, n := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 5} {
		data := make([]byte, n)
		rand.Read(data)
		enc := roundTrip(t, key, data)
		r, err := NewReader(bytes.NewReader(enc), key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal(n, err)
		}
		if n < chunkSize+1 {
			continue
		}
		cut := func(b []byte) error {
			r, err := NewReader(bytes.NewReader(b), key)
			if err != nil {
				return err
			}
			_, err = io.ReadAll(r)
			return err
		}
		flipped := append([]byte(nil), enc...)
		flipped[len(flipped)/2] ^= 1
		other := make([]byte, KeySize)
		if cut(flipped) == nil || cut(enc[:len(enc)-1]) == nil || cut(enc[:8+4+chunkSize+16]) == nil || cut(append(enc, 0)) == nil {
			t.Fatal("tampering not detected", n)
		}
		if r, err := NewReader(bytes.NewReader(enc), other); err == nil {
			if _, err := io.ReadAll(r); err == nil {
				t.Fatal("wrong key accepted")
			}
		}
	}
}
