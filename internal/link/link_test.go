package link

import (
	"bytes"
	"crypto/rand"
	"reflect"
	"testing"
)

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func TestIDAndInvite(t *testing.T) {
	id := append([]byte{0, 36, 8, 1, 18, 32}, random(32)...)
	packed := PackID(id)
	back, err := UnpackID(packed)
	if err != nil || !bytes.Equal(back, id) || len(packed) != PackedLen {
		t.Fatal(packed, err)
	}
	in := Invite{Peer: id, Addrs: [][]byte{random(8), random(11), random(90), random(8)}}
	copy(in.Group[:], random(32))
	copy(in.Token[:], random(32))
	full, err := in.Encode(0)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := DecodeInvite(" " + full + "\n"); err != nil || !reflect.DeepEqual(out, in) {
		t.Fatal(out, err)
	}
	// What goes into a QR code keeps the addresses that fit.
	short, err := in.Encode(213)
	if err != nil || len(short) > 213 {
		t.Fatal(len(short), err)
	}
	out, err := DecodeInvite(short)
	if err != nil || out.Token != in.Token || len(out.Addrs) != 3 {
		t.Fatal(len(short), len(out.Addrs), err)
	}
	t.Logf("plain ID 56, packed %d, invite %d, for QR %d", len(packed), len(full), len(short))
}

func FuzzDecode(f *testing.F) {
	s, _ := Invite{Peer: []byte{1}, Addrs: [][]byte{{2}}}.Encode(0)
	f.Add(s)
	f.Add(PackID([]byte{1, 2}))
	f.Fuzz(func(t *testing.T, s string) {
		DecodeInvite(s)
		UnpackID(s)
	})
}
