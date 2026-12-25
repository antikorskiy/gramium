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

func TestZ85(t *testing.T) {
	// Test vector from ZeroMQ RFC 32.
	got, err := z85Encode([]byte{0x86, 0x4F, 0xD2, 0x6F, 0xB5, 0x59, 0xF7, 0x5B})
	if err != nil || got != "HelloWorld" {
		t.Fatal(got, err)
	}
	back, err := z85Decode("HelloWorld")
	if err != nil || !bytes.Equal(back, []byte{0x86, 0x4F, 0xD2, 0x6F, 0xB5, 0x59, 0xF7, 0x5B}) {
		t.Fatal(back, err)
	}
	for i := 0; i < 500; i++ {
		id := append([]byte(ed25519Head), make([]byte, 32)...)
		rand.Read(id[len(ed25519Head):])
		s := ShortID(id)
		if len(s) != ShortLen {
			t.Fatal(len(s))
		}
		raw, err := UnpackID(s)
		if err != nil || !bytes.Equal(raw, id) {
			t.Fatal(s, err)
		}
		// The older form still works.
		if raw, err := UnpackID(PackID(id)); err != nil || !bytes.Equal(raw, id) {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "HelloWorl", "Hello World", "#####", "########################################", "0000000000000000000000000000000000000 \"0"} {
		if _, err := UnpackID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func FuzzZ85(f *testing.F) {
	f.Add("HelloWorld")
	f.Add(ShortID(append([]byte(ed25519Head), random(32)...)))
	f.Fuzz(func(t *testing.T, s string) {
		raw, err := z85Decode(s)
		if err != nil {
			return
		}
		again, err := z85Encode(raw)
		if err != nil || again != s {
			t.Fatalf("not canonical: %q -> %q", s, again)
		}
		UnpackID(s)
	})
}
