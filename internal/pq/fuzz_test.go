package pq

import (
	"bytes"
	"io"
	"testing"
)

type script struct {
	in  io.Reader
	out bytes.Buffer
}

func (s *script) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *script) Write(p []byte) (int, error) { return s.out.Write(p) }

// A recorded client must not be able to authenticate again: the server's keys are fresh.
func TestReplayRejected(t *testing.T) {
	c, _, wire, cErr, sErr := handshake(t, config(alice, bob, "ctx", ""), config(bob, alice, "ctx", ""))
	if cErr != nil || sErr != nil || c == nil {
		t.Fatal(cErr, sErr)
	}
	replay := &script{in: bytes.NewReader(wire.seen.Bytes())}
	if _, err := Server(replay, config(bob, alice, "ctx", "")); err == nil {
		t.Fatal("replayed handshake accepted")
	}
}

func FuzzServer(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 1600))
	cfg := config(bob, alice, "ctx", "")
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := Server(&script{in: bytes.NewReader(data)}, cfg); err == nil {
			t.Fatal("unauthenticated input accepted")
		}
	})
}
