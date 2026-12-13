package core

import (
	"bytes"
	"testing"
)

func FuzzReadMeta(f *testing.F) {
	f.Add([]byte("{\"username\":\"a\",\"headers\":[{\"name\":\"x\",\"value\":\"y\"}]}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		readMeta(bytes.NewReader(data)) // must not panic
	})
}

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 'x'})
	f.Fuzz(func(t *testing.T, data []byte) {
		if frame, err := readFrame(bytes.NewReader(data), maxFrameSize); err == nil && len(frame) > maxFrameSize {
			t.Fatal("limit ignored")
		}
	})
}
