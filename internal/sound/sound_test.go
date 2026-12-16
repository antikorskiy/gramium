package sound

import (
	"encoding/binary"
	"testing"
)

func TestWave(t *testing.T) {
	w := Wave()
	if string(w[:4]) != "RIFF" || string(w[8:16]) != "WAVEfmt " || string(w[36:40]) != "data" {
		t.Fatal("bad header")
	}
	size := int(binary.LittleEndian.Uint32(w[40:]))
	if size != len(w)-44 || int(binary.LittleEndian.Uint32(w[4:])) != len(w)-8 {
		t.Fatal("bad sizes")
	}
	peak := 0
	for i := 44; i < len(w); i += 2 {
		v := int(int16(binary.LittleEndian.Uint16(w[i:])))
		peak = max(peak, v, -v)
	}
	if peak < 3000 || peak > 20000 {
		t.Fatal("level", peak)
	}
	if size/2 < rate/4 || size/2 > rate {
		t.Fatal("length", size/2)
	}
}
