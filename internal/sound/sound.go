// Package sound plays the notification sound. The sound is computed here from two
// sine tones, so it is not taken from any recording and has no copyright holder.
package sound

import (
	"encoding/binary"
	"math"
	"sync"
	"time"
)

const rate = 22050

// Wave returns the sound as a 16-bit mono WAV file: two soft rising notes.
func Wave() []byte {
	type note struct {
		hz   float64
		secs float64
	}
	var pcm []int16
	for _, n := range []note{{880, 0.12}, {1318.5, 0.28}} {
		count := int(n.secs * rate)
		for i := 0; i < count; i++ {
			t := float64(i) / rate
			attack := math.Min(t/0.005, 1) // no click at the start
			decay := math.Exp(-t * 11)
			tone := math.Sin(2*math.Pi*n.hz*t) + 0.25*math.Sin(4*math.Pi*n.hz*t)
			pcm = append(pcm, int16(9000*attack*decay*tone))
		}
	}
	size := len(pcm) * 2
	head := make([]byte, 0, 44+size)
	head = append(head, "RIFF"...)
	head = binary.LittleEndian.AppendUint32(head, uint32(36+size))
	head = append(head, "WAVEfmt "...)
	head = binary.LittleEndian.AppendUint32(head, 16)
	head = binary.LittleEndian.AppendUint16(head, 1) // PCM
	head = binary.LittleEndian.AppendUint16(head, 1) // mono
	head = binary.LittleEndian.AppendUint32(head, rate)
	head = binary.LittleEndian.AppendUint32(head, rate*2)
	head = binary.LittleEndian.AppendUint16(head, 2)
	head = binary.LittleEndian.AppendUint16(head, 16)
	head = append(head, "data"...)
	head = binary.LittleEndian.AppendUint32(head, uint32(size))
	for _, s := range pcm {
		head = binary.LittleEndian.AppendUint16(head, uint16(s))
	}
	return head
}

var (
	mu   sync.Mutex
	last time.Time
)

// Play starts the sound without waiting for it. It returns false if there is no way
// to play it here (the caller can fall back to the terminal bell), and true, without
// playing, when called again within a second.
func Play() bool {
	mu.Lock()
	defer mu.Unlock()
	if time.Since(last) < time.Second {
		return true
	}
	last = time.Now()
	return play(Wave())
}
