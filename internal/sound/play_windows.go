package sound

import (
	"syscall"
	"unsafe"
)

var (
	winmm     = syscall.NewLazyDLL("winmm.dll")
	playSound = winmm.NewProc("PlaySoundW")
	current   []byte // must stay valid while the sound plays
)

const (
	sndAsync     = 0x0001
	sndNoDefault = 0x0002
	sndMemory    = 0x0004
)

func play(wav []byte) bool {
	if playSound.Find() != nil {
		return false
	}
	current = wav
	r, _, _ := playSound.Call(uintptr(unsafe.Pointer(&current[0])), 0, sndMemory|sndAsync|sndNoDefault)
	return r != 0
}
