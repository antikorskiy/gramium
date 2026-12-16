package tui

import (
	"os"
	"syscall"
)

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// EnableVT switches on ANSI output and input in the Windows console (Windows 10 or later).
func EnableVT() (restore func(), err error) {
	var restores []func()
	restore = func() {
		for _, f := range restores {
			f()
		}
	}
	add := func(f *os.File, flags uint32) error {
		h := syscall.Handle(f.Fd())
		var old uint32
		if err := syscall.GetConsoleMode(h, &old); err != nil {
			return err
		}
		if r, _, err := setConsoleMode.Call(uintptr(h), uintptr(old|flags)); r == 0 {
			return err
		}
		restores = append(restores, func() { setConsoleMode.Call(uintptr(h), uintptr(old)) })
		return nil
	}
	if err := add(os.Stdout, 0x0001|0x0004); err != nil { // processed output, VT processing
		return restore, err
	}
	// Input VT mode (which also reports the mouse as escape sequences), mouse input,
	// and no quick-edit, which would swallow clicks. Raw mode keeps these bits.
	if h := syscall.Handle(os.Stdin.Fd()); h != 0 {
		var old uint32
		if syscall.GetConsoleMode(h, &old) == nil {
			if r, _, _ := setConsoleMode.Call(uintptr(h), uintptr((old|0x0200|0x0010|0x0080)&^0x0040)); r != 0 {
				restores = append(restores, func() { setConsoleMode.Call(uintptr(h), uintptr(old)) })
			}
		}
	}
	return restore, nil
}
