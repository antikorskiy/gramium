package main

import (
	"syscall"
	"unsafe"
)

func SetTitle(title string) {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleTitleW")
	if p, err := syscall.UTF16PtrFromString(title); err == nil {
		proc.Call(uintptr(unsafe.Pointer(p)))
	}
}
