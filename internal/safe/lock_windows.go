package safe

import (
	"fmt"
	"syscall"
)

const isWindows = true

// Lock opens the file with no sharing, so a second instance cannot open it.
func Lock(path string) (func(), error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("another Gramium instance is using this data directory: %w", err)
	}
	return func() { syscall.CloseHandle(h) }, nil
}
