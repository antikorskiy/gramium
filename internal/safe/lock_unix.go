//go:build !windows

package safe

import (
	"fmt"
	"os"
	"syscall"
)

const isWindows = false

// Lock takes an exclusive advisory lock. The OS releases it if the process dies.
func Lock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another Gramium instance is using this data directory: %w", err)
	}
	return func() { f.Close() }, nil
}
