//go:build !windows

package tui

// EnableVT is only needed on Windows; other terminals understand ANSI already.
func EnableVT() (restore func(), err error) { return func() {}, nil }
