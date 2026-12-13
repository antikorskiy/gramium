package tui

import (
	"bytes"
	"unicode/utf8"
)

type keyCode int

const (
	keyRune keyCode = iota
	keyEnter
	keyBackspace
	keyDelete
	keyLeft
	keyRight
	keyUp
	keyDown
	keyHome
	keyEnd
	keyPageUp
	keyPageDown
	keyTab
	keyBackTab
	keyEsc
	keyQuit
	keyClearLine
	keyDeleteWord
	keyRedraw
	keyPasteStart
	keyPasteEnd
	keyHistoryBack
	keyHistoryForward
)

type key struct {
	code keyCode
	r    rune
}

var sequences = map[string]keyCode{
	"[A": keyUp, "[B": keyDown, "[C": keyRight, "[D": keyLeft,
	"OA": keyUp, "OB": keyDown, "OC": keyRight, "OD": keyLeft,
	"[H": keyHome, "[F": keyEnd, "OH": keyHome, "OF": keyEnd,
	"[1~": keyHome, "[4~": keyEnd, "[7~": keyHome, "[8~": keyEnd,
	"[3~": keyDelete, "[5~": keyPageUp, "[6~": keyPageDown,
	"[Z": keyBackTab, "[200~": keyPasteStart, "[201~": keyPasteEnd,
}

var controls = map[byte]keyCode{
	'\r': keyEnter, '\n': keyEnter, 0x7f: keyBackspace, 0x08: keyBackspace, '\t': keyTab,
	0x03: keyQuit, 0x04: keyQuit, 0x15: keyClearLine, 0x17: keyDeleteWord, 0x0c: keyRedraw,
	0x01: keyHome, 0x05: keyEnd, 0x10: keyHistoryBack, 0x0e: keyHistoryForward, // Ctrl+P, Ctrl+N
}

// parseKeys decodes terminal input. rest holds an incomplete sequence for the next read.
func parseKeys(buf []byte) (keys []key, rest []byte) {
	for len(buf) > 0 {
		b := buf[0]
		if b == 0x1b {
			if len(buf) == 1 {
				return append(keys, key{code: keyEsc}), nil
			}
			if buf[1] != '[' && buf[1] != 'O' {
				keys = append(keys, key{code: keyEsc})
				buf = buf[1:]
				continue
			}
			// A sequence ends with the first byte in 0x40..0x7e after the introducer.
			end := 2
			for end < len(buf) && (buf[end] < 0x40 || buf[end] > 0x7e) {
				end++
			}
			if end == len(buf) {
				if len(buf) > 16 {
					return keys, nil
				}
				return keys, bytes.Clone(buf)
			}
			if code, ok := sequences[string(buf[1:end+1])]; ok {
				keys = append(keys, key{code: code})
			}
			buf = buf[end+1:]
			continue
		}
		if code, ok := controls[b]; ok {
			keys = append(keys, key{code: code})
			buf = buf[1:]
			continue
		}
		if b < 0x20 {
			buf = buf[1:]
			continue
		}
		if !utf8.FullRune(buf) {
			return keys, bytes.Clone(buf)
		}
		r, size := utf8.DecodeRune(buf)
		if r != utf8.RuneError {
			keys = append(keys, key{code: keyRune, r: r})
		}
		buf = buf[size:]
	}
	return keys, nil
}
