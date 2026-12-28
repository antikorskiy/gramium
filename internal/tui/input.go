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
	keyMouse
	keyWordLeft
	keyWordRight
	keyJump    // Alt+1..9: the chat with that number (r is the digit)
	keyUnread  // Alt+N: the next chat with unread messages
	keyPin     // Alt+P: pin or unpin the current chat
	keyKillEnd // Ctrl+K
	keyHelp    // F1
	keyTop     // scroll to the oldest line
	keyBottom  // scroll to the newest line
	keyPrevChat
	keyNextChat
	keyPaste // Ctrl+V or Shift+Insert: paste from the system clipboard
)

type key struct {
	code keyCode
	r    rune

	// For keyMouse: button (with modifier bits), 1-based position, press or release.
	btn, x, y int
	press     bool
}

var sequences = map[string]keyCode{
	"[A": keyUp, "[B": keyDown, "[C": keyRight, "[D": keyLeft,
	"OA": keyUp, "OB": keyDown, "OC": keyRight, "OD": keyLeft,
	"[H": keyHome, "[F": keyEnd, "OH": keyHome, "OF": keyEnd,
	"[1~": keyHome, "[4~": keyEnd, "[7~": keyHome, "[8~": keyEnd,
	"[3~": keyDelete, "[5~": keyPageUp, "[6~": keyPageDown,
	"[1;3A": keyHistoryBack, "[1;3B": keyHistoryForward, "[1;5A": keyPrevChat, "[1;5B": keyNextChat,
	"[11~": keyHelp, "OP": keyHelp, "[1;5H": keyTop, "[1;5F": keyBottom,
	"[1;5D": keyWordLeft, "[1;5C": keyWordRight, "[1;3D": keyWordLeft, "[1;3C": keyWordRight,
	"[Z": keyBackTab, "[2;2~": keyPaste, "[200~": keyPasteStart, "[201~": keyPasteEnd,
}

var controls = map[byte]keyCode{
	'\r': keyEnter, '\n': keyEnter, 0x7f: keyBackspace, 0x08: keyBackspace, '\t': keyTab,
	0x03: keyQuit, 0x04: keyQuit, 0x15: keyClearLine, 0x17: keyDeleteWord, 0x0c: keyRedraw,
	0x01: keyHome, 0x05: keyEnd, 0x0b: keyKillEnd, 0x16: keyPaste, 0x10: keyHistoryBack, 0x0e: keyHistoryForward, // Ctrl+P, Ctrl+N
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
				// Alt+key arrives as Esc followed by the key.
				switch c := buf[1]; {
				case c >= '1' && c <= '9':
					keys = append(keys, key{code: keyJump, r: rune(c)})
					buf = buf[2:]
				case c == '\r' || c == '\n': // Alt+Enter: a new line in the message
					keys = append(keys, key{code: keyRune, r: '\n'})
					buf = buf[2:]
				case c == 'n':
					keys = append(keys, key{code: keyUnread})
					buf = buf[2:]
				case c == 'p':
					keys = append(keys, key{code: keyPin})
					buf = buf[2:]
				case c == 'b':
					keys = append(keys, key{code: keyWordLeft})
					buf = buf[2:]
				case c == 'f':
					keys = append(keys, key{code: keyWordRight})
					buf = buf[2:]
				default:
					keys = append(keys, key{code: keyEsc})
					buf = buf[1:]
				}
				continue
			}
			// A sequence ends with the first byte in 0x40..0x7e after the introducer.
			end := 2
			for end < len(buf) && (buf[end] < 0x40 || buf[end] > 0x7e) {
				end++
			}
			if end == len(buf) {
				if len(buf) > 24 {
					return keys, nil
				}
				return keys, bytes.Clone(buf)
			}
			if m, ok := parseMouse(buf[1 : end+1]); ok {
				keys = append(keys, m)
			} else if code, ok := sequences[string(buf[1:end+1])]; ok {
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

// parseMouse reads an SGR mouse report: "[<button;x;yM" for press, "m" for release.
func parseMouse(seq []byte) (key, bool) {
	if len(seq) < 7 || seq[0] != '[' || seq[1] != '<' || (seq[len(seq)-1] != 'M' && seq[len(seq)-1] != 'm') {
		return key{}, false
	}
	var nums [3]int
	n, digits := 0, 0
	for _, c := range seq[2 : len(seq)-1] {
		switch {
		case c >= '0' && c <= '9' && digits < 5:
			nums[n] = nums[n]*10 + int(c-'0')
			digits++
		case c == ';' && n < 2 && digits > 0:
			n, digits = n+1, 0
		default:
			return key{}, false
		}
	}
	if n != 2 || digits == 0 {
		return key{}, false
	}
	return key{code: keyMouse, btn: nums[0], x: nums[1], y: nums[2], press: seq[len(seq)-1] == 'M'}, true
}
