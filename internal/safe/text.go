package safe

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text removes control and format characters (terminal escapes, bidi overrides)
// from untrusted input and truncates it to maxBytes on a rune boundary.
// Newlines and tabs become spaces.
func Text(s string, maxBytes int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t' || r == ' ' || r == ' ':
			r = ' '
		case r == utf8.RuneError, unicode.IsControl(r):
			continue
		case unicode.Is(unicode.Cf, r) && r != '‍': // keep ZWJ used by emoji
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
