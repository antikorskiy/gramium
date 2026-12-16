package tui

import (
	"io"
	"strings"
)

// ReadLine reads one line from a terminal that is in raw mode, with the same editing
// keys as the main input line: Backspace and Delete by character, arrows, Home, End,
// Ctrl+←/→, Ctrl+U, Ctrl+K, Ctrl+W, paste. A secret is shown as dots. Ctrl+C or Ctrl+D
// gives ErrCancelled. cols is the terminal width; a longer line scrolls sideways.
func ReadLine(in io.Reader, out io.Writer, prompt string, secret bool, cols int) (string, error) {
	var input []rune
	cursor, pasting := 0, false
	var pending []byte
	buf := make([]byte, 1024)
	if cols < 20 {
		cols = 80
	}
	draw := func() {
		room := max(cols-width(prompt)-1, 1)
		shown := input
		if secret {
			shown = []rune(strings.Repeat("•", len(input)))
		}
		start := 0
		for width(string(shown[start:cursor])) > room-1 {
			start++
		}
		text := fit(sanitizeInput(shown[start:]), room)
		col := width(prompt) + width(string(shown[start:cursor])) + 1
		io.WriteString(out, "\r"+prompt+strings.TrimRight(text, " ")+"\x1b[K\x1b["+itoa(col)+"G")
	}
	draw()
	for {
		n, err := in.Read(buf)
		if n == 0 && err != nil {
			return "", err
		}
		var keys []key
		keys, pending = parseKeys(append(pending, buf[:n]...))
		for _, k := range keys {
			switch k.code {
			case keyRune:
				if len(input) < 4096 {
					input = append(input[:cursor], append([]rune{k.r}, input[cursor:]...)...)
					cursor++
				}
			case keyPasteStart:
				pasting = true
			case keyPasteEnd:
				pasting = false
			case keyEnter:
				if !pasting {
					io.WriteString(out, "\r\n")
					return string(input), nil
				}
			case keyBackspace:
				if cursor > 0 {
					input = append(input[:cursor-1], input[cursor:]...)
					cursor--
				}
			case keyDelete:
				if cursor < len(input) {
					input = append(input[:cursor], input[cursor+1:]...)
				}
			case keyLeft:
				cursor = max(cursor-1, 0)
			case keyRight:
				cursor = min(cursor+1, len(input))
			case keyHome:
				cursor = 0
			case keyEnd:
				cursor = len(input)
			case keyWordLeft:
				for cursor > 0 && input[cursor-1] == ' ' {
					cursor--
				}
				for cursor > 0 && input[cursor-1] != ' ' {
					cursor--
				}
			case keyWordRight:
				for cursor < len(input) && input[cursor] == ' ' {
					cursor++
				}
				for cursor < len(input) && input[cursor] != ' ' {
					cursor++
				}
			case keyClearLine:
				input, cursor = input[cursor:], 0
			case keyKillEnd:
				input = input[:cursor]
			case keyDeleteWord:
				i := cursor
				for i > 0 && input[i-1] == ' ' {
					i--
				}
				for i > 0 && input[i-1] != ' ' {
					i--
				}
				input = append(input[:i], input[cursor:]...)
				cursor = i
			case keyQuit:
				io.WriteString(out, "\r\n")
				return "", ErrCancelled
			}
		}
		draw()
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
