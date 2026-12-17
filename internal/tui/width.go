package tui

import "unicode"

var wide = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x1100, 0x115f, 1}, {0x2e80, 0x303e, 1}, {0x3041, 0x33ff, 1}, {0x3400, 0x4dbf, 1},
		{0x4e00, 0x9fff, 1}, {0xa000, 0xa4cf, 1}, {0xac00, 0xd7a3, 1}, {0xf900, 0xfaff, 1},
		{0xfe30, 0xfe4f, 1}, {0xff00, 0xff60, 1}, {0xffe0, 0xffe6, 1},
	},
	R32: []unicode.Range32{{0x1f300, 0x1f64f, 1}, {0x1f900, 0x1f9ff, 1}, {0x20000, 0x3fffd, 1}},
}

// runeWidth approximates the number of terminal columns a rune takes.
func runeWidth(r rune) int {
	switch {
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case unicode.Is(wide, r):
		return 2
	}
	return 1
}

func width(s string) int {
	n := 0
	for _, r := range s {
		n += runeWidth(r)
	}
	return n
}

// fit cuts or pads s to exactly w columns.
func fit(s string, w int) string {
	out := make([]rune, 0, w)
	n := 0
	for _, r := range s {
		rw := runeWidth(r)
		if n+rw > w {
			break
		}
		out = append(out, r)
		n += rw
	}
	for ; n < w; n++ {
		out = append(out, ' ')
	}
	return string(out)
}

// wrap splits s into lines of at most w columns, preferring to break at spaces.
func wrap(s string, w int) []string {
	if w < 2 {
		w = 2
	}
	var lines []string
	runes := []rune(s)
	for {
		n, end, space := 0, 0, -1
		for end < len(runes) && n+runeWidth(runes[end]) <= w {
			if runes[end] == ' ' {
				space = end
			}
			n += runeWidth(runes[end])
			end++
		}
		if end == len(runes) {
			return append(lines, string(runes))
		}
		cut, next := end, end
		if runes[end] == ' ' {
			next = end + 1
		} else if space > 0 {
			cut, next = space, space+1
		}
		lines = append(lines, string(runes[:cut]))
		runes = runes[next:]
	}
}

// wrapHard breaks text into pieces of at most w columns anywhere, for values without spaces.
func wrapHard(s string, w int) []string {
	var out []string
	var line []rune
	cols := 0
	for _, r := range s {
		rw := runeWidth(r)
		if cols+rw > w && len(line) > 0 {
			out = append(out, string(line))
			line, cols = nil, 0
		}
		line = append(line, r)
		cols += rw
	}
	return append(out, string(line))
}
