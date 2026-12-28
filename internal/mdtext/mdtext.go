// Package mdtext renders chat text for a terminal: Markdown (CommonMark subset plus tables,
// task lists, strikethrough, highlight, underline, spoilers), LaTeX math through texmath,
// BBCode tags and a few HTML tags. It returns lines that fit a given width.
//
// The input is untrusted. Render removes every control character except "\n" first, so
// the only escape sequences in the output are the SGR colour codes written here.
// Nothing is fetched or executed: links are shown as text with their address.
package mdtext

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Options controls the rendering.
type Options struct {
	Width    int  // columns; at least 8
	Color    bool // false: plain text with markers instead of colours
	Spoilers bool // show the text of ||spoilers|| instead of blocks
}

const (
	maxInput    = 16 << 10
	maxLineByte = 4096 // longer lines are shown without inline markup
	maxLines    = 800
	maxDepth    = 6
)

type attr uint16

const (
	bold attr = 1 << iota
	italic
	underline
	strike
	code
	spoiler
	mark
	link
	heading
	dim
	math
)

type run struct {
	text string
	a    attr
}

type line []run

type renderer struct{ o Options }

// Render formats text into lines of at most o.Width columns.
func Render(text string, o Options) []string {
	if o.Width < 8 {
		o.Width = 8
	}
	text = sanitize(text)
	if len(text) > maxInput {
		text = text[:maxInput]
		for !utf8.ValidString(text) {
			text = text[:len(text)-1]
		}
		text += "…"
	}
	r := &renderer{o: o}
	lines := r.blocks(strings.Split(text, "\n"), o.Width, 0)
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if len(out) >= maxLines {
			break
		}
		out = append(out, r.emit(l))
	}
	return out
}

// sanitize keeps printable text and "\n".
func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteRune(r)
		case r == '\t':
			b.WriteString("    ")
		case r == '\r' || r == utf8.RuneError || unicode.IsControl(r):
		case unicode.Is(unicode.Cf, r) && r != '\u200d':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---- output ----

var codes = []struct {
	a attr
	c string
}{
	{bold, "1"}, {italic, "3"}, {underline, "4"}, {strike, "9"}, {code, "93"}, {mark, "30;103"},
	{link, "94"}, {heading, "95"}, {dim, "2"}, {math, "96"},
}

func (r *renderer) emit(l line) string {
	var b strings.Builder
	for _, x := range l {
		b.WriteString(r.paint(x))
	}
	return b.String()
}

func (r *renderer) paint(x run) string {
	t := x.text
	if t == "" {
		return ""
	}
	if x.a&spoiler != 0 && !r.o.Spoilers {
		return strings.Repeat("▒", width(t))
	}
	if !r.o.Color || x.a == 0 {
		return t
	}
	var parts []string
	for _, c := range codes {
		if x.a&c.a != 0 {
			parts = append(parts, c.c)
		}
	}
	if x.a&spoiler != 0 {
		parts = append(parts, "7")
	}
	return "\x1b[" + strings.Join(parts, ";") + "m" + t + "\x1b[0m"
}

// ---- width ----

func runeWidth(r rune) int {
	switch {
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case r >= 0x1100 && r <= 0x115f, r >= 0x2e80 && r <= 0x303e, r >= 0x3041 && r <= 0x33ff,
		r >= 0x3400 && r <= 0x4dbf, r >= 0x4e00 && r <= 0x9fff, r >= 0xa000 && r <= 0xa4cf,
		r >= 0xac00 && r <= 0xd7a3, r >= 0xf900 && r <= 0xfaff, r >= 0xfe30 && r <= 0xfe4f,
		r >= 0xff00 && r <= 0xff60, r >= 0xffe0 && r <= 0xffe6, r >= 0x1f300 && r <= 0x1f64f,
		r >= 0x1f900 && r <= 0x1f9ff, r >= 0x20000 && r <= 0x3fffd:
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

func lineWidth(l line) int {
	n := 0
	for _, x := range l {
		n += width(x.text)
	}
	return n
}

// ---- wrapping ----

// wrapRuns fills lines of w columns. first and rest are the prefixes of the first and
// the following lines.
func wrapRuns(content line, w int, first, rest line) []line {
	// Split into words; a run "\n" forces a break.
	var words [][]run
	var cur []run
	flush := func() {
		if len(cur) > 0 {
			words = append(words, cur)
			cur = nil
		}
	}
	const brk = "\n"
	for _, x := range content {
		if x.text == brk {
			flush()
			words = append(words, nil) // forced break marker
			continue
		}
		start := 0
		for i := 0; i <= len(x.text); i++ {
			if i == len(x.text) || x.text[i] == ' ' {
				if i > start {
					cur = append(cur, run{x.text[start:i], x.a})
				}
				if i < len(x.text) {
					flush()
				}
				start = i + 1
			}
		}
	}
	flush()

	var out []line
	prefix := first
	var curLine line
	curW := 0
	avail := func() int { return max(w-lineWidth(prefix), 1) }
	finish := func() {
		l := append(append(line{}, prefix...), curLine...)
		out = append(out, l)
		prefix, curLine, curW = rest, nil, 0
	}
	started := false
	for _, word := range words {
		if word == nil {
			finish()
			started = false
			continue
		}
		ww := lineWidth(word)
		for {
			room := avail()
			need := ww
			if started {
				need++
			}
			if curW+need <= room {
				if started {
					curLine = append(curLine, run{" ", 0})
					curW++
				}
				curLine = append(curLine, word...)
				curW += ww
				started = true
				break
			}
			if started {
				finish()
				started = false
				continue
			}
			// The word alone is wider than the line: cut it.
			head, tail := splitWord(word, room)
			curLine, curW = append(curLine, head...), lineWidth(head)
			finish()
			word, ww = tail, lineWidth(tail)
			if ww == 0 {
				break
			}
		}
	}
	if started || len(out) == 0 || curW > 0 {
		finish()
	}
	return out
}

// splitWord cuts word after n columns (at least one rune).
func splitWord(word []run, n int) (head, tail []run) {
	cols := 0
	for i, x := range word {
		for j, r := range x.text {
			rw := runeWidth(r)
			if cols+rw > n && cols > 0 {
				if j > 0 {
					head = append(head, run{x.text[:j], x.a})
				}
				tail = append([]run{{x.text[j:], x.a}}, word[i+1:]...)
				return head, tail
			}
			cols += rw
		}
		head = append(head, x)
	}
	return head, nil
}

func spaces(n int) line {
	if n <= 0 {
		return nil
	}
	return line{{strings.Repeat(" ", n), 0}}
}
