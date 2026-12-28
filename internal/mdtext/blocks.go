package mdtext

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"gramium/internal/texmath"
)

var (
	headingRe = regexp.MustCompile(`^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$`)
	ruleRe    = regexp.MustCompile(`^ {0,3}([-*_])(\s*[-*_]){2,}\s*$`)
	listRe    = regexp.MustCompile(`^( *)([-*+]|[0-9]{1,9}[.)])\s+(.*)$`)
	tableSep  = regexp.MustCompile(`^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$`)
)

func fence(l string) (marker string, info string, ok bool) {
	t := strings.TrimLeft(l, " ")
	if len(l)-len(t) > 3 {
		return "", "", false
	}
	for _, m := range []string{"```", "~~~"} {
		if strings.HasPrefix(t, m) {
			n := len(m)
			for n < len(t) && t[n] == m[0] {
				n++
			}
			return t[:n], strings.TrimSpace(t[n:]), true
		}
	}
	return "", "", false
}

// blocks renders source lines into display lines of w columns.
func (r *renderer) blocks(src []string, w, depth int) []line {
	var out []line
	blank := func() {
		if len(out) > 0 && len(out[len(out)-1]) > 0 {
			out = append(out, nil)
		}
	}
	for i := 0; i < len(src); i++ {
		l := src[i]
		switch {
		case strings.TrimSpace(l) == "":
			blank()
			continue
		}
		// fenced code
		if m, info, ok := fence(l); ok {
			j := i + 1
			var body []string
			for ; j < len(src); j++ {
				if m2, rest, ok := fence(src[j]); ok && m2[0] == m[0] && len(m2) >= len(m) && rest == "" {
					break
				}
				body = append(body, src[j])
			}
			i = j
			if info != "" {
				for _, part := range hardWrap("── "+firstWord(info)+" ──", w) {
					out = append(out, line{{part, dim}})
				}
			}
			for _, b := range body {
				for _, part := range hardWrap(b, w-2) {
					out = append(out, line{{"  ", 0}, {part, code}})
				}
			}
			continue
		}
		// display math
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "$$") || strings.HasPrefix(t, `\[`) {
			closeTok := "$$"
			if strings.HasPrefix(t, `\[`) {
				closeTok = `\]`
			}
			rest := t[2:]
			var parts []string
			j := i
			for {
				if k := strings.Index(rest, closeTok); k >= 0 {
					parts = append(parts, rest[:k])
					break
				}
				parts = append(parts, rest)
				j++
				if j >= len(src) {
					j = -1
					break
				}
				rest = src[j]
			}
			if j >= 0 {
				i = j
				text := texmath.Convert(strings.Join(parts, " "), true)
				for _, m := range strings.Split(text, "\n") {
					if strings.TrimSpace(m) == "" {
						continue
					}
					for _, part := range hardWrap(m, w-2) {
						out = append(out, line{{"  ", 0}, {part, math}})
					}
				}
				continue
			}
		}
		if m := headingRe.FindStringSubmatch(l); m != nil {
			out = append(out, wrapRuns(r.inline(m[2], bold|heading, 0), w, nil, nil)...)
			continue
		}
		if ruleRe.MatchString(l) {
			out = append(out, line{{strings.Repeat("─", min(w, 60)), dim}})
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(l, " "), ">") && depth < maxDepth && w >= 6 {
			var inner []string
			j := i
			for ; j < len(src); j++ {
				t := strings.TrimLeft(src[j], " ")
				if !strings.HasPrefix(t, ">") {
					break
				}
				t = strings.TrimPrefix(t, ">")
				inner = append(inner, strings.TrimPrefix(t, " "))
			}
			i = j - 1
			for _, q := range r.blocks(inner, w-2, depth+1) {
				out = append(out, append(line{{"│ ", dim}}, q...))
			}
			continue
		}
		if i+1 < len(src) && strings.Contains(l, "|") && tableSep.MatchString(src[i+1]) && strings.Contains(src[i+1], "-") {
			j := i + 2
			for j < len(src) && strings.Contains(src[j], "|") && strings.TrimSpace(src[j]) != "" {
				j++
			}
			out = append(out, r.table(src[i], src[i+1], src[i+2:j], w)...)
			i = j - 1
			continue
		}
		if m := listRe.FindStringSubmatch(l); m != nil {
			level := min(len(m[1])/2, 4)
			text := m[3]
			// Indented lines that follow belong to the item.
			for i+1 < len(src) && strings.HasPrefix(src[i+1], "  ") && !listRe.MatchString(src[i+1]) && strings.TrimSpace(src[i+1]) != "" {
				i++
				text += "\n" + strings.TrimSpace(src[i])
			}
			bullet := []string{"•", "◦", "▪", "▫", "·"}[level]
			if c := m[2][0]; c >= '0' && c <= '9' {
				bullet = m[2]
			}
			switch {
			case strings.HasPrefix(text, "[ ] "):
				bullet, text = "☐", text[4:]
			case strings.HasPrefix(text, "[x] "), strings.HasPrefix(text, "[X] "):
				bullet, text = "☑", text[4:]
			}
			if level*2+width(bullet)+1 > w/2 {
				level, bullet = 0, "•" // no room for deep indents or long numbers
			}
			first := append(spaces(level*2), run{bullet + " ", 0})
			var body line
			for k, part := range strings.Split(text, "\n") {
				if k > 0 {
					body = append(body, run{"\n", 0})
				}
				body = append(body, r.inline(part, 0, 0)...)
			}
			out = append(out, wrapRuns(body, w, first, spaces(lineWidth(first)))...)
			continue
		}
		out = append(out, wrapRuns(r.inline(l, 0, 0), w, nil, nil)...)
	}
	for len(out) > 0 && len(out[len(out)-1]) == 0 {
		out = out[:len(out)-1]
	}
	return out
}

func firstWord(s string) string {
	if i := strings.IndexByte(s, ' '); i > 0 {
		s = s[:i]
	}
	if len(s) > 20 {
		s = s[:20]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// hardWrap breaks a line anywhere to fit w columns, keeping its spacing.
func hardWrap(s string, w int) []string {
	w = max(w, 1)
	var out []string
	var cur []rune
	cols := 0
	for _, r := range s {
		rw := runeWidth(r)
		if cols+rw > w && len(cur) > 0 {
			out = append(out, string(cur))
			cur, cols = nil, 0
		}
		cur = append(cur, r)
		cols += rw
	}
	return append(out, string(cur))
}

// ---- tables ----

func cells(row string) []string {
	row = strings.TrimSpace(row)
	row = strings.TrimPrefix(row, "|")
	var out []string
	var cur strings.Builder
	for i := 0; i < len(row); i++ {
		switch {
		case row[i] == '\\' && i+1 < len(row) && row[i+1] == '|':
			cur.WriteByte('|')
			i++
		case row[i] == '|':
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(row[i])
		}
	}
	if t := strings.TrimSpace(cur.String()); t != "" || len(out) == 0 {
		out = append(out, t)
	}
	return out
}

func (r *renderer) table(head, sep string, body []string, w int) []line {
	header := cells(head)
	n := len(header)
	if n == 0 || n > 12 {
		return wrapRuns(r.inline(head, 0, 0), w, nil, nil)
	}
	align := make([]byte, n)
	for i, c := range cells(sep) {
		if i >= n {
			break
		}
		switch {
		case strings.HasPrefix(c, ":") && strings.HasSuffix(c, ":"):
			align[i] = 'c'
		case strings.HasSuffix(c, ":"):
			align[i] = 'r'
		}
	}
	rows := [][]line{}
	widths := make([]int, n)
	for k, src := range append([]string{head}, body...) {
		cs := cells(src)
		if k == 0 {
			cs = header
		}
		row := make([]line, n)
		for i := 0; i < n; i++ {
			text := ""
			if i < len(cs) {
				text = cs[i]
			}
			a := attr(0)
			if k == 0 {
				a = bold
			}
			row[i] = r.inline(text, a, 0)
			for j := range row[i] {
				if row[i][j].text == "\n" {
					row[i][j].text = " "
				}
			}
			widths[i] = max(widths[i], lineWidth(row[i]))
		}
		rows = append(rows, row)
	}
	total := 1
	for _, c := range widths {
		total += c + 3
	}
	if total > w {
		// Too wide for a grid: one line per row.
		var out []line
		for _, row := range rows {
			var l line
			for i, c := range row {
				if i > 0 {
					l = append(l, run{" │ ", dim})
				}
				l = append(l, c...)
			}
			out = append(out, wrapRuns(l, w, nil, spaces(2))...)
		}
		return out
	}
	rule := func(l, m, rr string) line {
		var b strings.Builder
		b.WriteString(l)
		for i, c := range widths {
			b.WriteString(strings.Repeat("─", c+2))
			if i < n-1 {
				b.WriteString(m)
			}
		}
		b.WriteString(rr)
		return line{{b.String(), dim}}
	}
	out := []line{rule("┌", "┬", "┐")}
	for k, row := range rows {
		l := line{{"│", dim}}
		for i, c := range row {
			pad := widths[i] - lineWidth(c)
			left := 0
			switch align[i] {
			case 'r':
				left = pad
			case 'c':
				left = pad / 2
			}
			l = append(l, run{" ", 0})
			l = append(l, spaces(left)...)
			l = append(l, c...)
			l = append(l, spaces(pad-left)...)
			l = append(l, run{" ", 0}, run{"│", dim})
		}
		out = append(out, l)
		if k == 0 {
			out = append(out, rule("├", "┼", "┤"))
		}
	}
	return append(out, rule("└", "┴", "┘"))
}
