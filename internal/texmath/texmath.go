// Package texmath turns LaTeX math into Unicode text for a terminal.
//
// It handles the common subset: Greek letters, operators, relations, arrows, super- and
// subscripts, fractions, roots, accents, blackboard/script letters, delimiters, matrices
// and cases. What it does not understand stays in its LaTeX form, so nothing is lost.
// The output holds no control characters; with display set, "\n" separates matrix rows.
package texmath

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxInput = 8192
	maxDepth = 24
)

// Convert renders one math expression. display allows line breaks (matrices, cases).
func Convert(expr string, display bool) string {
	if len(expr) > maxInput {
		return expr
	}
	p := &parser{s: []rune(expr), display: display}
	out := p.seq(0, 0)
	out = strings.TrimSpace(clean(out))
	if !display {
		out = strings.Join(strings.Fields(strings.ReplaceAll(out, "\n", " ")), " ")
	}
	return out
}

// clean drops anything that is not printable, keeping "\n".
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteRune(r)
		case r == '\t':
			b.WriteRune(' ')
		case unicode.IsControl(r), r == utf8.RuneError:
		case unicode.Is(unicode.Cf, r) && r != '\u200d':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

type parser struct {
	s       []rune
	i       int
	display bool
}

func (p *parser) more() bool { return p.i < len(p.s) }

// seq reads until the end, or until an unmatched '}' or '&' / '\\' when stop is set.
// stop: 0 = end of input, 1 = closing brace, 2 = environment cell (also & and \\).
func (p *parser) seq(stop, depth int) string {
	if depth > maxDepth {
		p.i = len(p.s)
		return ""
	}
	var b strings.Builder
	for p.more() {
		c := p.s[p.i]
		switch {
		case c == '}' && stop > 0:
			return b.String()
		case stop == 2 && (c == '&' || c == '\\' && p.i+1 < len(p.s) && p.s[p.i+1] == '\\'):
			return b.String()
		case c == '^' || c == '_':
			p.i++
			arg := p.arg(depth)
			b.WriteString(script(arg, c == '^'))
		case c == '{':
			p.i++
			b.WriteString(p.seq(1, depth+1))
			if p.more() {
				p.i++
			}
		case c == '}':
			p.i++ // unmatched: ignore
		case c == '~':
			p.i++
			b.WriteRune(' ')
		case c == '\\':
			p.i++
			b.WriteString(p.command(depth))
		case c == '\'':
			p.i++
			b.WriteRune('′')
		default:
			b.WriteRune(c)
			p.i++
		}
	}
	return b.String()
}

// arg reads one argument: a {group}, a command or a single character.
func (p *parser) arg(depth int) string {
	p.skipSpace()
	if !p.more() {
		return ""
	}
	switch c := p.s[p.i]; c {
	case '{':
		p.i++
		out := p.seq(1, depth+1)
		if p.more() {
			p.i++
		}
		return out
	case '\\':
		p.i++
		return p.command(depth + 1)
	default:
		p.i++
		return string(c)
	}
}

// optional reads [..] if present.
func (p *parser) optional() (string, bool) {
	save := p.i
	p.skipSpace()
	if !p.more() || p.s[p.i] != '[' {
		p.i = save
		return "", false
	}
	end := p.i + 1
	for end < len(p.s) && p.s[end] != ']' {
		end++
	}
	if end >= len(p.s) {
		p.i = save
		return "", false
	}
	inner := &parser{s: p.s[p.i+1 : end], display: p.display}
	p.i = end + 1
	return inner.seq(0, 1), true
}

func (p *parser) skipSpace() {
	for p.more() && (p.s[p.i] == ' ' || p.s[p.i] == '\n' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *parser) name() string {
	start := p.i
	for p.more() && (p.s[p.i] >= 'a' && p.s[p.i] <= 'z' || p.s[p.i] >= 'A' && p.s[p.i] <= 'Z') {
		p.i++
	}
	if p.i == start && p.more() {
		p.i++ // a one-character command such as \, or \{
	}
	return string(p.s[start:p.i])
}

func (p *parser) command(depth int) string {
	if depth > maxDepth {
		return ""
	}
	name := p.name()
	switch name {
	case "":
		return `\`
	case "frac", "dfrac", "tfrac":
		a, b := p.arg(depth+1), p.arg(depth+1)
		return fraction(a, b)
	case "binom", "dbinom", "tbinom":
		a, b := p.arg(depth+1), p.arg(depth+1)
		return "C(" + a + ", " + b + ")"
	case "sqrt":
		root, has := p.optional()
		x := p.arg(depth + 1)
		r := "√"
		switch {
		case has && root == "3":
			r = "∛"
		case has && root == "4":
			r = "∜"
		case has:
			r = script(root, true) + "√"
		}
		return r + group(x)
	case "text", "mathrm", "mathit", "textrm", "textit", "textbf", "mathbf", "operatorname", "mbox", "boldsymbol", "bm", "mathsf", "mathtt":
		return p.arg(depth + 1)
	case "mathbb":
		return mapLetters(p.arg(depth+1), doubleStruck)
	case "mathcal", "mathscr":
		return mapLetters(p.arg(depth+1), script2)
	case "mathfrak":
		return mapLetters(p.arg(depth+1), fraktur)
	case "left", "right", "big", "Big", "bigg", "Bigg", "bigl", "bigr", "Bigl", "Bigr", "displaystyle", "textstyle", "limits", "nolimits":
		return ""
	case "begin":
		return p.environment(depth)
	case "end":
		p.arg(depth + 1)
		return ""
	case "overline", "bar":
		return accent(p.arg(depth+1), '\u0304')
	case "hat", "widehat":
		return accent(p.arg(depth+1), '\u0302')
	case "tilde", "widetilde":
		return accent(p.arg(depth+1), '\u0303')
	case "vec":
		return accent(p.arg(depth+1), '\u20d7')
	case "dot":
		return accent(p.arg(depth+1), '\u0307')
	case "ddot":
		return accent(p.arg(depth+1), '\u0308')
	case "underline":
		return accent(p.arg(depth+1), '\u0332')
	case "overbrace", "underbrace", "overset", "underset", "stackrel", "phantom", "hphantom", "vphantom", "cancel":
		return p.arg(depth + 1)
	case "pmod":
		return " (mod " + p.arg(depth+1) + ")"
	case "bmod":
		return " mod "
	case "\\":
		return "\n"
	case ",", ";", ":", " ", "quad", "qquad", "enspace", "thinspace", "medspace", "thickspace":
		if name == "quad" || name == "qquad" {
			return "  "
		}
		return " "
	case "!", "negthinspace", "nobreak", "allowbreak":
		return ""
	case "{", "}", "%", "$", "&", "#", "_":
		return name
	case "|":
		return "‖"
	case "lbrace":
		return "{"
	case "rbrace":
		return "}"
	}
	if s, ok := symbols[name]; ok {
		return s
	}
	if _, ok := functions[name]; ok {
		return name
	}
	// Unknown: keep it as written, including its argument.
	if p.more() && p.s[p.i] == '{' {
		return `\` + name + "{" + p.arg(depth+1) + "}"
	}
	return `\` + name
}

// group wraps multi-character radicands and fractions in parentheses.
func group(s string) string {
	if utf8.RuneCountInString(s) <= 1 || simple(s) {
		return s
	}
	return "(" + s + ")"
}

// simple reports whether s is a number, a word, or one that needs no brackets.
func simple(s string) bool {
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Lm, r) || r == '′') {
			return false
		}
	}
	return s != ""
}

var vulgar = map[string]string{
	"1/2": "½", "1/3": "⅓", "2/3": "⅔", "1/4": "¼", "3/4": "¾", "1/5": "⅕", "2/5": "⅖",
	"3/5": "⅗", "4/5": "⅘", "1/6": "⅙", "5/6": "⅚", "1/8": "⅛", "3/8": "⅜", "5/8": "⅝", "7/8": "⅞",
}

func fraction(a, b string) string {
	if v, ok := vulgar[a+"/"+b]; ok {
		return v
	}
	return group(a) + "/" + group(b)
}

func accent(s string, mark rune) string {
	rs := []rune(s)
	if len(rs) == 0 {
		return ""
	}
	if len(rs) == 1 {
		return string(rs) + string(mark)
	}
	// Over several characters the mark goes on every letter of a short word, else on all.
	var b strings.Builder
	for _, r := range rs {
		b.WriteRune(r)
		if !unicode.IsSpace(r) {
			b.WriteRune(mark)
		}
	}
	return b.String()
}

func mapLetters(s string, table map[rune]rune) string {
	var b strings.Builder
	for _, r := range s {
		if m, ok := table[r]; ok {
			r = m
		}
		b.WriteRune(r)
	}
	return b.String()
}

// script writes s as a superscript or subscript, or as ^(…) / _(…) if a character has none.
func script(s string, super bool) string {
	table, marker := subscripts, "_"
	if super {
		table, marker = superscripts, "^"
	}
	var b strings.Builder
	for _, r := range s {
		m, ok := table[r]
		if !ok {
			if utf8.RuneCountInString(s) == 1 {
				return marker + s
			}
			return marker + "(" + s + ")"
		}
		b.WriteRune(m)
	}
	return b.String()
}

func (p *parser) environment(depth int) string {
	name := strings.TrimSpace(p.arg(depth + 1))
	end := `\end{` + name + `}`
	rest := string(p.s[p.i:])
	idx := strings.Index(rest, end)
	if idx < 0 || depth > maxDepth {
		return `\begin{` + name + `}`
	}
	body := []rune(rest[:idx])
	p.i += len([]rune(rest[:idx])) + len([]rune(end))
	open, closeB := "", ""
	switch name {
	case "pmatrix":
		open, closeB = "(", ")"
	case "bmatrix":
		open, closeB = "[", "]"
	case "Bmatrix":
		open, closeB = "{", "}"
	case "vmatrix":
		open, closeB = "|", "|"
	case "Vmatrix":
		open, closeB = "‖", "‖"
	case "cases":
		open = "{"
	}
	sub := &parser{s: body, display: p.display}
	var rows [][]string
	var row []string
	for sub.more() {
		cell := strings.TrimSpace(sub.seq(2, depth+1))
		row = append(row, cell)
		switch {
		case !sub.more():
		case sub.s[sub.i] == '&':
			sub.i++
			continue
		default: // \\
			sub.i += 2
		}
		rows = append(rows, row)
		row = nil
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	sep := "  "
	if name == "cases" || name == "aligned" || name == "align" || name == "gathered" || name == "split" {
		sep = "   "
	}
	var lines []string
	for _, r := range rows {
		line := strings.Join(r, sep)
		if name == "aligned" || name == "align" || name == "split" {
			line = strings.Join(r, " ")
		}
		lines = append(lines, open+" "+line+" "+closeB)
	}
	if name == "cases" {
		for i := range lines {
			lines[i] = "{ " + strings.TrimSpace(strings.TrimPrefix(lines[i], "{"))
		}
	}
	if !p.display {
		for i, l := range lines {
			lines[i] = strings.TrimSpace(l)
		}
		return strings.Join(lines, "; ")
	}
	return "\n" + strings.Join(lines, "\n") + "\n"
}
