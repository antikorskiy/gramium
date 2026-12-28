package mdtext

import (
	"strings"
	"unicode/utf8"

	"gramium/internal/texmath"
)

func isPunct(c byte) bool {
	return c > ' ' && c < 0x7f && !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z')
}

func isWord(c byte) bool {
	return c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// closer finds the next delim at or after from that closes an opening one.
func closer(s string, from int, delim string, boundary bool) int {
	if from >= len(s) || s[from] == ' ' {
		return -1
	}
	single := len(delim) == 1
	for k := from; k+len(delim) <= len(s); k++ {
		switch {
		case s[k] == '\\':
			k++
		case single && s[k] == delim[0] && k+1 < len(s) && s[k+1] == delim[0]:
			k++ // a doubled delimiter belongs to something nested
		case s[k] == delim[0] && strings.HasPrefix(s[k:], delim) && k > from && s[k-1] != ' ':
			if boundary && k+len(delim) < len(s) && isWord(s[k+len(delim)]) {
				continue
			}
			return k
		}
	}
	return -1
}

var htmlTags = map[string]attr{
	"b": bold, "strong": bold, "i": italic, "em": italic, "u": underline, "ins": underline, "s": strike,
	"del": strike, "strike": strike, "code": code, "tt": code, "mark": mark, "spoiler": spoiler,
}

var bbTags = map[string]attr{
	"b": bold, "i": italic, "u": underline, "s": strike, "code": code, "mark": mark, "spoiler": spoiler, "quote": dim,
}

// inline parses one source line into styled runs.
func (r *renderer) inline(s string, a attr, depth int) []run {
	if len(s) > maxLineByte || depth > maxDepth {
		return []run{{s, a}}
	}
	var out []run
	var buf strings.Builder
	flush := func() {
		if buf.Len() > 0 {
			out = append(out, run{buf.String(), a})
			buf.Reset()
		}
	}
	add := func(rs ...run) {
		flush()
		out = append(out, rs...)
	}
	wrapMark := func(open, close string, inner []run) []run {
		if r.o.Color || open == "" {
			return inner
		}
		return append(append([]run{{open, a}}, inner...), run{close, a})
	}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\\' && strings.HasPrefix(s[i:], `\(`):
			if j := strings.Index(s[i+2:], `\)`); j > 0 {
				add(run{texmath.Convert(s[i+2:i+2+j], false), a | math})
				i += j + 4
				continue
			}
			buf.WriteByte(s[i+1])
			i += 2
		case c == '\\' && i+1 < len(s) && isPunct(s[i+1]):
			buf.WriteByte(s[i+1])
			i += 2
		case c == '`':
			n := 1
			for i+n < len(s) && s[i+n] == '`' {
				n++
			}
			end := -1
			for k := i + n; k < len(s); k++ {
				if s[k] != '`' {
					continue
				}
				m := 1
				for k+m < len(s) && s[k+m] == '`' {
					m++
				}
				if m == n {
					end = k
					break
				}
				k += m - 1
			}
			if end < 0 {
				buf.WriteString(s[i : i+n])
				i += n
				continue
			}
			body := s[i+n : end]
			if len(body) > 2 && body[0] == ' ' && body[len(body)-1] == ' ' {
				body = body[1 : len(body)-1]
			}
			add(wrapMark("`", "`", []run{{body, a | code}})...)
			i = end + n
		case c == '$':
			dd := strings.HasPrefix(s[i:], "$$")
			open := 1
			if dd {
				open = 2
			}
			if i+open < len(s) && s[i+open] != ' ' && (dd || s[i+1] != '$') {
				end := -1
				delim := s[i : i+open]
				for k := i + open; k+open <= len(s); k++ {
					if s[k] == '\\' {
						k++
						continue
					}
					if strings.HasPrefix(s[k:], delim) && s[k-1] != ' ' && (k+open >= len(s) || s[k+open] < '0' || s[k+open] > '9') {
						end = k
						break
					}
				}
				if end > i+open {
					add(run{texmath.Convert(s[i+open:end], false), a | math})
					i = end + open
					continue
				}
			}
			buf.WriteByte(c)
			i++
		case c == '*' || c == '_':
			n := 1
			for i+n < len(s) && s[i+n] == c && n < 3 {
				n++
			}
			boundary := c == '_'
			if boundary && i > 0 && isWord(s[i-1]) {
				buf.WriteString(s[i : i+n])
				i += n
				continue
			}
			delim := strings.Repeat(string(c), n)
			if k := closer(s, i+n, delim, boundary); k > 0 && depth < maxDepth {
				at := map[int]attr{1: italic, 2: bold, 3: bold | italic}[n]
				mk := map[int]string{1: "", 2: "", 3: ""}[n]
				add(wrapMark(mk, mk, r.inline(s[i+n:k], a|at, depth+1))...)
				i = k + n
				continue
			}
			buf.WriteString(delim)
			i += n
		case c == '~' && strings.HasPrefix(s[i:], "~~"), c == '|' && strings.HasPrefix(s[i:], "||"),
			c == '=' && strings.HasPrefix(s[i:], "=="), c == '+' && strings.HasPrefix(s[i:], "++"):
			delim := s[i : i+2]
			at := map[string]attr{"~~": strike, "||": spoiler, "==": mark, "++": underline}[delim]
			if k := closer(s, i+2, delim, false); k > 0 && depth < maxDepth {
				mk := map[string]string{"~~": "~", "==": "=", "||": "", "++": ""}[delim]
				add(wrapMark(mk, mk, r.inline(s[i+2:k], a|at, depth+1))...)
				i = k + 2
				continue
			}
			buf.WriteString(delim)
			i += 2
		case c == '!' && i+1 < len(s) && s[i+1] == '[':
			if text, url, n, ok := mdLink(s[i+1:]); ok {
				add(run{"[image: " + text + "]", a | dim}, run{" (" + url + ")", a | link})
				i += 1 + n
				continue
			}
			buf.WriteByte(c)
			i++
		case c == '[':
			if rs, n, ok := r.bbcode(s[i:], a, depth); ok {
				add(rs...)
				i += n
				continue
			}
			if text, url, n, ok := mdLink(s[i:]); ok {
				if text == url || text == "" {
					add(run{url, a | link})
				} else {
					add(append(r.inline(text, a|link, depth+1), run{" (" + url + ")", a | dim})...)
				}
				i += n
				continue
			}
			buf.WriteByte(c)
			i++
		case c == '<':
			if rs, n, ok := r.html(s[i:], a, depth); ok {
				add(rs...)
				i += n
				continue
			}
			buf.WriteByte(c)
			i++
		case c == 'h' && (strings.HasPrefix(s[i:], "http://") || strings.HasPrefix(s[i:], "https://")) && (i == 0 || !isWord(s[i-1])):
			j := i
			for j < len(s) && s[j] > ' ' && s[j] != '<' && s[j] != '>' && s[j] != '"' {
				j++
			}
			for j > i && strings.IndexByte(".,;:!?)]'", s[j-1]) >= 0 {
				j--
			}
			if j-i > len("https://") {
				add(run{s[i:j], a | link})
				i = j
				continue
			}
			buf.WriteByte(c)
			i++
		default:
			if c < utf8.RuneSelf {
				buf.WriteByte(c)
				i++
				continue
			}
			_, n := utf8.DecodeRuneInString(s[i:])
			buf.WriteString(s[i : i+n])
			i += n
		}
	}
	flush()
	return out
}

// mdLink reads "[text](url)" at the start of s.
func mdLink(s string) (text, url string, n int, ok bool) {
	depth := 0
	end := -1
	for k := 0; k < len(s); k++ {
		switch s[k] {
		case '\\':
			k++
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				end = k
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 || end+1 >= len(s) || s[end+1] != '(' {
		return "", "", 0, false
	}
	open := 0
	for k := end + 1; k < len(s); k++ {
		switch s[k] {
		case '(':
			open++
		case ')':
			open--
			if open == 0 {
				url = strings.TrimSpace(s[end+2 : k])
				if i := strings.IndexByte(url, ' '); i > 0 {
					url = url[:i] // drop the title
				}
				if url == "" || strings.ContainsAny(url, "\x00") {
					return "", "", 0, false
				}
				return s[1:end], url, k + 1, true
			}
		}
	}
	return "", "", 0, false
}

// bbcode reads [b]..[/b], [url=..]..[/url] and similar at the start of s.
func (r *renderer) bbcode(s string, a attr, depth int) ([]run, int, bool) {
	close := strings.IndexByte(s, ']')
	if close < 2 || close > 100 {
		return nil, 0, false
	}
	tag := strings.ToLower(s[1:close])
	arg := ""
	if eq := strings.IndexByte(tag, '='); eq > 0 {
		tag, arg = tag[:eq], s[1+eq+1:close]
	}
	endTok := "[/" + tag + "]"
	k := strings.Index(strings.ToLower(s[close+1:]), endTok)
	if k < 0 {
		return nil, 0, false
	}
	inner := s[close+1 : close+1+k]
	n := close + 1 + k + len(endTok)
	if tag == "url" {
		url := arg
		if url == "" {
			url = strings.TrimSpace(inner)
		}
		if url == "" || strings.ContainsAny(url, " \n") {
			return nil, 0, false
		}
		if arg == "" || strings.TrimSpace(inner) == url {
			return []run{{url, a | link}}, n, true
		}
		return append(r.inline(inner, a|link, depth+1), run{" (" + url + ")", a | dim}), n, true
	}
	at, ok := bbTags[tag]
	if !ok || arg != "" {
		return nil, 0, false
	}
	if tag == "code" {
		return []run{{inner, a | code}}, n, true
	}
	return r.inline(inner, a|at, depth+1), n, true
}

// html reads <b>..</b>, <br> and <https://autolink> at the start of s.
func (r *renderer) html(s string, a attr, depth int) ([]run, int, bool) {
	close := strings.IndexByte(s, '>')
	if close < 2 || close > 200 {
		return nil, 0, false
	}
	tag := strings.ToLower(strings.TrimSpace(s[1:close]))
	if strings.HasPrefix(tag, "http://") || strings.HasPrefix(tag, "https://") || strings.HasPrefix(tag, "mailto:") {
		if strings.ContainsAny(tag, " <") {
			return nil, 0, false
		}
		return []run{{s[1:close], a | link}}, close + 1, true
	}
	switch strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(tag, "/")), " ") {
	case "br":
		return []run{{"\n", a}}, close + 1, true
	}
	at, ok := htmlTags[tag]
	if !ok {
		return nil, 0, false
	}
	endTok := "</" + tag + ">"
	k := strings.Index(strings.ToLower(s[close+1:]), endTok)
	if k < 0 {
		return nil, 0, false
	}
	inner := s[close+1 : close+1+k]
	n := close + 1 + k + len(endTok)
	if tag == "code" || tag == "tt" {
		return []run{{inner, a | at}}, n, true
	}
	return r.inline(inner, a|at, depth+1), n, true
}
