package tui

import (
	"regexp"
	"strings"
)

const (
	gray          = "\x1b[90m"
	brightRed     = "\x1b[91m"
	brightGreen   = "\x1b[92m"
	brightYellow  = "\x1b[93m"
	brightBlue    = "\x1b[94m"
	brightMagenta = "\x1b[95m"
	brightCyan    = "\x1b[96m"
)

var (
	// "NODE", "SPEED (stream data)", "PEERS: 3 (...)"
	heading = regexp.MustCompile(`^\s{0,2}[A-Z]{3,}( [A-Z]+)*( \(.*\)|: \d+.*)?$`)
	// "    /add <name> <id>   description"
	command = regexp.MustCompile(`^(\s+)(/\S+(?: \S+)*?)(\s{2,}.*)$`)
	// "[OK] text"
	tag = regexp.MustCompile(`^(\s*)(\[[A-Z]+\])(.*)$`)
	// "  Uptime:   value"
	label = regexp.MustCompile(`^(\s*)([A-Za-z][A-Za-z0-9 ()]{0,24}:)( .*)$`)
	// Arrows, on/off words and peer tags inside a line.
	token = regexp.MustCompile(`↓|↑|\b(?:on|off|online|offline|delivered|queued|failed|gramium|relay|dht)\b`)
)

var tokenColor = map[string]string{
	"↓": brightGreen, "↑": brightMagenta,
	"on": brightGreen, "online": brightGreen, "delivered": brightGreen,
	"off": brightRed, "offline": brightRed, "failed": brightRed,
	"queued": brightYellow, "relay": brightYellow, "gramium": brightCyan, "dht": brightBlue,
}

var tagColor = map[string]string{
	"[OK]": brightGreen, "[ERROR]": brightRed, "[WARNING]": brightYellow, "[WARN]": brightYellow,
	"[QUEUED]": brightYellow, "[INFO]": brightCyan, "[ID]": brightMagenta,
}

// Highlight colours the parts of one already sanitized line. Only escapes are added.
func Highlight(line string) string {
	paint := func(color, s string) string { return color + s + reset }
	tokens := func(s string) string {
		return token.ReplaceAllStringFunc(s, func(t string) string { return paint(tokenColor[t], t) })
	}
	switch trimmed := strings.TrimSpace(line); {
	case heading.MatchString(line):
		return paint(bold+brightMagenta, line)
	case strings.HasPrefix(trimmed, "+ "), strings.HasPrefix(trimmed, "[ONLINE]"):
		return paint(brightGreen, line)
	case strings.HasPrefix(trimmed, "- /"), strings.HasPrefix(trimmed, "[OFFLINE]"):
		return paint(brightRed, line)
	}
	if m := command.FindStringSubmatch(line); m != nil {
		return m[1] + paint(brightYellow, m[2]) + m[3]
	}
	if m := tag.FindStringSubmatch(line); m != nil {
		color := tagColor[m[2]]
		if color == "" {
			color = brightBlue
		}
		return m[1] + paint(bold+color, m[2]) + m[3]
	}
	if m := label.FindStringSubmatch(line); m != nil {
		return m[1] + paint(brightCyan, m[2]) + tokens(m[3])
	}
	return tokens(line)
}

// line colours a row: an explicit style wins, plain rows are highlighted.
func (a *App) line(c cell) string {
	switch {
	case !a.color || c.raw:
		return c.text
	case c.style == "":
		return Highlight(c.text)
	}
	return a.paint(c.style, c.text)
}

var markColor = map[string]string{
	"delivered": brightGreen, "queued": brightYellow, "failed": brightRed, "unconfirmed": brightBlue,
}

// head is the "time name (mark)" row above a message.
func (a *App) head(at, who, style, mark string) cell {
	if !a.color {
		if mark != "" {
			mark = " (" + mark + ")"
		}
		return cell{text: at + " " + who + mark}
	}
	text := gray + at + reset + " " + style + bold + who + reset
	if mark != "" {
		text += " " + markColor[mark] + "(" + mark + ")" + reset
	}
	return cell{text: text, raw: true}
}

// statusBar is the top row: a blue bar with a colour for every field.
func (a *App) statusBar(title string, status []string, w int) string {
	plain := make([]string, len(status))
	for i, s := range status {
		plain[i] = sanitize(s)
	}
	right := strings.Join(plain, " · ") + " "
	gap := max(w-width(title)-width(right), 1)
	full := title + strings.Repeat(" ", gap) + right
	if !a.color || width(full) > w {
		return a.bar(fit(full, w))
	}
	colors := []string{brightYellow, brightCyan, brightMagenta, brightGreen}
	for i, s := range plain {
		color := colors[i%len(colors)]
		if strings.HasPrefix(s, "0 ") {
			color = brightRed
		}
		plain[i] = color + s
	}
	return barBG + bold + title + strings.Repeat(" ", gap) + strings.Join(plain, "\x1b[97m · ") + " " + reset
}

// hints colours the key names in the bottom row. It is applied after fitting the width.
var keys = regexp.MustCompile(`Tab|Esc|↑↓|PgUp/PgDn|PgDn|Ctrl\+C|/help`)

func (a *App) hints(s string) string {
	if !a.color {
		return s
	}
	return gray + keys.ReplaceAllStringFunc(s, func(k string) string { return brightYellow + k + gray }) + reset
}
