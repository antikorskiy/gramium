package tui

import (
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"gramium/internal/mdtext"
	"gramium/internal/safe"
)

const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	dim     = "\x1b[2m"
	inverse = "\x1b[7m"
	red     = "\x1b[31m"
	green   = "\x1b[32m"
	yellow  = "\x1b[33m"
	blue    = "\x1b[34m"
	magenta = "\x1b[35m"
	cyan    = "\x1b[36m"
	barBG   = "\x1b[44;97m"
)

var styleColor = map[Style]string{Info: cyan, Good: green, Warn: yellow, Bad: red, Dim: dim, QR: "\x1b[30;107m"}

var nameColors = []string{cyan, magenta, yellow, green, blue,
	brightCyan, brightMagenta, brightYellow, brightGreen, brightBlue}

func nameColor(id string) string {
	h := fnv.New32a()
	h.Write([]byte(id))
	return nameColors[h.Sum32()%uint32(len(nameColors))]
}

// paint wraps already sanitized text in a colour.
func (a *App) paint(style, text string) string {
	if !a.color || style == "" {
		return text
	}
	return style + text + reset
}

// bar paints a highlighted row; without colour it uses inverse video.
func (a *App) bar(text string) string {
	if !a.color {
		return inverse + text + reset
	}
	return barBG + bold + text + reset
}

// sanitize is the last line of defence against terminal escapes in any text.
func sanitize(s string) string { return safe.Text(s, 1<<16) }

type cell struct {
	style, text string
	raw         bool // text already carries its colours
}

// rows wraps one console line. A wrapped QR code cannot be scanned, so it is replaced.
func rows(l logLine, w int) []cell {
	text := sanitize(l.text)
	if l.style == QR {
		if width(text) > w {
			return []cell{{style: yellow, text: "Widen the window to see the QR code"}}
		}
		return []cell{{style: styleColor[QR], text: text}}
	}
	var out []cell
	for _, part := range wrap(text, w) {
		out = append(out, cell{style: styleColor[l.style], text: part})
	}
	return out
}

// pinned shows the full ID of an unknown sender above the conversation.
func (a *App) pinned(w int) []cell {
	for _, c := range a.contacts {
		if c.ID != a.current || !c.Unknown || c.ID == "" {
			continue
		}
		lines := []cell{{style: brightYellow, text: "Unknown sender. Full ID:"}}
		for _, part := range wrap(sanitize(c.ID), w) {
			lines = append(lines, cell{style: brightYellow + bold, text: part})
		}
		return append(lines, cell{style: gray, text: "Save: /add <name>"})
	}
	return nil
}

func (a *App) body(w, h int) []cell {
	top := a.pinned(w)
	if len(top) >= h {
		top = top[:h-1]
	}
	h -= len(top)
	var lines []cell
	if a.current == metricsView {
		for _, l := range a.metrics {
			for _, part := range wrap(sanitize(l.Text), w) {
				lines = append(lines, cell{style: styleColor[l.Style], text: part})
			}
		}
		if len(lines) == 0 {
			lines = []cell{{style: gray, text: "Loading…"}}
		}
		a.scroll = min(a.scroll, max(len(lines)-h, 0))
		lines = lines[a.scroll:min(a.scroll+h, len(lines))]
		for len(lines) < h {
			lines = append(lines, cell{})
		}
		return lines
	}
	if a.current == profileView {
		lines = append(lines, cell{style: gray, text: "↑/↓ choose · Enter or click copies the value · Alt+1: console"}, cell{})
		a.profileStart, a.profileEnd = a.profileStart[:0], a.profileEnd[:0]
		for i, f := range a.profile {
			a.profileStart = append(a.profileStart, len(lines))
			label, style := sanitize(f.Label), brightBlue
			if i == a.profSel {
				label, style = "▶ "+label, bold+brightCyan
			}
			lines = append(lines, cell{style: style, text: label})
			for _, part := range wrapHard(sanitize(f.Value), w-2) {
				lines = append(lines, cell{style: map[bool]string{true: inverse}[i == a.profSel], text: "  " + part})
			}
			a.profileEnd = append(a.profileEnd, len(lines))
			lines = append(lines, cell{})
		}
		if len(a.profile) == 0 {
			lines = []cell{{style: gray, text: "Loading…"}}
		}
		a.scroll = min(a.scroll, max(len(lines)-h, 0))
		lines = lines[a.scroll:min(a.scroll+h, len(lines))]
		for len(lines) < h {
			lines = append(lines, cell{})
		}
		return lines
	}
	if a.current == "" {
		for _, l := range a.log {
			lines = append(lines, rows(l, w)...)
		}
	} else {
		name := a.name(a.current)
		day := ""
		// Command output is interleaved with the messages by time.
		var notes []logLine
		for _, l := range a.log {
			if l.view == a.current && !l.at.Before(a.openedAt) {
				notes = append(notes, l)
			}
		}
		flush := func(before time.Time) {
			for len(notes) > 0 && (before.IsZero() || notes[0].at.Before(before)) {
				lines = append(lines, rows(notes[0], w)...)
				notes = notes[1:]
			}
		}
		for _, m := range a.messages {
			flush(m.Time)
			if d := m.Time.Format("02 Jan 2006"); d != day {
				day = d
				lines = append(lines, cell{style: brightBlue, text: "── " + d + " ──"})
			}
			who, style := name, nameColor(a.current)
			if m.Who != "" {
				who, style = m.Who, nameColor(m.Who)
			}
			if m.Outgoing {
				who, style = "you", brightGreen
			}
			lines = append(lines, a.head(m.Time.Format("15:04"), sanitize(who), style, m.Mark))
			if a.markdown {
				for _, part := range mdtext.Render(m.Text, mdtext.Options{Width: w - 2, Color: a.color, Spoilers: a.spoilers}) {
					lines = append(lines, cell{text: "  " + part, raw: true})
				}
				continue
			}
			for _, part := range wrap(sanitize(m.Text), w-2) {
				lines = append(lines, cell{text: "  " + part})
			}
		}
		if len(a.messages) == 0 && len(notes) == 0 {
			lines = append(lines, cell{style: gray, text: "No messages yet. Type and press Enter."})
		}
		flush(time.Time{})
	}
	a.scroll = min(a.scroll, max(len(lines)-h, 0))
	if a.wantMore && a.scroll == max(len(lines)-h, 0) {
		a.wantMore = false
		if m, ok := a.backend.(interface{ More(id string) }); ok {
			go func(id string) { m.More(id); signal(a.refresh) }(a.current)
		}
	}
	end := len(lines) - a.scroll
	lines = lines[max(end-h, 0):end]
	for len(lines) < h {
		lines = append(lines, cell{})
	}
	return append(top, lines...)
}

func (a *App) name(id string) string {
	if id == metricsView {
		return "Metrics"
	}
	if id == profileView {
		return "Profile"
	}
	for _, c := range a.contacts {
		if c.ID == id {
			return c.Name
		}
	}
	return id
}

// sideEntries are the rows of the sidebar: the console, the metrics and the chats.
func (a *App) sideEntries() []Contact {
	return append([]Contact{{Name: "Console"}, {ID: metricsView, Name: "Metrics"}, {ID: profileView, Name: "Profile"}}, a.contacts...)
}

func (a *App) sidebar(w, h int) []string {
	total := 0
	for _, n := range a.unread {
		total += n
	}
	entries := a.sideEntries()
	selected := 0
	for i, c := range entries {
		if c.ID == a.current {
			selected = i
		}
	}
	first := max(selected-h+1, 0)
	a.sideFirst = first
	rows := make([]string, 0, h)
	for i := first; i < len(entries) && len(rows) < h; i++ {
		c := entries[i]
		mark, style := "● ", nameColor(c.ID)
		switch {
		case c.ID == "":
			mark, style = "▸ ", bold+brightCyan
		case c.ID == metricsView:
			mark, style = "◆ ", bold+brightMagenta
		case c.ID == profileView:
			mark, style = "◈ ", bold+brightYellow
		case c.Blocked:
			mark, style = "✕ ", red
		case c.Unknown:
			mark, style = "? ", yellow
		case c.Group:
			mark = "# "
		}
		if c.Pinned && c.ID != "" && !c.Blocked {
			mark = "★ "
		}
		label := mark + sanitize(c.Name)
		badge := ""
		if a.drafts[c.ID] != "" && c.ID != a.current && c.ID != "" {
			badge = " ✎"
		}
		if n := a.unread[c.ID]; c.ID != "" && n > 0 {
			badge += fmt.Sprintf(" %d", n)
		}
		row := fit(label, w-width(badge))
		if i == selected {
			rows = append(rows, a.paint(inverse+style, row+badge))
		} else {
			rows = append(rows, a.paint(style, row)+a.paint(red+bold, badge))
		}
	}
	for len(rows) < h {
		rows = append(rows, strings.Repeat(" ", w))
	}
	return rows
}

// render builds one complete frame. It overwrites lines instead of clearing, to avoid flicker.
func (a *App) render(w, h int) string {
	a.mu.Lock()
	defer a.mu.Unlock()

	var b strings.Builder
	b.WriteString("\x1b[?25l\x1b[H")
	if a.locked {
		b.WriteString("\x1b[2J")
		lines := []string{"Gramium is locked", "Press any key to unlock"}
		if a.lockNote != "" {
			lines = append(lines, a.lockNote)
		}
		if len(a.prompts) > 0 {
			label := sanitize(a.prompts[0].label)
			shown := strings.Repeat("*", len(a.input))
			if !a.prompts[0].secret {
				shown = string(a.input)
			}
			lines = append(lines, "", label+" "+sanitize(shown))
		}
		for i, l := range lines {
			fmt.Fprintf(&b, "\x1b[%d;%dH%s", max(h/2-1, 1)+i, max((w-width(l))/2, 1), l)
		}
		return b.String()
	}
	if w < 30 || h < 8 {
		b.WriteString("\x1b[2JWindow too small")
		return b.String()
	}
	side := min(max(w/4, 14), 28)
	if w < 50 {
		side = 0 // narrow terminals (phones) show only the conversation
	}
	a.w, a.h, a.side = w, h, side
	bodyW := w
	if side > 0 {
		bodyW = w - side - 3
	}
	bodyH := h - 3

	title := " Gramium"
	if a.current != "" {
		title += " › " + sanitize(a.name(a.current))
		for _, c := range a.contacts {
			if c.ID == a.current && c.Fingerprint != "" {
				title += "   key " + sanitize(c.Fingerprint)
				if c.Verified {
					title += " ✓"
				}
				if c.Emoji != "" {
					title += "  " + sanitize(c.Emoji)
				}
			}
		}
	}
	b.WriteString(a.statusBar(title, a.status, w))

	var left []string
	if side > 0 {
		left = a.sidebar(side, bodyH)
	}
	for i, line := range a.body(bodyW, bodyH) {
		fmt.Fprintf(&b, "\x1b[%d;1H", i+2)
		if side > 0 {
			b.WriteString(left[i])
			// An absolute column keeps the separator straight even if a width guess is wrong.
			fmt.Fprintf(&b, "\x1b[%dG%s ", side+2, a.paint(blue, "│"))
		}
		b.WriteString(a.line(line))
		b.WriteString("\x1b[K")
	}

	hint := " Tab/Alt+1-9: chats · Esc: console · ↑↓/PgUp/PgDn: scroll · Alt+↑↓: commands · F1: help · Ctrl+C: quit"
	if a.current == metricsView {
		hint = " ↑↓/PgUp/PgDn: scroll · updates every 2 s · Tab: chats"
	} else if a.flash != "" && time.Now().Before(a.flashUntil) {
		hint = " " + a.flash
	} else if a.current == profileView {
		hint = " ↑/↓ choose · Enter/click: copy · Ctrl+V pastes in the input line · Tab: chats"
	} else if a.scroll > 0 {
		hint = fmt.Sprintf(" ↑ %d lines below · PgDn or click here", a.scroll)
	} else if a.busy {
		hint = " working…"
	}
	fmt.Fprintf(&b, "\x1b[%d;1H%s\x1b[K", h-1, a.hints(fit(hint, w-1)))

	label, shown := "> ", a.input
	if len(a.prompts) > 0 {
		label = sanitize(a.prompts[0].label) + " "
		if a.prompts[0].secret {
			shown = []rune(strings.Repeat("•", len(a.input)))
		}
	}
	label = strings.TrimRight(fit(label, min(width(label), w/2)), "")
	room := w - width(label) - 1
	start := 0
	for width(string(shown[start:a.cursor])) > room {
		start++
	}
	visible := strings.TrimRight(fit(sanitizeInput(shown[start:]), room), " ")
	a.labelW, a.inputStart = width(label), start
	col := width(label) + width(string(shown[start:a.cursor])) + 1
	fmt.Fprintf(&b, "\x1b[%d;1H%s%s\x1b[K\x1b[%d;%dH\x1b[?25h", h, a.paint(a.promptColor(), label), visible, h, col)
	return b.String()
}

// sanitizeInput keeps one rune per input rune so that the cursor stays in place.
func sanitizeInput(rs []rune) string {
	out := make([]rune, len(rs))
	for i, r := range rs {
		if r == '\n' {
			out[i] = '⏎' // a line break typed with Alt+Enter
			continue
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			r = ' '
		}
		out[i] = r
	}
	return string(out)
}

// promptColor warns when the input line is a question, not a chat.
func (a *App) promptColor() string {
	if len(a.prompts) > 0 {
		return brightYellow + bold
	}
	return brightCyan + bold
}
