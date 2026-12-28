package mdtext

import (
	"regexp"
	"strings"
	"testing"
	"unicode"
)

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

func plain(text string, w int) []string {
	return Render(text, Options{Width: w})
}

func joined(text string, w int) string { return strings.Join(plain(text, w), "\n") }

func TestInline(t *testing.T) {
	cases := []struct{ in, want string }{
		{"**bold** and *it* and ~~gone~~", "bold and it and ~gone~"},
		{"`a*b*c` stays", "`a*b*c` stays"},
		{"snake_case_name is not italic", "snake_case_name is not italic"},
		{"2 * 3 * 4", "2 * 3 * 4"},
		{`\*not italic\*`, "*not italic*"},
		{"[text](https://example.org/x)", "text (https://example.org/x)"},
		{"[https://a.b/c](https://a.b/c)", "https://a.b/c"},
		{"see https://example.org/a, ok", "see https://example.org/a, ok"},
		{"<https://example.org>", "https://example.org"},
		{"[b]bold[/b] [i]it[/i] [url=https://x.y]site[/url]", "bold it site (https://x.y)"},
		{"<b>bold</b> <i>it</i>", "bold it"},
		{"==hi==", "=hi="},
		{"||secret||", "▒▒▒▒▒▒"},
		{"price is $5 and $6", "price is $5 and $6"},
		{"area $x^2$ ok", "area x² ok"},
		{`inline \(\alpha\) here`, "inline α here"},
		{"***both***", "both"},
		{"![cat](https://x.y/c.png)", "[image: cat] (https://x.y/c.png)"},
		{"unclosed **bold", "unclosed **bold"},
		{"a < b > c", "a < b > c"},
	}
	for _, c := range cases {
		if got := joined(c.in, 80); got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
}

func TestBlocks(t *testing.T) {
	text := "# Title\n- one\n- two\n  more\n  - nested\n1. first\n2. second\n- [ ] todo\n- [x] done\n> quote\n> more\n---\n```go\nfmt.Println(\"x\")\n```"
	got := joined(text, 40)
	for _, want := range []string{"Title", "• one", "• two", "  more", "  ◦ nested", "1. first", "2. second", "☐ todo", "☑ done", "│ quote", "│ more", "── go ──", `  fmt.Println("x")`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// Markup inside code is not parsed.
	if g := joined("```\n**x** $y$\n```", 40); !strings.Contains(g, "**x** $y$") {
		t.Errorf("code block parsed: %q", g)
	}
}

func TestTable(t *testing.T) {
	got := joined("| a | b |\n|---|--:|\n| 1 | 22 |", 40)
	want := "┌───┬────┐\n│ a │  b │\n├───┼────┤\n│ 1 │ 22 │\n└───┴────┘"
	if got != want {
		t.Errorf("table:\n%s\nwant:\n%s", got, want)
	}
	// Too narrow for a grid: falls back to lines.
	if g := joined("| aaaaaaaaaaaa | bbbbbbbbbbbbb |\n|---|---|\n| 1 | 2 |", 20); strings.Contains(g, "┌") {
		t.Errorf("grid in a narrow window: %q", g)
	}
}

func TestMath(t *testing.T) {
	got := joined("$$\n\\frac{1}{2} + \\sqrt{x}\n$$", 40)
	if !strings.Contains(got, "½ + √x") {
		t.Errorf("display math: %q", got)
	}
	if g := joined("$$a^2$$", 40); !strings.Contains(g, "a²") {
		t.Errorf("one-line display: %q", g)
	}
	if g := joined("\\[ \\alpha \\]", 40); !strings.Contains(g, "α") {
		t.Errorf("bracket display: %q", g)
	}
	// An unterminated block is shown as text.
	if g := joined("$$ never closed", 40); !strings.Contains(g, "never closed") {
		t.Errorf("open math block: %q", g)
	}
}

func TestWidth(t *testing.T) {
	text := "word " + strings.Repeat("long", 30) + " **bold text that wraps** 日本語日本語日本語日本語日本語 \n- " + strings.Repeat("item ", 20)
	for _, w := range []int{8, 10, 20, 33, 80} {
		for _, color := range []bool{false, true} {
			for _, l := range Render(text, Options{Width: w, Color: color}) {
				if got := width(sgr.ReplaceAllString(l, "")); got > w {
					t.Fatalf("width %d: line of %d columns: %q", w, got, l)
				}
			}
		}
	}
}

func TestColorOnlyOurEscapes(t *testing.T) {
	evil := "\x1b[31mred\x1b[0m \x1b]0;title\x07 **bold** \u202e text\x00"
	for _, l := range Render(evil, Options{Width: 40, Color: true}) {
		rest := sgr.ReplaceAllString(l, "")
		for _, r := range rest {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) && r != '\u200d' {
				t.Fatalf("control rune %U in %q", r, l)
			}
		}
	}
	got := Render("**bold**", Options{Width: 40, Color: true})
	if len(got) != 1 || got[0] != "\x1b[1mbold\x1b[0m" {
		t.Errorf("colour: %q", got)
	}
}

func TestSpoilers(t *testing.T) {
	if g := Render("||ab||", Options{Width: 20}); g[0] != "▒▒" {
		t.Errorf("hidden: %q", g)
	}
	if g := Render("||ab||", Options{Width: 20, Spoilers: true}); g[0] != "ab" {
		t.Errorf("shown: %q", g)
	}
}

func TestNarrow(t *testing.T) {
	for _, in := range []string{"```0000000000\nx\n```", "123456789. item item item", "        - deep item item item", "> > > > > quote quote"} {
		for _, l := range plain(in, 8) {
			if width(l) > 8 {
				t.Errorf("%q: line of %d columns: %q", in, width(l), l)
			}
		}
	}
}

func TestLineBreaksKept(t *testing.T) {
	if got := plain("one\ntwo\n\n\n\nthree<br>four", 40); strings.Join(got, "|") != "one|two||three|four" {
		t.Errorf("%q", got)
	}
}

func TestLimits(t *testing.T) {
	// Pathological input ends quickly and stays bounded.
	for _, in := range []string{strings.Repeat("*a ", 5000), strings.Repeat("[", 5000), strings.Repeat("`", 5000),
		strings.Repeat("> ", 2000) + "x", strings.Repeat("$", 3000), strings.Repeat("<b>", 3000), strings.Repeat("- ", 5000),
		strings.Repeat("|a", 3000) + "\n" + strings.Repeat("|-", 3000), strings.Repeat("**", 4000)} {
		if got := Render(in, Options{Width: 40, Color: true}); len(got) > maxLines {
			t.Fatalf("%d lines", len(got))
		}
	}
}

func FuzzRender(f *testing.F) {
	for _, s := range []string{"**a** *b* `c`", "# h\n- x\n> q", "| a | b |\n|-|-|\n| 1 | 2 |", "$x^2$ $$y$$", "[a](b) <b>c</b> [b]d[/b]", "```\ncode", "||s|| ==m== ~~x~~ ++u++"} {
		f.Add(s, 20)
	}
	f.Fuzz(func(t *testing.T, s string, w int) {
		w = 8 + (w%80+80)%80
		for _, color := range []bool{false, true} {
			for _, l := range Render(s, Options{Width: w, Color: color}) {
				rest := sgr.ReplaceAllString(l, "")
				for _, r := range rest {
					if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) && r != '\u200d' {
						t.Fatalf("control rune %U in %q", r, l)
					}
				}
				if width(rest) > w+1 { // a lone double-width rune may overflow a 1-column room
					t.Fatalf("width %d > %d: %q", width(rest), w, l)
				}
			}
		}
	})
}
