package texmath

import (
	"strings"
	"testing"
	"unicode"
)

func TestConvert(t *testing.T) {
	cases := []struct{ in, want string }{
		{`\alpha + \beta = \gamma`, "α + β = γ"},
		{`x^2 + y_1`, "x² + y₁"},
		{`x^{10}`, "x¹⁰"},
		{`a_{ij}`, "aᵢⱼ"},
		{`e^{i\pi} + 1 = 0`, "e^(iπ) + 1 = 0"},
		{`x^{q}`, "x^q"},
		{`\frac{1}{2}`, "½"},
		{`\frac{a+b}{c}`, "(a+b)/c"},
		{`\sqrt{x}`, "√x"},
		{`\sqrt{x+1}`, "√(x+1)"},
		{`\sqrt[3]{8}`, "∛8"},
		{`\sum_{i=1}^{n} i`, "∑ᵢ₌₁ⁿ i"},
		{`\int_0^\infty e^{-x}\,dx`, "∫₀^∞ e⁻ˣ dx"},
		{`\mathbb{R}^n`, "ℝⁿ"},
		{`\hat{x}`, "x\u0302"},
		{`\leq \geq \neq \approx`, "≤ ≥ ≠ ≈"},
		{`\to \Rightarrow`, "→ ⇒"},
		{`\left( x \right)`, "( x )"},
		{`\lim_{x \to 0} \sin x`, "lim ₓ → 0 sin x"},
		{`\unknown{x}`, `\unknown{x}`},
		{`\binom{n}{k}`, "C(n, k)"},
		{`\text{if } x`, "if x"},
		{`f'(x)`, "f′(x)"},
	}
	for _, c := range cases {
		got := Convert(c.in, false)
		if c.in == `\lim_{x \to 0} \sin x` {
			if !strings.Contains(got, "lim") || !strings.Contains(got, "→") {
				t.Errorf("%q -> %q", c.in, got)
			}
			continue
		}
		if got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMatrix(t *testing.T) {
	in := `\begin{pmatrix} a & b \\ c & d \end{pmatrix}`
	if got := Convert(in, false); got != "( a b ); ( c d )" {
		t.Errorf("inline: %q", got)
	}
	if got := Convert(in, true); got != "( a  b )\n( c  d )" {
		t.Errorf("display: %q", got)
	}
	if got := Convert(`\begin{cases} x & y \\ z & w \end{cases}`, true); !strings.HasPrefix(got, "{ x") {
		t.Errorf("cases: %q", got)
	}
	// A missing \end stays as it is.
	if got := Convert(`\begin{pmatrix} a`, false); !strings.Contains(got, "begin") {
		t.Errorf("open environment: %q", got)
	}
}

func TestInlineHasNoNewline(t *testing.T) {
	if got := Convert(`a \\ b`, false); got != "a b" {
		t.Errorf("%q", got)
	}
}

func TestOutputIsClean(t *testing.T) {
	for _, in := range []string{"\x1b[31mred\x1b[0m", "a\x00b", "\\alpha\u202eb", strings.Repeat("{", 5000), strings.Repeat(`\frac{`, 200)} {
		got := Convert(in, true)
		for _, r := range got {
			if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) && r != '\u200d') {
				t.Fatalf("control rune %U in %q", r, got)
			}
		}
	}
}

func TestDepthLimit(t *testing.T) {
	// Deep nesting ends without a crash or a hang.
	Convert(strings.Repeat(`\frac{`, 1000)+"x"+strings.Repeat("}{y}", 1000), false)
	Convert(strings.Repeat("^{", 3000), false)
}

func FuzzConvert(f *testing.F) {
	for _, s := range []string{`\frac{a}{b}`, `x^{2}_i`, `\begin{pmatrix}a&b\\c&d\end{pmatrix}`, `\sqrt[3]{x}`, `}{\\&^_`, `\left\{`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, d := range []bool{false, true} {
			got := Convert(s, d)
			for _, r := range got {
				if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) && r != '\u200d') {
					t.Fatalf("control rune %U", r)
				}
			}
		}
	})
}
