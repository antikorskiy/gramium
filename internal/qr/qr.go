// Package qr makes small QR codes (byte mode, error correction M, versions 1-10)
// and draws them with half-block characters.
package qr

import (
	"errors"
	"strings"
)

// Code is a square of modules; true is dark.
type Code struct {
	Size    int
	modules []bool
	fixed   []bool // function patterns, not masked
}

type version struct{ ec, blocks1, data1, blocks2, data2 int }

var versions = []version{
	{10, 1, 16, 0, 0}, {16, 1, 28, 0, 0}, {26, 1, 44, 0, 0}, {18, 2, 32, 0, 0}, {24, 2, 43, 0, 0},
	{16, 4, 27, 0, 0}, {18, 4, 31, 0, 0}, {22, 2, 38, 2, 39}, {22, 3, 36, 2, 37}, {26, 4, 43, 1, 44},
}

var alignments = [][]int{
	nil, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50},
}

// Encode returns the smallest code that holds text.
func Encode(text string) (*Code, error) {
	for i, v := range versions {
		capacity := v.blocks1*v.data1 + v.blocks2*v.data2
		countBits := 8
		if i+1 >= 10 {
			countBits = 16
		}
		if 4+countBits+8*len(text) > 8*capacity {
			continue
		}
		return build(i+1, v, codewords(text, countBits, capacity, v)), nil
	}
	return nil, errors.New("text is too long for a QR code")
}

// codewords packs the text, pads it, and interleaves data and error correction blocks.
func codewords(text string, countBits, capacity int, v version) []byte {
	var bits []bool
	put := func(value, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, value>>i&1 == 1)
		}
	}
	put(4, 4) // byte mode
	put(len(text), countBits)
	for i := 0; i < len(text); i++ {
		put(int(text[i]), 8)
	}
	put(0, min(4, 8*capacity-len(bits)))
	put(0, (8-len(bits)%8)%8)
	for pad := 0xec; len(bits) < 8*capacity; pad ^= 0xec ^ 0x11 {
		put(pad, 8)
	}
	data := make([]byte, capacity)
	for i, b := range bits {
		if b {
			data[i/8] |= 0x80 >> (i % 8)
		}
	}

	var blocks, checks [][]byte
	generator := rsGenerator(v.ec)
	for i := 0; i < v.blocks1+v.blocks2; i++ {
		n := v.data1
		if i >= v.blocks1 {
			n = v.data2
		}
		blocks = append(blocks, data[:n])
		checks = append(checks, rsRemainder(data[:n], generator))
		data = data[n:]
	}
	var out []byte
	for i := 0; i < max(v.data1, v.data2); i++ {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := 0; i < v.ec; i++ {
		for _, c := range checks {
			out = append(out, c[i])
		}
	}
	return out
}

// multiply works in GF(256) with the QR polynomial 0x11d.
func multiply(a, b byte) byte {
	var r int
	for i := 7; i >= 0; i-- {
		r = r<<1 ^ (r>>7)*0x11d
		r ^= int(b>>i&1) * int(a)
	}
	return byte(r)
}

// rsGenerator returns the coefficients after the leading 1, highest first.
func rsGenerator(degree int) []byte {
	g := make([]byte, degree)
	g[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range g {
			g[j] = multiply(g[j], root)
			if j+1 < len(g) {
				g[j] ^= g[j+1]
			}
		}
		root = multiply(root, 2)
	}
	return g
}

func rsRemainder(data, generator []byte) []byte {
	rem := make([]byte, len(generator))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i, g := range generator {
			rem[i] ^= multiply(g, factor)
		}
	}
	return rem
}

// Dark reports the module at column x, row y; outside the code is light.
func (c *Code) Dark(x, y int) bool {
	return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.modules[y*c.Size+x]
}

func (c *Code) set(x, y int, dark bool) {
	c.modules[y*c.Size+x], c.fixed[y*c.Size+x] = dark, true
}

func build(number int, v version, data []byte) *Code {
	size := 17 + 4*number
	c := &Code{Size: size, modules: make([]bool, size*size), fixed: make([]bool, size*size)}
	c.patterns(number)
	c.place(data)
	best, bestScore := 0, -1
	for mask := range 8 {
		c.apply(mask)
		c.format(mask)
		if score := c.penalty(); bestScore < 0 || score < bestScore {
			best, bestScore = mask, score
		}
		c.apply(mask) // XOR again restores the data
	}
	c.apply(best)
	c.format(best)
	return c
}

func (c *Code) patterns(number int) {
	for i := range c.Size {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	// Finder patterns with their light separators.
	for _, at := range [][2]int{{3, 3}, {c.Size - 4, 3}, {3, c.Size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := at[0]+dx, at[1]+dy
				if x >= 0 && y >= 0 && x < c.Size && y < c.Size {
					d := max(abs(dx), abs(dy))
					c.set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	positions := alignments[number-1]
	last := len(positions) - 1
	for i, x := range positions {
		for j, y := range positions {
			if i == 0 && j == 0 || i == 0 && j == last || i == last && j == 0 {
				continue // finder corners
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	c.format(0) // reserve the area
	if number >= 7 {
		rem := number
		for range 12 {
			rem = rem<<1 ^ (rem>>11)*0x1f25
		}
		bits := number<<12 | rem
		for i := range 18 {
			a, b := c.Size-11+i%3, i/3
			c.set(a, b, bits>>i&1 == 1)
			c.set(b, a, bits>>i&1 == 1)
		}
	}
}

// format writes error correction level M (00) and the mask number, twice.
func (c *Code) format(mask int) {
	rem := mask
	for range 10 {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (mask<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return bits>>i&1 == 1 }
	for i := 0; i <= 5; i++ {
		c.set(8, i, bit(i))
	}
	c.set(8, 7, bit(6))
	c.set(8, 8, bit(7))
	c.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, bit(i))
	}
	for i := range 8 {
		c.set(c.Size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, c.Size-15+i, bit(i))
	}
	c.set(8, c.Size-8, true)
}

// place fills the free modules in two-column zigzags from the bottom right.
func (c *Code) place(data []byte) {
	i := 0
	for right := c.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for row := range c.Size {
			y := row
			if (right+1)&2 == 0 {
				y = c.Size - 1 - row
			}
			for _, x := range []int{right, right - 1} {
				if !c.fixed[y*c.Size+x] && i < 8*len(data) {
					c.modules[y*c.Size+x] = data[i/8]>>(7-i%8)&1 == 1
					i++
				}
			}
		}
	}
}

func (c *Code) apply(mask int) {
	for y := range c.Size {
		for x := range c.Size {
			var invert bool
			switch mask {
			case 0:
				invert = (x+y)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (x+y)%3 == 0
			case 4:
				invert = (x/3+y/2)%2 == 0
			case 5:
				invert = x*y%2+x*y%3 == 0
			case 6:
				invert = (x*y%2+x*y%3)%2 == 0
			case 7:
				invert = ((x+y)%2+x*y%3)%2 == 0
			}
			if i := y*c.Size + x; invert && !c.fixed[i] {
				c.modules[i] = !c.modules[i]
			}
		}
	}
}

// penalty scores how hard a mask is to scan; lower is better.
func (c *Code) penalty() int {
	score, dark := 0, 0
	for _, column := range []bool{false, true} {
		for a := range c.Size {
			var line strings.Builder
			for b := range c.Size {
				x, y := b, a
				if column {
					x, y = a, b
				}
				if c.Dark(x, y) {
					line.WriteByte('1')
				} else {
					line.WriteByte('0')
				}
			}
			s := line.String()
			run := 1
			for i := 1; i <= len(s); i++ {
				if i < len(s) && s[i] == s[i-1] {
					run++
					continue
				}
				if run >= 5 {
					score += run - 2
				}
				run = 1
			}
			for i := 0; i+11 <= len(s); i++ {
				if w := s[i : i+11]; w == "10111010000" || w == "00001011101" {
					score += 40
				}
			}
		}
	}
	for y := range c.Size {
		for x := range c.Size {
			if c.Dark(x, y) {
				dark++
			}
			if x+1 < c.Size && y+1 < c.Size {
				d := c.Dark(x, y)
				if c.Dark(x+1, y) == d && c.Dark(x, y+1) == d && c.Dark(x+1, y+1) == d {
					score += 3
				}
			}
		}
	}
	total := c.Size * c.Size
	return score + abs(dark*20-total*10)/total*10
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

const quiet = 2

// Lines draws the code, two module rows per text line. With inkIsDark the characters
// are the dark modules (black text on white); otherwise they are the light ones,
// for a light-on-dark terminal without colours.
func (c *Code) Lines(inkIsDark bool) []string {
	var out []string
	for y := -quiet; y < c.Size+quiet; y += 2 {
		var line strings.Builder
		for x := -quiet; x < c.Size+quiet; x++ {
			top, bottom := c.Dark(x, y) == inkIsDark, c.Dark(x, y+1) == inkIsDark
			switch {
			case top && bottom:
				line.WriteRune('█')
			case top:
				line.WriteRune('▀')
			case bottom:
				line.WriteRune('▄')
			default:
				line.WriteByte(' ')
			}
		}
		out = append(out, line.String())
	}
	return out
}
