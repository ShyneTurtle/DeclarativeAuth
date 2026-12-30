// Package qr draws QR codes (ISO/IEC 18004), for enrolling authenticator
// apps. It does just what that takes: text as bytes, at error correction
// level M, which survives a poor screen or camera, in black on white.
package qr

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
)

// ErrTooLong is returned for text that doesn't fit in the largest QR code.
var ErrTooLong = errors.New("text too long for a QR code")

// PNG encodes text as an image, each module (black or white square) being
// scale pixels wide, with the white margin that scanners need.
func PNG(text string, scale int) ([]byte, error) {
	c, err := encode([]byte(text))
	if err != nil {
		return nil, err
	}
	const margin = 4
	side := (c.size + 2*margin) * scale
	img := image.NewPaletted(image.Rect(0, 0, side, side), color.Palette{color.White, color.Black})
	for y := range side {
		for x := range side {
			mx, my := x/scale-margin, y/scale-margin
			if mx >= 0 && my >= 0 && mx < c.size && my < c.size && c.dark[my][mx] {
				img.SetColorIndex(x, y, 1)
			}
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Per version (1 to 40), at level M: error correction bytes in each block, and
// number of blocks.
var (
	eccPerBlock = [41]int{0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28}
	blockCount  = [41]int{0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49}
)

// totalCodewords is how many bytes, data and error correction, a version holds.
func totalCodewords(version int) int {
	bits := (16*version+128)*version + 64
	if version >= 2 {
		n := version/7 + 2
		bits -= (25*n-10)*n - 55
		if version >= 7 {
			bits -= 36
		}
	}
	return bits / 8
}

func dataCodewords(version int) int {
	return totalCodewords(version) - eccPerBlock[version]*blockCount[version]
}

type code struct {
	version, size int
	dark          [][]bool
	// fixed marks the modules that aren't data, so aren't masked either.
	fixed [][]bool
}

func encode(text []byte) (*code, error) {
	version, lengthBits := 0, 8
	for v := 1; v <= 40 && version == 0; v++ {
		if v == 10 {
			lengthBits = 16
		}
		if 4+lengthBits+8*len(text) <= 8*dataCodewords(v) {
			version = v
		}
	}
	if version == 0 {
		return nil, ErrTooLong
	}

	var b bitBuffer
	b.add(0b0100, 4) // byte mode
	b.add(len(text), lengthBits)
	for _, c := range text {
		b.add(int(c), 8)
	}
	capacity := 8 * dataCodewords(version)
	b.add(0, min(4, capacity-b.n))
	b.add(0, (8-b.n%8)%8)
	for pad := 0xEC; b.n < capacity; pad ^= 0xEC ^ 0x11 {
		b.add(pad, 8)
	}

	c := newCode(version)
	c.placeData(interleave(b.bytes, version))
	best, lowest := 0, -1
	for mask := range 8 {
		c.applyMask(mask)
		c.placeFormat(mask)
		if p := c.penalty(); lowest < 0 || p < lowest {
			best, lowest = mask, p
		}
		c.applyMask(mask) // undo
	}
	c.applyMask(best)
	c.placeFormat(best)
	return c, nil
}

type bitBuffer struct {
	bytes []byte
	n     int
}

func (b *bitBuffer) add(value, bits int) {
	for i := bits - 1; i >= 0; i-- {
		if b.n%8 == 0 {
			b.bytes = append(b.bytes, 0)
		}
		b.bytes[b.n/8] |= byte(value>>i&1) << (7 - b.n%8)
		b.n++
	}
}

// interleave splits data into blocks, adds each one's error correction, and
// deals them out one byte of each block at a time, so that a stain on the
// image damages every block a little rather than one beyond repair.
func interleave(data []byte, version int) []byte {
	blocks, ecc := blockCount[version], eccPerBlock[version]
	short := len(data) / blocks // the last blocks hold one byte more
	longer := len(data) % blocks
	generator := rsGenerator(ecc)
	var parts, checks [][]byte
	for i := range blocks {
		n := short
		if i >= blocks-longer {
			n++
		}
		parts = append(parts, data[:n])
		checks = append(checks, rsRemainder(data[:n], generator))
		data = data[n:]
	}
	var out []byte
	for i := range short + 1 {
		for _, p := range parts {
			if i < len(p) {
				out = append(out, p[i])
			}
		}
	}
	for i := range ecc {
		for _, c := range checks {
			out = append(out, c[i])
		}
	}
	return out
}

// gfMul multiplies in GF(2^8) modulo x^8+x^4+x^3+x^2+1.
func gfMul(a, b byte) byte {
	p := 0
	for i := 7; i >= 0; i-- {
		p = p<<1 ^ (p>>7)*0x11D
		p ^= int(b>>i&1) * int(a)
	}
	return byte(p)
}

// rsGenerator is the product of (x - 2^i) for i < degree, highest power first
// and its leading 1 left out.
func rsGenerator(degree int) []byte {
	g := make([]byte, degree)
	g[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range g {
			g[j] = gfMul(g[j], root)
			if j+1 < degree {
				g[j] ^= g[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return g
}

func rsRemainder(data, generator []byte) []byte {
	r := make([]byte, len(generator))
	for _, b := range data {
		factor := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i := range r {
			r[i] ^= gfMul(generator[i], factor)
		}
	}
	return r
}

// newCode draws everything that depends on the version alone.
func newCode(version int) *code {
	c := &code{version: version, size: 17 + 4*version}
	c.dark, c.fixed = make([][]bool, c.size), make([][]bool, c.size)
	for i := range c.size {
		c.dark[i], c.fixed[i] = make([]bool, c.size), make([]bool, c.size)
	}
	for i := range c.size { // timing
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	// The three big squares, with their white border.
	for _, p := range [][2]int{{3, 3}, {c.size - 4, 3}, {3, c.size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				if x, y := p[0]+dx, p[1]+dy; x >= 0 && y >= 0 && x < c.size && y < c.size {
					d := max(abs(dx), abs(dy))
					c.set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	// The small ones, except where they would overlap those.
	positions := alignmentPositions(version)
	last := len(positions) - 1
	for i, x := range positions {
		for j, y := range positions {
			if i == 0 && j == 0 || i == 0 && j == last || i == last && j == 0 {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	c.placeFormat(0) // reserves the space
	if version >= 7 {
		r := version
		for range 12 {
			r = r<<1 ^ (r>>11)*0x1F25
		}
		bits := version<<12 | r
		for i := range 18 {
			a, b := c.size-11+i%3, i/3
			c.set(a, b, bits>>i&1 == 1)
			c.set(b, a, bits>>i&1 == 1)
		}
	}
	return c
}

func alignmentPositions(version int) []int {
	if version == 1 {
		return nil
	}
	n := version/7 + 2
	step := (version*8 + n*3 + 5) / (n*4 - 4) * 2
	p := make([]int, n)
	p[0] = 6
	for i, at := n-1, version*4+10; i > 0; i, at = i-1, at-step {
		p[i] = at
	}
	return p
}

func (c *code) set(x, y int, dark bool) {
	c.dark[y][x], c.fixed[y][x] = dark, true
}

// placeFormat writes the error correction level and mask, twice.
func (c *code) placeFormat(mask int) {
	data := 0b00<<3 | mask // 00 is level M
	r := data
	for range 10 {
		r = r<<1 ^ (r>>9)*0x537
	}
	bits := (data<<10 | r) ^ 0x5412
	bit := func(i int) bool { return bits>>i&1 == 1 }
	for i := range 6 {
		c.set(8, i, bit(i))
	}
	c.set(8, 7, bit(6))
	c.set(8, 8, bit(7))
	c.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, bit(i))
	}
	for i := range 8 {
		c.set(c.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, c.size-15+i, bit(i))
	}
	c.set(8, c.size-8, true) // always black
}

// eachDataModule visits the modules in the order data fills them: in pairs of
// columns from the right, alternately upwards and downwards.
func (c *code) eachDataModule(visit func(x, y int)) {
	for right := c.size - 1; right >= 1; right -= 2 {
		if right == 6 { // the vertical timing line
			right = 5
		}
		for i := range c.size {
			y := i
			if (right+1)&2 == 0 {
				y = c.size - 1 - i
			}
			for x := right; x > right-2; x-- {
				if !c.fixed[y][x] {
					visit(x, y)
				}
			}
		}
	}
}

func (c *code) placeData(data []byte) {
	i := 0
	c.eachDataModule(func(x, y int) {
		if i < 8*len(data) { // a few modules may be left over
			c.dark[y][x] = data[i/8]>>(7-i%8)&1 == 1
			i++
		}
	})
}

func masked(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

func (c *code) applyMask(mask int) {
	for y := range c.size {
		for x := range c.size {
			if !c.fixed[y][x] && masked(mask, x, y) {
				c.dark[y][x] = !c.dark[y][x]
			}
		}
	}
}

// penalty scores what makes a code hard to scan: long runs and blocks of one
// colour, anything resembling the corner squares, an uneven mix. Any mask
// would do, this is to pick the best.
func (c *code) penalty() int {
	total, black := 0, 0
	line := make([]bool, c.size)
	for i := range c.size {
		total += linePenalty(c.dark[i])
		for j := range c.size {
			line[j] = c.dark[j][i]
			if line[j] {
				black++
			}
			if i > 0 && j > 0 {
				d := c.dark[j][i]
				if d == c.dark[j-1][i] && d == c.dark[j][i-1] && d == c.dark[j-1][i-1] {
					total += 3
				}
			}
		}
		total += linePenalty(line)
	}
	percent := black * 100 / (c.size * c.size)
	return total + abs(percent-50)/5*10
}

func linePenalty(line []bool) int {
	total, run := 0, 0
	for i, dark := range line {
		if i > 0 && dark == line[i-1] {
			run++
		} else {
			run = 1
		}
		if run == 5 {
			total += 3
		} else if run > 5 {
			total++
		}
	}
	// Black/white in proportions 1:1:3:1:1, with 4 white on either side.
	const square = 0b1011101
	window := 0
	for i, dark := range line {
		window = window << 1 & 0x7FF
		if dark {
			window |= 1
		}
		if i >= 10 && (window == square<<4 || window == square) {
			total += 40
		}
	}
	return total
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
