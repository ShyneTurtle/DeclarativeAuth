package qr

import (
	"bytes"
	"errors"
	"fmt"
	"image/png"
	"strings"
	"testing"
)

// decode reads a code back the way a scanner does, without correcting errors
// but checking that there are none.
func decode(c *code) (string, error) {
	// The mask, from the format bits next to the top left square.
	format := 0
	for i := range 6 {
		if c.dark[i][8] {
			format |= 1 << i
		}
	}
	for i, at := range [][2]int{{8, 7}, {8, 8}, {7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8}} {
		if c.dark[at[1]][at[0]] {
			format |= 1 << (6 + i)
		}
	}
	format ^= 0x5412
	if level := format >> 13; level != 0 {
		return "", fmt.Errorf("level %b instead of M", level)
	}
	mask := format >> 10 & 7

	raw := make([]byte, totalCodewords(c.version))
	i := 0
	c.eachDataModule(func(x, y int) {
		if i < 8*len(raw) && c.dark[y][x] != masked(mask, x, y) {
			raw[i/8] |= 1 << (7 - i%8)
		}
		i++
	})

	blocks := make([][]byte, blockCount[c.version])
	data, long := dataCodewords(c.version), dataCodewords(c.version)%len(blocks)
	short := data / len(blocks)
	for i := range data {
		b := i % len(blocks)
		if i >= short*len(blocks) {
			b += len(blocks) - long
		}
		blocks[b] = append(blocks[b], raw[i])
	}
	var text []byte
	for b := range blocks {
		text = append(text, blocks[b]...)
		for i := data + b; i < len(raw); i += len(blocks) {
			blocks[b] = append(blocks[b], raw[i])
		}
		root := byte(1)
		for range eccPerBlock[c.version] {
			sum := byte(0)
			for _, v := range blocks[b] {
				sum = gfMul(sum, root) ^ v
			}
			if sum != 0 {
				return "", fmt.Errorf("block %d has errors", b)
			}
			root = gfMul(root, 2)
		}
	}
	if text[0]>>4 != 0b0100 {
		return "", fmt.Errorf("mode %b", text[0]>>4)
	}
	var shifted []byte // past the 4 bits of the mode
	for i := range len(text) - 1 {
		shifted = append(shifted, text[i]<<4|text[i+1]>>4)
	}
	n, from := int(shifted[0]), 1
	if c.version >= 10 {
		n, from = n<<8|int(shifted[1]), 2
	}
	return string(shifted[from : from+n]), nil
}

func TestEveryVersionReadsBack(t *testing.T) {
	seen := map[int]bool{}
	for n := 0; n <= 2331; n += 7 {
		text := strings.Repeat("otpauth://totp/é?", n/17+1)[:n]
		c, err := encode([]byte(text))
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		seen[c.version] = true
		if got, err := decode(c); err != nil || got != text {
			t.Fatalf("%d bytes, version %d: got %q, %v", n, c.version, got, err)
		}
	}
	if len(seen) != 40 {
		t.Fatalf("only covered %d versions", len(seen))
	}
}

func TestTooLong(t *testing.T) {
	if _, err := PNG(strings.Repeat("a", 2331), 1); err != nil {
		t.Fatalf("the longest possible text: %v", err)
	}
	if _, err := PNG(strings.Repeat("a", 2332), 1); !errors.Is(err, ErrTooLong) {
		t.Fatalf("got %v", err)
	}
}

// The error correction bytes of the worked example in the standard's annex.
func TestReedSolomon(t *testing.T) {
	data := []byte{0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11}
	want := []byte{0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55}
	if got := rsRemainder(data, rsGenerator(10)); !bytes.Equal(got, want) {
		t.Fatalf("got %X", got)
	}
}

func TestPNG(t *testing.T) {
	data, err := PNG("hello", 5)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if side := img.Bounds().Dx(); side != (21+8)*5 {
		t.Fatalf("image is %d pixels wide", side)
	}
}
