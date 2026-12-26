// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/draw"
	_ "image/jpeg" // screenshots come as PNG or JPEG
	"image/png"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/detect"
)

// Word is a word in a picture and where it is. Words with the same Line are
// next to each other.
type Word struct {
	Text string
	Box  image.Rectangle
	Line int
}

// OCR reads the words in a picture (PNG or JPEG).
type OCR func(ctx context.Context, img []byte) ([]Word, error)

// ErrNoReader means that nothing on this computer reads text in pictures.
var ErrNoReader = errors.New("no program that reads text in pictures is installed")

const maxPicture = 16 << 20

// Tesseract reads pictures with the tesseract program when it is installed.
// The picture stays on this computer.
func Tesseract(ctx context.Context, img []byte) ([]Word, error) {
	bin, err := exec.LookPath("tesseract")
	if err != nil {
		return nil, ErrNoReader
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "stdin", "stdout", "--psm", "11", "tsv")
	cmd.Stdin = bytes.NewReader(img)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return readTSV(string(out)), nil
}

// readTSV reads tesseract's table: level page block par line word left top
// width height conf text.
func readTSV(s string) []Word {
	var out []Word
	for _, l := range strings.Split(s, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 12 || f[0] != "5" || strings.TrimSpace(f[11]) == "" {
			continue
		}
		var n [10]int
		ok := true
		for i := 1; i < 10; i++ {
			v, err := strconv.Atoi(f[i])
			ok = ok && err == nil
			n[i] = v
		}
		if !ok {
			continue
		}
		out = append(out, Word{Text: f[11], Line: n[2]*1000000 + n[3]*1000 + n[4], Box: image.Rect(n[6], n[7], n[6]+n[8], n[7]+n[9])})
	}
	return out
}

var maskedInPictures = []string{detect.DLPSecrets, detect.DLPCardNumbers, detect.DLPPII, detect.DLPEmails}

// cover paints over private values in a picture and returns the new picture
// (PNG) and how many it covered.
func (w *Watch) cover(ctx context.Context, img []byte) ([]byte, int, error) {
	if w.ocr == nil {
		return nil, 0, ErrNoReader
	}
	if len(img) > maxPicture {
		return nil, 0, errors.New("the picture is too large")
	}
	words, err := w.ocr(ctx, img)
	if err != nil {
		return nil, 0, err
	}
	boxes := privateBoxes(words)
	if len(boxes) == 0 {
		return img, 0, nil
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(img))
	if err != nil {
		return nil, 0, err
	}
	if cfg.Width*cfg.Height > 50_000_000 {
		return nil, 0, errors.New("the picture is too large")
	}
	src, _, err := image.Decode(bytes.NewReader(img))
	if err != nil {
		return nil, 0, err
	}
	dst := image.NewRGBA(src.Bounds())
	draw.Draw(dst, dst.Bounds(), src, src.Bounds().Min, draw.Src)
	for _, b := range boxes {
		draw.Draw(dst, b.Inset(-3).Intersect(dst.Bounds()), image.NewUniform(color.RGBA{24, 28, 38, 255}), image.Point{}, draw.Src)
	}
	var out bytes.Buffer
	if err := png.Encode(&out, dst); err != nil {
		return nil, 0, err
	}
	return out.Bytes(), len(boxes), nil
}

// privateBoxes finds the words that belong to a private value. A value can
// be spread over several words of a line (4242 4242 4242 4242).
func privateBoxes(words []Word) []image.Rectangle {
	var out []image.Rectangle
	for i := 0; i < len(words); {
		j := i
		for j < len(words) && words[j].Line == words[i].Line {
			j++
		}
		line := words[i:j]
		i = j
		done := make([]bool, len(line))
		for size := 1; size <= min(len(line), 6); size++ {
			for a := 0; a+size <= len(line); a++ {
				if done[a] || done[a+size-1] {
					continue
				}
				parts := make([]string, size)
				box := image.Rectangle{}
				for k := range parts {
					parts[k] = line[a+k].Text
					box = box.Union(line[a+k].Box)
				}
				text := strings.Join(parts, " ")
				if detect.Mask(text, maskedInPictures) == text {
					continue
				}
				out = append(out, box)
				for k := a; k < a+size; k++ {
					done[k] = true
				}
			}
		}
	}
	return out
}
