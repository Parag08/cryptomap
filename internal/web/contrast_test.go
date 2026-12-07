package web_test

import (
	"io/fs"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/web"
)

type rgb [3]float64

func parseHex(t *testing.T, s string) rgb {
	t.Helper()
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "#"), 16, 32)
	if err != nil || len(s) != 7 {
		t.Fatalf("colour %q is not #RRGGBB", s)
	}
	return rgb{float64(n >> 16 & 0xff), float64(n >> 8 & 0xff), float64(n & 0xff)}
}

// mix is `color-mix(in srgb, a p%, b)`.
func mix(a, b rgb, p float64) rgb {
	return rgb{a[0]*p + b[0]*(1-p), a[1]*p + b[1]*(1-p), a[2]*p + b[2]*(1-p)}
}

// contrast is the WCAG 2.2 contrast ratio of two colours.
func contrast(a, b rgb) float64 {
	lum := func(c rgb) float64 {
		lin := func(v float64) float64 {
			v /= 255
			if v <= 0.04045 {
				return v / 12.92
			}
			return math.Pow((v+0.055)/1.055, 2.4)
		}
		return 0.2126*lin(c[0]) + 0.7152*lin(c[1]) + 0.0722*lin(c[2])
	}
	hi, lo := lum(a), lum(b)
	if hi < lo {
		hi, lo = lo, hi
	}
	return (hi + 0.05) / (lo + 0.05)
}

// DESIGN.md "Accessibility": every text and status colour reaches WCAG 2.2 AA
// (4.5:1, the bar for normal-size text) on each background it is used on, in
// the light and the dark theme. The colours are read from tokens.css, so a
// theme change that breaks the rule fails here.
func TestThemeContrastIsWCAGAA(t *testing.T) {
	css, err := fs.ReadFile(web.Static(), "css/tokens.css")
	if err != nil {
		t.Fatal(err)
	}
	light, dark, ok := strings.Cut(string(css), "prefers-color-scheme: dark")
	if !ok {
		t.Fatal("tokens.css has no dark theme")
	}
	token := regexp.MustCompile(`(--[a-z0-9-]+):\s*(#[0-9A-Fa-f]{6});`)
	const aa = 4.5
	for name, block := range map[string]string{"light": light, "dark": dark} {
		c := map[string]rgb{}
		for _, m := range token.FindAllStringSubmatch(block, -1) {
			c[m[1]] = parseHex(t, m[2])
		}
		need := []string{"--bg", "--surface", "--surface-2", "--text", "--text-muted", "--accent", "--on-accent"}
		statuses := []string{"--st-vulnerable", "--st-weakened", "--st-unknown", "--st-hybrid", "--st-safe"}
		for _, k := range append(need, statuses...) {
			if _, ok := c[k]; !ok {
				t.Fatalf("%s theme: %s is missing", name, k)
			}
		}
		check := func(fg string, fgc rgb, bg string, bgc rgb) {
			if r := contrast(fgc, bgc); r < aa {
				t.Errorf("%s theme: %s on %s is %.2f:1, below %.1f:1", name, fg, bg, r, aa)
			}
		}
		for _, bg := range []string{"--bg", "--surface", "--surface-2"} {
			for _, fg := range append([]string{"--text", "--text-muted", "--accent"}, statuses...) {
				check(fg, c[fg], bg, c[bg])
			}
		}
		check("--on-accent", c["--on-accent"], "--accent", c["--accent"])
		// A status pill: the status colour on its own 10% tint over the surface under it.
		for _, st := range statuses {
			for _, bg := range []string{"--bg", "--surface", "--surface-2"} {
				check(st, c[st], "its tint on "+bg, mix(c[st], c[bg], 0.10))
			}
		}
	}
}

func TestContrastFormula(t *testing.T) {
	black, white := rgb{0, 0, 0}, rgb{255, 255, 255}
	if r := contrast(black, white); math.Abs(r-21) > 0.001 {
		t.Errorf("black on white: %.3f, want 21", r)
	}
	if r := contrast(white, white); r != 1 {
		t.Errorf("white on white: %.3f, want 1", r)
	}
	// #767676 is the well-known lightest grey that passes AA on white.
	if r := contrast(rgb{0x76, 0x76, 0x76}, white); r < 4.5 || r > 4.6 {
		t.Errorf("#767676 on white: %.3f, want just above 4.5", r)
	}
}
