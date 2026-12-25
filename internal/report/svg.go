// Package report renders a run as a self-contained HTML page and a Markdown
// file, with charts drawn as inline SVG (no JavaScript, no external files).
package report

import (
	"fmt"
	"html"
	"math"
	"strings"
)

// Palette: the dataviz skill's validated reference palette (light mode).
// Categorical slots are used in this fixed order and never cycled.
var (
	Slots         = []string{"#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"}
	sequential    = []string{"#cce3fd", "#b6d5f8", "#9dc8f7", "#84b9f3", "#6aabf1", "#519ced", "#338ced", "#257de0", "#2370cd", "#1b64be", "#1757ac", "#0f4a96", "#0e3d7e"}
	textPrimary   = "#191919"
	textSecondary = "#666666"
	gridColor     = "#e6e6e6"
	surface       = "#ffffff"
)

// Series is one named, coloured series.
type Series struct {
	Name, Color string
}

const font = `font-family="system-ui,-apple-system,Segoe UI,sans-serif"`

func esc(s string) string { return html.EscapeString(s) }

func svgOpen(b *strings.Builder, w, h int, title string) {
	fmt.Fprintf(b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s" %s>`, w, h, w, h, esc(title), font)
	fmt.Fprintf(b, `<rect width="%d" height="%d" fill="%s"/>`, w, h, surface)
	fmt.Fprintf(b, `<text x="16" y="24" font-size="15" font-weight="600" fill="%s">%s</text>`, textPrimary, esc(title))
}

// legendRows reports how many rows a legend needs within width w.
func legendRows(series []Series, w int) int {
	rows, x := 1, 16
	for _, s := range series {
		step := 30 + 7*len(s.Name)
		if x+step > w && x > 16 {
			rows, x = rows+1, 16
		}
		x += step
	}
	return rows
}

// legend draws swatches and names, wrapping into rows 18px apart within width w.
func legend(b *strings.Builder, x, y, w int, series []Series) {
	x0 := x
	for _, s := range series {
		step := 30 + 7*len(s.Name)
		if x+step > w && x > x0 {
			x, y = x0, y+18
		}
		fmt.Fprintf(b, `<rect x="%d" y="%d" width="12" height="12" rx="3" fill="%s"/>`, x, y-10, s.Color)
		fmt.Fprintf(b, `<text x="%d" y="%d" font-size="12" fill="%s">%s</text>`, x+17, y, textPrimary, esc(s.Name))
		x += step
	}
}

// ticks returns the number of grid intervals that gives round steps for max.
func ticks(max float64) int {
	m := max / math.Pow(10, math.Floor(math.Log10(max)))
	if m == 2.5 || m == 5 {
		return 5
	}
	return 4
}

// niceMax rounds v up to 1, 2, 2.5 or 5 times a power of ten.
func niceMax(v float64) float64 {
	if v <= 0 {
		return 1
	}
	p := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if m*p >= v {
			return m * p
		}
	}
	return 10 * p
}

func num(v float64) string {
	if v == math.Trunc(v) {
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.2f", v)
}

// GroupedBars draws one group of vertical bars per category.
// values[g][s] is the value of series s in group g.
func GroupedBars(title, yLabel string, groups []string, series []Series, values [][]float64) string {
	const left, top, plotH, barW, gap = 56, 64, 220, 12, 2
	groupW := len(series)*(barW+gap) + 18
	w := left + len(groups)*groupW + 16
	h := top + plotH + 56
	var b strings.Builder
	svgOpen(&b, w, h, title)
	legend(&b, 16, 48, w, series)
	maxV := 0.0
	for _, row := range values {
		for _, v := range row {
			maxV = math.Max(maxV, v)
		}
	}
	maxV = niceMax(maxV)
	y := func(v float64) float64 { return float64(top+plotH) - v/maxV*plotH }
	n := ticks(maxV)
	for i := 0; i <= n; i++ {
		v := maxV * float64(i) / float64(n)
		fmt.Fprintf(&b, `<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" stroke="%s"/>`, left, w-16, y(v), y(v), gridColor)
		fmt.Fprintf(&b, `<text x="%d" y="%.1f" font-size="11" text-anchor="end" fill="%s">%s</text>`, left-6, y(v)+4, textSecondary, num(v))
	}
	fmt.Fprintf(&b, `<text transform="translate(14 %d) rotate(-90)" font-size="11" text-anchor="middle" fill="%s">%s</text>`, top+plotH/2, textSecondary, esc(yLabel))
	for g, name := range groups {
		x0 := left + g*groupW + 9
		for s, ser := range series {
			v := values[g][s]
			x := x0 + s*(barW+gap)
			bh := math.Max(float64(plotH)-y(v)+float64(top), 0)
			fmt.Fprintf(&b, `<rect x="%d" y="%.1f" width="%d" height="%.1f" rx="2" fill="%s"><title>%s, %s: %s</title></rect>`,
				x, y(v), barW, bh, ser.Color, esc(name), esc(ser.Name), num(v))
		}
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="12" text-anchor="middle" fill="%s">%s</text>`,
			x0+len(series)*(barW+gap)/2, top+plotH+18, textPrimary, esc(name))
	}
	fmt.Fprintf(&b, `<line x1="%d" x2="%d" y1="%d" y2="%d" stroke="%s"/>`, left, w-16, top+plotH, top+plotH, textSecondary)
	b.WriteString(`</svg>`)
	return b.String()
}

// StackedShares draws horizontal 100% bars. shares[i][s] is segment s of bar i
// as a fraction; segments are separated by a 2px surface gap.
func StackedShares(title string, bars []string, segs []Series, shares [][]float64) string {
	const left, barH, rowGap, plotW = 130, 20, 10, 520
	w := left + plotW + 24
	top := 52 + 18*legendRows(segs, w)
	h := top + len(bars)*(barH+rowGap) + 30
	var b strings.Builder
	svgOpen(&b, w, h, title)
	legend(&b, 16, 48, w, segs)
	for i := 0; i <= 4; i++ {
		x := float64(left) + float64(plotW)*float64(i)/4
		fmt.Fprintf(&b, `<line x1="%.1f" x2="%.1f" y1="%d" y2="%d" stroke="%s"/>`, x, x, top-6, h-26, gridColor)
		fmt.Fprintf(&b, `<text x="%.1f" y="%d" font-size="11" text-anchor="middle" fill="%s">%d%%</text>`, x, h-10, textSecondary, i*25)
	}
	for i, name := range bars {
		yy := top + i*(barH+rowGap)
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="12" text-anchor="end" fill="%s">%s</text>`, left-8, yy+14, textPrimary, esc(name))
		x := float64(left)
		for s, seg := range segs {
			wd := shares[i][s] * plotW
			if wd <= 0 {
				continue
			}
			fmt.Fprintf(&b, `<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="%s" stroke="%s" stroke-width="2"><title>%s, %s: %.1f%%</title></rect>`,
				x, yy, wd, barH, seg.Color, surface, esc(name), esc(seg.Name), 100*shares[i][s])
			x += wd
		}
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// Heatmap draws a grid of values in [0,1] on the sequential blue ramp, with
// the value written in each cell. NaN cells are left empty.
func Heatmap(title, note string, rows, cols []string, vals [][]float64) string {
	const left, top, cell = 150, 74, 44
	w := left + len(cols)*cell + 24
	h := top + len(rows)*cell + 40
	var b strings.Builder
	svgOpen(&b, w, h, title)
	fmt.Fprintf(&b, `<text x="16" y="46" font-size="12" fill="%s">%s</text>`, textSecondary, esc(note))
	for c, name := range cols {
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="11" text-anchor="middle" fill="%s">%s</text>`, left+c*cell+cell/2, top-8, textPrimary, esc(name))
	}
	for r, name := range rows {
		yy := top + r*cell
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="12" text-anchor="end" fill="%s">%s</text>`, left-8, yy+cell/2+4, textPrimary, esc(name))
		for c := range cols {
			v := vals[r][c]
			if math.IsNaN(v) {
				continue
			}
			step := int(math.Round(v * float64(len(sequential)-1)))
			fill := sequential[step]
			ink := textPrimary
			if step >= 7 {
				ink = surface
			}
			x := left + c*cell
			fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" rx="3" fill="%s" stroke="%s" stroke-width="2"><title>%s, %s: %.2f</title></rect>`,
				x, yy, cell, cell, fill, surface, esc(name), esc(cols[c]), v)
			fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="11" text-anchor="middle" fill="%s">%.2f</text>`, x+cell/2, yy+cell/2+4, ink, v)
		}
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// Point is one scatter point. Series picks the colour; Square draws a square
// instead of a circle (a second, non-colour encoding).
type Point struct {
	X, Y   float64
	Label  string
	Series int
	Square bool
}

// Scatter draws points on linear axes from 0 to xMax and 0 to yMax.
// Keep it to three series at most: more cannot be told apart reliably.
func Scatter(title, xLabel, yLabel string, series []Series, shapes [2]string, pts []Point, xMax, yMax float64) string {
	const left, top, plotW, plotH = 60, 70, 460, 260
	w, h := left+plotW+24, top+plotH+50
	var b strings.Builder
	svgOpen(&b, w, h, title)
	legend(&b, 16, 48, w-180, series)
	fmt.Fprintf(&b, `<circle cx="%d" cy="44" r="5" fill="none" stroke="%s" stroke-width="2"/><text x="%d" y="48" font-size="12" fill="%s">%s</text>`,
		w-170, textSecondary, w-160, textPrimary, esc(shapes[0]))
	fmt.Fprintf(&b, `<rect x="%d" y="39" width="10" height="10" fill="none" stroke="%s" stroke-width="2"/><text x="%d" y="48" font-size="12" fill="%s">%s</text>`,
		w-90, textSecondary, w-75, textPrimary, esc(shapes[1]))
	px := func(v float64) float64 { return float64(left) + v/xMax*plotW }
	py := func(v float64) float64 { return float64(top+plotH) - v/yMax*plotH }
	for i, n := 0, ticks(yMax); i <= n; i++ {
		fy := yMax * float64(i) / float64(n)
		fmt.Fprintf(&b, `<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" stroke="%s"/>`, left, left+plotW, py(fy), py(fy), gridColor)
		fmt.Fprintf(&b, `<text x="%d" y="%.1f" font-size="11" text-anchor="end" fill="%s">%s</text>`, left-6, py(fy)+4, textSecondary, num(fy))
	}
	for i, n := 0, ticks(xMax); i <= n; i++ {
		fx := xMax * float64(i) / float64(n)
		fmt.Fprintf(&b, `<text x="%.1f" y="%d" font-size="11" text-anchor="middle" fill="%s">%s</text>`, px(fx), top+plotH+16, textSecondary, num(fx))
	}
	fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="11" text-anchor="middle" fill="%s">%s</text>`, left+plotW/2, top+plotH+36, textSecondary, esc(xLabel))
	fmt.Fprintf(&b, `<text transform="translate(16 %d) rotate(-90)" font-size="11" text-anchor="middle" fill="%s">%s</text>`, top+plotH/2, textSecondary, esc(yLabel))
	for _, p := range pts {
		c := series[p.Series].Color
		tip := fmt.Sprintf("<title>%s: %s, %s</title>", esc(p.Label), num(p.X), num(p.Y))
		if p.Square {
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="10" height="10" fill="%s" stroke="%s" stroke-width="2">%s</rect>`, px(p.X)-5, py(p.Y)-5, c, surface, tip)
		} else {
			fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="5.5" fill="%s" stroke="%s" stroke-width="2">%s</circle>`, px(p.X), py(p.Y), c, surface, tip)
		}
	}
	b.WriteString(`</svg>`)
	return b.String()
}
