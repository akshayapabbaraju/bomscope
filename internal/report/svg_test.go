package report

import (
	"encoding/xml"
	"math"
	"strings"
	"testing"
)

// wellFormed parses the SVG as XML.
func wellFormed(t *testing.T, svg string) {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(svg))
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() == "EOF" {
				return
			}
			t.Fatalf("not well-formed XML: %v\n%s", err, svg[:min(300, len(svg))])
		}
	}
}

var two = []Series{{"syft", Slots[0]}, {"trivy", Slots[1]}}

func TestGroupedBars(t *testing.T) {
	svg := GroupedBars("Findings <per> image", "findings", []string{"kyverno", "ksm"}, two, [][]float64{{251, 235}, {3, 0}})
	wellFormed(t, svg)
	if got := strings.Count(svg, "<title>"); got != 4 {
		t.Errorf("%d bar tooltips, want 4", got)
	}
	for _, want := range []string{"Findings &lt;per&gt; image", "kyverno, syft: 251", ">500<"} {
		if !strings.Contains(svg, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestStackedShares(t *testing.T) {
	svg := StackedShares("Checkability", []string{"a", "b"}, two, [][]float64{{0.25, 0.75}, {1, 0}})
	wellFormed(t, svg)
	if got := strings.Count(svg, "<title>"); got != 3 {
		t.Errorf("%d segments, want 3 (zero shares are skipped)", got)
	}
	if !strings.Contains(svg, "a, trivy: 75.0%") {
		t.Error("segment tooltip missing")
	}
}

func TestHeatmap(t *testing.T) {
	svg := Heatmap("Overlap", "1 = identical", []string{"kyverno"}, []string{"x", "y"}, [][]float64{{1, math.NaN()}})
	wellFormed(t, svg)
	if !strings.Contains(svg, sequential[len(sequential)-1]) || strings.Count(svg, "<title>") != 1 {
		t.Error("value 1 should use the darkest step, NaN no cell")
	}
}

func TestScatter(t *testing.T) {
	svg := Scatter("Quality vs not checked", "share", "score", two, [2]string{"SPDX", "CycloneDX"},
		[]Point{{X: 0.1, Y: 80, Label: "a"}, {X: 0.3, Y: 70, Label: "b", Series: 1, Square: true}}, 1, 100)
	wellFormed(t, svg)
	if !strings.Contains(svg, "<circle") || !strings.Contains(svg, "b: 0.30, 70") {
		t.Error("points not drawn")
	}
}

func TestNiceMax(t *testing.T) {
	for in, want := range map[float64]float64{0: 1, 7: 10, 251: 500, 180: 200, 0.42: 0.5} {
		if got := niceMax(in); got != want {
			t.Errorf("niceMax(%v) = %v, want %v", in, got, want)
		}
	}
}
