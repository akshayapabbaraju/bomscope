package report

import (
	"bytes"
	"embed"
	"fmt"
	htmltemplate "html/template"
	"math"
	"os"
	"path/filepath"
	"sort"
	texttemplate "text/template"

	"github.com/akshayapabbaraju/bomscope/internal/analyze"
	"github.com/akshayapabbaraju/bomscope/internal/collect"
)

//go:embed templates/*
var templates embed.FS

// MainConds are the four study conditions, in chart order.
var MainConds = []string{"syft-spdx", "syft-cdx", "trivy-spdx", "trivy-cdx"}

// Chart is one figure, written as its own SVG file and inlined in the HTML.
type Chart struct {
	File, Title, Caption string
	SVG                  htmltemplate.HTML
}

// Data is what the templates see.
type Data struct {
	Meta    *collect.Meta
	Summary analyze.Summary
	Charts  []Chart
	Causes  []CauseRow
}

// CauseRow is one line of the "why findings differ" table.
type CauseRow struct {
	Cause, Meaning string
	Findings       int
	Share          float64
}

var causeMeaning = map[string]string{
	analyze.CausePackageMissing: "the other SBOM does not list the package at all",
	analyze.CausePURLMissing:    "the other SBOM lists it by name but without a PURL",
	analyze.CausePURLDiffers:    "the other SBOM gives it a PURL of another type or namespace",
	analyze.CauseVersionMissing: "the other SBOM's PURL has no version",
	analyze.CauseVersionDiffers: "the other SBOM reports another version",
	analyze.CauseSamePackage:    "same package and version in both: matched differently (platform side)",
}

// Build prepares charts and tables. Run analyze.Run on t first.
func Build(t *analyze.Tables, s analyze.Summary, meta *collect.Meta) Data {
	d := Data{Meta: meta, Summary: s}
	series := make([]Series, len(MainConds))
	for i, c := range MainConds {
		series[i] = Series{c, Slots[i]}
	}
	// 1. findings per image and condition
	var images []string
	var findings [][]float64
	for _, im := range s.PerImage {
		images = append(images, im.Image)
		row := make([]float64, len(MainConds))
		for i, c := range MainConds {
			row[i] = float64(im.Findings[c])
		}
		findings = append(findings, row)
	}
	d.Charts = append(d.Charts, Chart{File: "findings.svg", Title: "Findings per image",
		Caption: "Vulnerability findings BOMHort reports for the same image, per SBOM generator and format.",
		SVG:     htmltemplate.HTML(GroupedBars("Findings per image, by generator and format", "findings", images, series, findings))})

	// 2. checkability per condition, all images together
	classes := make([]Series, len(analyze.Classes))
	for i, c := range analyze.Classes {
		classes[i] = Series{c, Slots[i]}
	}
	counts := map[string]map[string]int{}
	totals := map[string]int{}
	for _, p := range t.Packages {
		if counts[p.Condition] == nil {
			counts[p.Condition] = map[string]int{}
		}
		counts[p.Condition][p.Checkability]++
		totals[p.Condition]++
	}
	d.Charts = append(d.Charts, Chart{File: "checkability.svg", Title: "Which packages could be checked",
		Caption: "The first three classes could not be checked for vulnerabilities at all: no PURL, no version, or a package type OSV does not cover. A missing finding says nothing about them.",
		SVG:     htmltemplate.HTML(StackedShares("Could BOMHort check each package? (all images)", MainConds, classes, shares(MainConds, analyze.Classes, counts, totals)))})

	// 3. licence outcome per condition
	groups := []string{analyze.LicDeclared, analyze.LicResolved, analyze.LicUnknown}
	lic := map[string]map[string]int{}
	for _, p := range t.Packages {
		g, _ := analyze.LicenseOutcome(p.LicenseSource)
		if lic[p.Condition] == nil {
			lic[p.Condition] = map[string]int{}
		}
		lic[p.Condition][g]++
	}
	licSeries := []Series{{"declared in the SBOM", Slots[0]}, {"resolved by BOMHort", Slots[2]}, {"unknown", Slots[1]}}
	d.Charts = append(d.Charts, Chart{File: "licences.svg", Title: "Where licences came from",
		Caption: "Declared: the SBOM carried the licence. Resolved: BOMHort looked it up in a registry. Unknown: neither; BOMHort records the reason.",
		SVG:     htmltemplate.HTML(StackedShares("Where each package's licence came from (all images)", MainConds, licSeries, shares(MainConds, groups, lic, totals)))})

	// 4. finding overlap heatmap
	var cols []string
	idx := map[string]int{}
	for i, a := range MainConds {
		for _, b := range MainConds[i+1:] {
			idx[a+"|"+b] = len(cols)
			cols = append(cols, short(a)+"/"+short(b))
		}
	}
	grid := make([][]float64, len(images))
	for r := range grid {
		grid[r] = make([]float64, len(cols))
		for c := range grid[r] {
			grid[r][c] = math.NaN()
		}
	}
	row := map[string]int{}
	for i, im := range images {
		row[im] = i
	}
	for _, p := range t.Pairs() {
		if c, ok := idx[p.A+"|"+p.B]; ok {
			grid[row[p.Image]][c] = p.FindJaccard
		}
	}
	d.Charts = append(d.Charts, Chart{File: "overlap.svg", Title: "How much the findings overlap",
		Caption: "Jaccard index of the finding sets (vulnerability × package) for each pair of conditions: 1 means identical findings, 0 means none in common.",
		SVG:     htmltemplate.HTML(Heatmap("Finding overlap between conditions (Jaccard)", "1.00 = the same findings, 0.00 = nothing in common. ss = syft-spdx, sc = syft-cdx, ts = trivy-spdx, tc = trivy-cdx", images, cols, grid))})

	// 5. quality score against not-checked share
	check := map[string]analyze.CheckRow{}
	for _, r := range t.CheckSummary() {
		check[r.Image+"|"+r.Condition] = r
	}
	var pts []Point
	for _, r := range t.Records {
		if !analyze.MainConditions(r.Condition) {
			continue
		}
		cr := check[r.Image+"|"+r.Condition]
		ser := 0
		if analyze.Tool(r.Condition) == "trivy" {
			ser = 1
		}
		pts = append(pts, Point{X: cr.NotCheckedShare(), Y: float64(r.SBOM.QualityScore), Label: r.Image + " " + r.Condition,
			Series: ser, Square: analyze.Format(r.Condition) == "cdx"})
	}
	d.Charts = append(d.Charts, Chart{File: "quality.svg", Title: "Does the quality score see it?",
		Caption: "Each point is one SBOM. If BOMHort's quality score tracked checkability, points would fall from top left to bottom right.",
		SVG: htmltemplate.HTML(Scatter("Quality score vs share of packages not checkable", "share of packages that could not be checked", "BOMHort quality score",
			[]Series{{"syft", Slots[0]}, {"trivy", Slots[1]}}, [2]string{"SPDX", "CycloneDX"}, pts, 1, 100))})

	for _, c := range analyze.Causes {
		n := s.Causes[c]
		share := 0.0
		if s.Misses > 0 {
			share = float64(n) / float64(s.Misses)
		}
		d.Causes = append(d.Causes, CauseRow{Cause: c, Meaning: causeMeaning[c], Findings: n, Share: share})
	}
	sort.SliceStable(d.Causes, func(i, j int) bool { return d.Causes[i].Findings > d.Causes[j].Findings })
	return d
}

func short(cond string) string { return cond[:1] + analyze.Format(cond)[:1] }

func shares(bars, segs []string, counts map[string]map[string]int, totals map[string]int) [][]float64 {
	out := make([][]float64, len(bars))
	for i, b := range bars {
		out[i] = make([]float64, len(segs))
		for j, s := range segs {
			if totals[b] > 0 {
				out[i][j] = float64(counts[b][s]) / float64(totals[b])
			}
		}
	}
	return out
}

var funcs = map[string]any{
	"pct": func(f float64) string { return fmt.Sprintf("%.1f%%", 100*f) },
	"dig": func(s string) string {
		if len(s) > 19 {
			return s[:19] + "…"
		}
		return s
	},
	"short": func(s string) string {
		if len(s) > 7 {
			return s[:7]
		}
		return s
	},
}

// Write renders index.html, REPORT.md and one SVG per chart into dir.
func Write(d Data, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, c := range d.Charts {
		if err := os.WriteFile(filepath.Join(dir, c.File), []byte(c.SVG), 0o644); err != nil {
			return err
		}
	}
	ht, err := htmltemplate.New("index.html.tmpl").Funcs(funcs).ParseFS(templates, "templates/index.html.tmpl")
	if err != nil {
		return err
	}
	var hb bytes.Buffer
	if err := ht.Execute(&hb, d); err != nil {
		return err
	}
	mt, err := texttemplate.New("REPORT.md.tmpl").Funcs(funcs).ParseFS(templates, "templates/REPORT.md.tmpl")
	if err != nil {
		return err
	}
	var mb bytes.Buffer
	if err := mt.Execute(&mb, d); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), hb.Bytes(), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "REPORT.md"), mb.Bytes(), 0o644)
}
