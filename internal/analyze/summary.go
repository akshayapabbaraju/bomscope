package analyze

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
)

// CondSummary aggregates one condition over all images.
type CondSummary struct {
	Condition       string  `json:"condition"`
	Packages        int     `json:"packages"`
	Findings        int     `json:"findings"`
	NotChecked      int     `json:"not_checked_packages"`
	NotCheckedShare float64 `json:"not_checked_share"`
	LicenceUnknown  float64 `json:"licence_unknown_share"`
	LicenceResolved float64 `json:"licence_resolved_by_bomhort_share"`
	MeanQuality     float64 `json:"mean_quality_score"`
}

// ImageSummary shows how far the conditions disagree for one image.
type ImageSummary struct {
	Image       string         `json:"image"`
	Ecosystem   string         `json:"ecosystem,omitempty"`
	Findings    map[string]int `json:"findings"` // condition -> findings
	Packages    map[string]int `json:"packages"`
	MinFindings int            `json:"min_findings"`
	MaxFindings int            `json:"max_findings"`
	MinFindJacc float64        `json:"min_finding_jaccard"` // lowest finding overlap between two main conditions
}

// Summary holds the headline numbers of a run.
type Summary struct {
	SBOMs      int            `json:"sboms"`
	Images     int            `json:"images"`
	Conditions []CondSummary  `json:"conditions"`
	PerImage   []ImageSummary `json:"images_detail"`
	NoiseFloor []Pair         `json:"noise_floor"`
	Causes     map[string]int `json:"miss_causes"` // over all images and directions
	Misses     int            `json:"misses"`
}

// Summarise computes the summary. Run Checkability first.
func (t *Tables) Summarise(pairs []Pair, misses []Miss) Summary {
	s := Summary{SBOMs: len(t.Records), Causes: map[string]int{}, Misses: len(misses)}
	conds := map[string]*CondSummary{}
	quality := map[string][]int{}
	images := map[string]*ImageSummary{}
	for _, r := range t.Records {
		c := conds[r.Condition]
		if c == nil {
			c = &CondSummary{Condition: r.Condition}
			conds[r.Condition] = c
		}
		c.Findings += r.SBOM.VulnCount
		quality[r.Condition] = append(quality[r.Condition], r.SBOM.QualityScore)
		im := images[r.Image]
		if im == nil {
			im = &ImageSummary{Image: r.Image, Findings: map[string]int{}, Packages: map[string]int{}, MinFindings: -1, MinFindJacc: 1}
			images[r.Image] = im
		}
		im.Findings[r.Condition] = r.SBOM.VulnCount
		im.Packages[r.Condition] = r.SBOM.PackageCount
		if MainConditions(r.Condition) {
			if im.MinFindings < 0 || r.SBOM.VulnCount < im.MinFindings {
				im.MinFindings = r.SBOM.VulnCount
			}
			im.MaxFindings = max(im.MaxFindings, r.SBOM.VulnCount)
		}
	}
	unknown, resolved := map[string]int{}, map[string]int{}
	for _, p := range t.Packages {
		c := conds[p.Condition]
		c.Packages++
		if NotCheckable(p.Checkability) {
			c.NotChecked++
		}
		switch g, _ := LicenseOutcome(p.LicenseSource); g {
		case LicUnknown:
			unknown[p.Condition]++
		case LicResolved:
			resolved[p.Condition]++
		}
	}
	for name, c := range conds {
		if c.Packages > 0 {
			c.NotCheckedShare = float64(c.NotChecked) / float64(c.Packages)
			c.LicenceUnknown = float64(unknown[name]) / float64(c.Packages)
			c.LicenceResolved = float64(resolved[name]) / float64(c.Packages)
		}
		sum := 0
		for _, q := range quality[name] {
			sum += q
		}
		c.MeanQuality = float64(sum) / float64(len(quality[name]))
		s.Conditions = append(s.Conditions, *c)
	}
	sort.Slice(s.Conditions, func(i, j int) bool { return s.Conditions[i].Condition < s.Conditions[j].Condition })
	for _, p := range pairs {
		if p.NoiseFloor {
			s.NoiseFloor = append(s.NoiseFloor, p)
			continue
		}
		if MainConditions(p.A) && MainConditions(p.B) && images[p.Image] != nil {
			images[p.Image].MinFindJacc = min(images[p.Image].MinFindJacc, p.FindJaccard)
		}
	}
	for _, im := range images {
		s.PerImage = append(s.PerImage, *im)
	}
	sort.Slice(s.PerImage, func(i, j int) bool { return s.PerImage[i].Image < s.PerImage[j].Image })
	s.Images = len(s.PerImage)
	for _, m := range misses {
		s.Causes[m.Cause]++
	}
	return s
}

// Save writes summary.json into dir.
func (s Summary) Save(dir string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "summary.json"), append(data, '\n'), 0o644)
}

// Run computes every table of a collected run and writes them into dir.
func Run(t *Tables, dir string) (Summary, error) {
	t.Checkability()
	pairs := t.Pairs()
	misses := t.Misses()
	s := t.Summarise(pairs, misses)
	for _, write := range []func() error{
		func() error { return t.WriteCSV(dir) },
		func() error { return WritePairs(dir, pairs) },
		func() error { return WriteCheckability(dir, t.CheckSummary()) },
		func() error { return WriteLicenses(dir, t.Licenses()) },
		func() error { return WriteCauses(dir, misses) },
		func() error { return s.Save(dir) },
	} {
		if err := write(); err != nil {
			return s, err
		}
	}
	return s, nil
}
