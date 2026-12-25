package analyze

import (
	"path/filepath"
	"sort"
	"strings"
)

// Licence outcome groups.
const (
	LicDeclared = "declared" // the SBOM itself carried a licence
	LicResolved = "resolved" // BOMHort looked it up (deps.dev, npm, PyPI, ...)
	LicUnknown  = "unknown"  // no licence; Source says why
)

// unknownReasons are BOMHort's licence_source values that mean "no licence".
var unknownReasons = map[string]bool{
	"first-party": true, "not-published": true, "no-license-upstream": true, "not-harvested": true,
	"no-purl": true, "unsupported-ecosystem": true, "unresolved": true,
}

// LicenseOutcome maps BOMHort's license_source to a group and a source or
// reason. Modifiers such as "+latest" (the latest version's licence was used)
// are dropped: the source is what matters here.
func LicenseOutcome(source string) (group, detail string) {
	base, _, _ := strings.Cut(strings.TrimSpace(source), "+")
	switch {
	case base == "":
		return LicUnknown, "none"
	case base == "declared":
		return LicDeclared, "declared"
	case unknownReasons[base]:
		return LicUnknown, base
	default:
		return LicResolved, base
	}
}

// LicenseRow counts packages of one image and condition by group and source.
type LicenseRow struct {
	Image, Condition string
	Group, Detail    string
	Packages         int
	Share            float64 // of the SBOM's packages
}

// Licenses summarises licence outcomes per image and condition.
func (t *Tables) Licenses() []LicenseRow {
	type k struct{ img, cond, group, detail string }
	counts := map[k]int{}
	totals := map[string]int{}
	for _, p := range t.Packages {
		g, d := LicenseOutcome(p.LicenseSource)
		counts[k{p.Image, p.Condition, g, d}]++
		totals[p.Image+"|"+p.Condition]++
	}
	out := make([]LicenseRow, 0, len(counts))
	for key, n := range counts {
		out = append(out, LicenseRow{Image: key.img, Condition: key.cond, Group: key.group, Detail: key.detail,
			Packages: n, Share: float64(n) / float64(totals[key.img+"|"+key.cond])})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Image != b.Image {
			return a.Image < b.Image
		}
		if a.Condition != b.Condition {
			return a.Condition < b.Condition
		}
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		return a.Detail < b.Detail
	})
	return out
}

// WriteLicenses writes licenses.csv into dir.
func WriteLicenses(dir string, rows []LicenseRow) error {
	out := [][]string{{"image", "condition", "group", "source_or_reason", "packages", "share"}}
	for _, r := range rows {
		out = append(out, []string{r.Image, r.Condition, r.Group, r.Detail, itoa(r.Packages), ftoa(r.Share)})
	}
	return writeRows(filepath.Join(dir, "licenses.csv"), out)
}
