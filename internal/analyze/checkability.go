package analyze

import (
	"path/filepath"
	"sort"

	"github.com/akshayapabbaraju/bomscope/internal/purlkey"
)

// Checkability classes. The first three are "not checkable": BOMHort cannot
// ask OSV about the package, so a missing finding says nothing about it.
const (
	NoPURL       = "no-purl"
	NoVersion    = "no-version"
	NotInOSV     = "type-not-in-osv"
	WithFindings = "checked-with-findings"
	Clean        = "checked-clean"
)

// Classes in report order.
var Classes = []string{NoPURL, NoVersion, NotInOSV, WithFindings, Clean}

// NotCheckable reports whether a class means the package was never checked.
func NotCheckable(class string) bool {
	return class == NoPURL || class == NoVersion || class == NotInOSV
}

// Checkability sets Package.Checkability for every package.
func (t *Tables) Checkability() {
	hit := map[string]bool{} // image|condition|key with at least one finding
	for _, f := range t.Findings {
		hit[f.Image+"|"+f.Condition+"|"+f.Key] = true
	}
	for i := range t.Packages {
		p := &t.Packages[i]
		pu, ok := purlkey.Parse(p.PURL)
		switch {
		case !ok:
			p.Checkability = NoPURL
		case pu.Version == "":
			p.Checkability = NoVersion
		case !purlkey.OSVMatchable(pu.Type):
			p.Checkability = NotInOSV
		case hit[p.Image+"|"+p.Condition+"|"+p.Key]:
			p.Checkability = WithFindings
		default:
			p.Checkability = Clean
		}
	}
}

// CheckRow counts packages per class for one image and condition.
type CheckRow struct {
	Image, Condition string
	Total            int
	Counts           map[string]int
}

// NotCheckedShare is the share of packages that could not be checked.
func (r CheckRow) NotCheckedShare() float64 {
	if r.Total == 0 {
		return 0
	}
	n := 0
	for _, c := range Classes {
		if NotCheckable(c) {
			n += r.Counts[c]
		}
	}
	return float64(n) / float64(r.Total)
}

// CheckSummary counts classes per image and condition. Run Checkability first.
func (t *Tables) CheckSummary() []CheckRow {
	idx := map[string]*CheckRow{}
	for _, r := range t.Records {
		idx[r.Image+"|"+r.Condition] = &CheckRow{Image: r.Image, Condition: r.Condition, Counts: map[string]int{}}
	}
	for _, p := range t.Packages {
		row := idx[p.Image+"|"+p.Condition]
		if row == nil {
			continue
		}
		row.Total++
		row.Counts[p.Checkability]++
	}
	out := make([]CheckRow, 0, len(idx))
	for _, r := range idx {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Image != out[j].Image {
			return out[i].Image < out[j].Image
		}
		return out[i].Condition < out[j].Condition
	})
	return out
}

// WriteCheckability writes checkability.csv into dir.
func WriteCheckability(dir string, rows []CheckRow) error {
	head := []string{"image", "condition", "packages"}
	head = append(head, Classes...)
	head = append(head, "not_checked_share")
	out := [][]string{head}
	for _, r := range rows {
		line := []string{r.Image, r.Condition, itoa(r.Total)}
		for _, c := range Classes {
			line = append(line, itoa(r.Counts[c]))
		}
		out = append(out, append(line, ftoa(r.NotCheckedShare())))
	}
	return writeRows(filepath.Join(dir, "checkability.csv"), out)
}
