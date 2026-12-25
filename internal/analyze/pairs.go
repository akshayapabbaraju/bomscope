package analyze

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Pair compares two conditions of one image.
type Pair struct {
	Image, A, B              string
	PkgA, PkgB, PkgShared    int
	FindA, FindB, FindShared int
	PkgJaccard, FindJaccard  float64
	NoiseFloor               bool // the repeated syft run against the original
}

// pkgID identifies a package for comparison. Packages without a PURL fall
// back to their lower-cased name and version, so they still count.
func pkgID(p Package) string {
	if p.Key != "" {
		return p.Key
	}
	return "name:" + strings.ToLower(p.Name) + "@" + p.Version
}

// Pairs compares every pair of conditions within each image.
func (t *Tables) Pairs() []Pair {
	pkgs := map[string]map[string]map[string]bool{} // image -> condition -> set
	finds := map[string]map[string]map[string]bool{}
	add := func(m map[string]map[string]map[string]bool, img, cond, key string) {
		if m[img] == nil {
			m[img] = map[string]map[string]bool{}
		}
		if m[img][cond] == nil {
			m[img][cond] = map[string]bool{}
		}
		m[img][cond][key] = true
	}
	for _, r := range t.Records {
		add(pkgs, r.Image, r.Condition, "")    // make sure empty SBOMs exist
		delete(pkgs[r.Image][r.Condition], "") // ...without counting a fake entry
		add(finds, r.Image, r.Condition, "")
		delete(finds[r.Image][r.Condition], "")
	}
	for _, p := range t.Packages {
		add(pkgs, p.Image, p.Condition, pkgID(p))
	}
	for _, f := range t.Findings {
		add(finds, f.Image, f.Condition, f.FindingKey())
	}
	var out []Pair
	for img, conds := range pkgs {
		names := make([]string, 0, len(conds))
		for c := range conds {
			names = append(names, c)
		}
		sort.Strings(names)
		for i := range names {
			for j := i + 1; j < len(names); j++ {
				a, b := names[i], names[j]
				p := Pair{Image: img, A: a, B: b, NoiseFloor: b == a+"-r2"}
				p.PkgA, p.PkgB, p.PkgShared, p.PkgJaccard = overlap(conds[a], conds[b])
				p.FindA, p.FindB, p.FindShared, p.FindJaccard = overlap(finds[img][a], finds[img][b])
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Image != out[j].Image {
			return out[i].Image < out[j].Image
		}
		if out[i].A != out[j].A {
			return out[i].A < out[j].A
		}
		return out[i].B < out[j].B
	})
	return out
}

// overlap returns |a|, |b|, |a∩b| and the Jaccard index (1 when both are empty).
func overlap(a, b map[string]bool) (na, nb, shared int, jaccard float64) {
	for k := range a {
		if b[k] {
			shared++
		}
	}
	na, nb = len(a), len(b)
	union := na + nb - shared
	if union == 0 {
		return na, nb, shared, 1
	}
	return na, nb, shared, float64(shared) / float64(union)
}

// WritePairs writes pairs.csv into dir.
func WritePairs(dir string, pairs []Pair) error {
	rows := [][]string{{"image", "a", "b", "noise_floor", "packages_a", "packages_b", "packages_shared", "packages_jaccard",
		"findings_a", "findings_b", "findings_shared", "findings_jaccard"}}
	for _, p := range pairs {
		rows = append(rows, []string{p.Image, p.A, p.B, strconv.FormatBool(p.NoiseFloor),
			itoa(p.PkgA), itoa(p.PkgB), itoa(p.PkgShared), ftoa(p.PkgJaccard),
			itoa(p.FindA), itoa(p.FindB), itoa(p.FindShared), ftoa(p.FindJaccard)})
	}
	return writeRows(filepath.Join(dir, "pairs.csv"), rows)
}

func ftoa(f float64) string { return strconv.FormatFloat(f, 'f', 3, 64) }
