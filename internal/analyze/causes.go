package analyze

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/akshayapabbaraju/bomscope/internal/purlkey"
)

// Causes for a finding that condition A reports and condition B does not.
// All but the last are differences in the SBOM (generator effects); the last
// is a difference in how the same package was matched (platform behaviour).
const (
	CausePackageMissing = "package-missing" // B has no such package at all
	CausePURLMissing    = "purl-missing"    // B lists the package by name, without a PURL
	CausePURLDiffers    = "purl-differs"    // B's PURL for it has another type or namespace
	CauseVersionMissing = "version-missing" // B's PURL has no version
	CauseVersionDiffers = "version-differs" // B reports another version
	CauseSamePackage    = "same-package"    // B has the same package and version, but not this finding
)

// Causes in report order.
var Causes = []string{CausePackageMissing, CausePURLMissing, CausePURLDiffers, CauseVersionMissing, CauseVersionDiffers, CauseSamePackage}

// Miss is one finding present in condition A and absent in condition B.
type Miss struct {
	Image, A, B string
	Group, PURL string
	Severity    string
	Cause       string
}

// MainConditions are compared with each other; repeats are only a noise check.
func MainConditions(cond string) bool { return !strings.HasSuffix(cond, "-r2") }

// Misses attributes every finding of A missing from B, for each ordered pair
// of main conditions of the same image.
func (t *Tables) Misses() []Miss {
	type set = map[string]bool
	findKeys := map[string]set{}                 // image|cond -> finding keys
	pkgByKey := map[string]set{}                 // image|cond -> package keys
	pkgByPkg := map[string]map[string][]string{} // image|cond -> package key without version -> versions
	pkgNames := map[string]set{}                 // image|cond -> lower-cased names of packages without a PURL
	allNames := map[string]set{}                 // image|cond -> lower-cased names of all packages
	conds := map[string][]string{}
	for _, r := range t.Records {
		if MainConditions(r.Condition) {
			conds[r.Image] = append(conds[r.Image], r.Condition)
		}
	}
	for _, p := range t.Packages {
		ic := p.Image + "|" + p.Condition
		init := func(m map[string]set) {
			if m[ic] == nil {
				m[ic] = set{}
			}
		}
		init(pkgByKey)
		init(pkgNames)
		init(allNames)
		allNames[ic][strings.ToLower(p.Name)] = true
		pu, ok := purlkey.Parse(p.PURL)
		if !ok {
			pkgNames[ic][strings.ToLower(p.Name)] = true
			continue
		}
		pkgByKey[ic][p.Key] = true
		if pkgByPkg[ic] == nil {
			pkgByPkg[ic] = map[string][]string{}
		}
		pk := purlkey.PackageKey(pu)
		pkgByPkg[ic][pk] = append(pkgByPkg[ic][pk], pu.Version)
	}
	for _, f := range t.Findings {
		ic := f.Image + "|" + f.Condition
		if findKeys[ic] == nil {
			findKeys[ic] = set{}
		}
		findKeys[ic][f.FindingKey()] = true
	}
	var out []Miss
	for _, f := range t.Findings {
		if !MainConditions(f.Condition) {
			continue
		}
		for _, b := range conds[f.Image] {
			bc := f.Image + "|" + b
			if b == f.Condition || findKeys[bc][f.FindingKey()] {
				continue
			}
			out = append(out, Miss{Image: f.Image, A: f.Condition, B: b, Group: f.Group, PURL: f.PURL, Severity: f.Severity,
				Cause: cause(f, pkgByKey[bc], pkgByPkg[bc], pkgNames[bc], allNames[bc])})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		for _, c := range [][2]string{{x.Image, y.Image}, {x.A, y.A}, {x.B, y.B}, {x.Group, y.Group}, {x.PURL, y.PURL}} {
			if c[0] != c[1] {
				return c[0] < c[1]
			}
		}
		return false
	})
	return out
}

func cause(f Finding, keys map[string]bool, byPkg map[string][]string, noPURLNames, allNames map[string]bool) string {
	pu, ok := purlkey.Parse(f.PURL)
	if !ok {
		return CausePackageMissing
	}
	if keys[f.Key] {
		return CauseSamePackage
	}
	if versions, ok := byPkg[purlkey.PackageKey(pu)]; ok {
		for _, v := range versions {
			if v == "" {
				return CauseVersionMissing
			}
		}
		return CauseVersionDiffers
	}
	names := []string{strings.ToLower(pu.Name)}
	if pu.Namespace != "" {
		ns := strings.ToLower(pu.Namespace)
		names = append(names, ns+"/"+names[0], ns+":"+names[0])
	}
	for _, n := range names {
		if noPURLNames[n] {
			return CausePURLMissing
		}
	}
	for _, n := range names {
		if allNames[n] {
			return CausePURLDiffers
		}
	}
	return CausePackageMissing
}

// CauseCount counts misses per image, direction and cause.
type CauseCount struct {
	Image, A, B, Cause string
	Findings           int
}

// CountCauses aggregates misses.
func CountCauses(misses []Miss) []CauseCount {
	idx := map[CauseCount]int{}
	for _, m := range misses {
		idx[CauseCount{Image: m.Image, A: m.A, B: m.B, Cause: m.Cause}]++
	}
	out := make([]CauseCount, 0, len(idx))
	for k, n := range idx {
		k.Findings = n
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		for _, c := range [][2]string{{x.Image, y.Image}, {x.A, y.A}, {x.B, y.B}, {x.Cause, y.Cause}} {
			if c[0] != c[1] {
				return c[0] < c[1]
			}
		}
		return false
	})
	return out
}

// WriteCauses writes causes.csv (one row per missed finding) into dir.
func WriteCauses(dir string, misses []Miss) error {
	out := [][]string{{"image", "found_by", "missed_by", "vulnerability", "purl", "severity", "cause"}}
	for _, m := range misses {
		out = append(out, []string{m.Image, m.A, m.B, m.Group, m.PURL, m.Severity, m.Cause})
	}
	return writeRows(filepath.Join(dir, "causes.csv"), out)
}
