// Package analyze turns collected BOMHort answers into tidy tables and the
// study's metrics.
package analyze

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/akshayapabbaraju/bomscope/internal/collect"
	"github.com/akshayapabbaraju/bomscope/internal/purlkey"
)

// Package is one package of one SBOM, as BOMHort stored it.
type Package struct {
	Image, Condition string
	Name, Version    string
	PURL             string
	Type, Class      string // PURL type and its class (language, os, other); "" without a PURL
	Key              string // purlkey.Key, "" without a PURL
	License          string
	LicenseSource    string
	Scope            string
	Checkability     string // filled by Checkability
}

// Finding is one vulnerability finding of one SBOM.
type Finding struct {
	Image, Condition string
	VulnID, Group    string // Group folds aliases: the CVE when there is one
	Severity         string
	PURL, Key        string
	KEV              bool
	Scope            string
}

// FindingKey identifies the same finding across conditions.
func (f Finding) FindingKey() string { return f.Group + "|" + f.Key }

// Tables are the tidy forms of a run.
type Tables struct {
	Records  []collect.Record
	Packages []Package
	Findings []Finding
}

// Build flattens collected records into tables.
func Build(recs []collect.Record) *Tables {
	t := &Tables{Records: recs}
	for _, r := range recs {
		for _, d := range r.Dependencies {
			p := Package{Image: r.Image, Condition: r.Condition, Name: d.Name, Version: d.Version, PURL: d.PURL,
				License: d.License, LicenseSource: d.LicenseSource, Scope: d.Scope}
			if pu, ok := purlkey.Parse(d.PURL); ok {
				p.Type, p.Class, p.Key = pu.Type, purlkey.Class(pu.Type), purlkey.Key(pu)
			}
			t.Packages = append(t.Packages, p)
		}
		for _, v := range r.Vulnerabilities {
			f := Finding{Image: r.Image, Condition: r.Condition, VulnID: v.VulnID, Group: group(v.VulnID, v.CVEID, v.Aliases),
				Severity: strings.ToUpper(v.Severity), PURL: v.PURL, KEV: v.KEVListed, Scope: v.Scope}
			if pu, ok := purlkey.Parse(v.PURL); ok {
				f.Key = purlkey.Key(pu)
			}
			t.Findings = append(t.Findings, f)
		}
	}
	return t
}

// group picks one stable name for a vulnerability and its aliases: the CVE
// when there is one, otherwise the alphabetically first identifier.
func group(id, cve string, aliases []string) string {
	if cve != "" {
		return cve
	}
	ids := append([]string{id}, aliases...)
	for _, a := range ids {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	sort.Strings(ids)
	return ids[0]
}

// Tool and Format split a condition name such as "syft-spdx-r2".
func Tool(cond string) string { t, _, _ := strings.Cut(cond, "-"); return t }

// Format is "spdx" or "cdx".
func Format(cond string) string {
	parts := strings.Split(cond, "-")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// WriteCSV writes sboms.csv, packages.csv and findings.csv into dir.
func (t *Tables) WriteCSV(dir string) error {
	sboms := [][]string{{"image", "condition", "tool", "format", "spec_version", "packages", "findings",
		"critical", "high", "medium", "low", "quality_score", "quality_flags", "ingested_at"}}
	for _, r := range t.Records {
		d := r.Detail
		sboms = append(sboms, []string{r.Image, r.Condition, Tool(r.Condition), Format(r.Condition), r.SBOM.SpecVersion,
			itoa(r.SBOM.PackageCount), itoa(r.SBOM.VulnCount), itoa(d.Critical), itoa(d.High), itoa(d.Medium), itoa(d.Low),
			itoa(r.SBOM.QualityScore), strings.Join(r.SBOM.QualityFlags, ";"), r.SBOM.IngestedAt})
	}
	pkgs := [][]string{{"image", "condition", "name", "version", "purl", "type", "class", "key",
		"license", "license_source", "scope", "checkability"}}
	for _, p := range t.Packages {
		pkgs = append(pkgs, []string{p.Image, p.Condition, p.Name, p.Version, p.PURL, p.Type, p.Class, p.Key,
			p.License, p.LicenseSource, p.Scope, p.Checkability})
	}
	finds := [][]string{{"image", "condition", "vuln_id", "group", "severity", "purl", "key", "kev", "scope"}}
	for _, f := range t.Findings {
		finds = append(finds, []string{f.Image, f.Condition, f.VulnID, f.Group, f.Severity, f.PURL, f.Key,
			strconv.FormatBool(f.KEV), f.Scope})
	}
	for name, rows := range map[string][][]string{"sboms.csv": sboms, "packages.csv": pkgs, "findings.csv": finds} {
		if err := writeRows(filepath.Join(dir, name), rows); err != nil {
			return err
		}
	}
	return nil
}

func writeRows(path string, rows [][]string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.WriteAll(rows); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func itoa(i int) string { return strconv.Itoa(i) }
