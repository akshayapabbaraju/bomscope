package analyze

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/bomhort"
	"github.com/akshayapabbaraju/bomscope/internal/collect"
)

// rec builds a record for tests: packages are PURLs ("" for none), findings are id@purl.
func rec(image, cond string, purls []string, findings map[string]string) collect.Record {
	r := collect.Record{Image: image, Condition: cond, SBOM: bomhort.SBOM{PackageCount: len(purls), VulnCount: len(findings)}}
	for i, p := range purls {
		r.Dependencies = append(r.Dependencies, bomhort.Dependency{Index: i, Name: nameOf(p, i), PURL: p, LicenseSource: "declared", Scope: "transitive"})
	}
	for id, p := range findings {
		r.Vulnerabilities = append(r.Vulnerabilities, bomhort.Vulnerability{VulnID: id, PURL: p, Severity: "high"})
	}
	return r
}

func nameOf(purl string, i int) string {
	if purl == "" {
		return "unnamed-" + string(rune('a'+i))
	}
	return purl
}

func TestBuildAndWriteCSV(t *testing.T) {
	r := rec("app", "syft-spdx", []string{"pkg:golang/golang.org/x/net@v0.8.0", ""}, map[string]string{"GHSA-1": "pkg:golang/golang.org/x/net@v0.8.0"})
	r.Vulnerabilities[0].Aliases = []string{"GO-2023-1", "CVE-2023-9"}
	tb := Build([]collect.Record{r})
	if len(tb.Packages) != 2 || tb.Packages[0].Key != "golang/golang.org/x/net@0.8.0" || tb.Packages[0].Class != "language" || tb.Packages[1].Key != "" {
		t.Fatalf("packages = %+v", tb.Packages)
	}
	if f := tb.Findings[0]; f.Group != "CVE-2023-9" || f.Severity != "HIGH" || f.FindingKey() != "CVE-2023-9|golang/golang.org/x/net@0.8.0" {
		t.Fatalf("finding = %+v", f)
	}
	dir := t.TempDir()
	if err := tb.WriteCSV(dir); err != nil {
		t.Fatal(err)
	}
	for name, rows := range map[string]int{"sboms.csv": 2, "packages.csv": 3, "findings.csv": 2} {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		all, err := csv.NewReader(f).ReadAll()
		f.Close()
		if err != nil || len(all) != rows {
			t.Errorf("%s: %d rows, %v; want %d", name, len(all), err, rows)
		}
	}
}

func TestGroupAndConditionNames(t *testing.T) {
	if g := group("GHSA-b", "", []string{"GO-1", "GHSA-a"}); g != "GHSA-a" {
		t.Errorf("group without CVE = %s", g)
	}
	if Tool("trivy-cdx") != "trivy" || Format("syft-spdx-r2") != "spdx" || Format("x") != "" {
		t.Error("Tool/Format split wrong")
	}
}
