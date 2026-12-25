package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/analyze"
	"github.com/akshayapabbaraju/bomscope/internal/bomhort"
	"github.com/akshayapabbaraju/bomscope/internal/collect"
	"github.com/akshayapabbaraju/bomscope/internal/corpus"
)

func record(cond string, purls []string, vulnPURL string) collect.Record {
	r := collect.Record{Image: "app", Condition: cond, SBOM: bomhort.SBOM{PackageCount: len(purls), QualityScore: 75}}
	for _, p := range purls {
		r.Dependencies = append(r.Dependencies, bomhort.Dependency{Name: p, PURL: p, LicenseSource: "depsdev"})
	}
	if vulnPURL != "" {
		r.Vulnerabilities = []bomhort.Vulnerability{{VulnID: "GHSA-x", CVEID: "CVE-2026-1", PURL: vulnPURL, Severity: "HIGH"}}
		r.SBOM.VulnCount = 1
	}
	return r
}

func TestWriteReport(t *testing.T) {
	net := "pkg:golang/golang.org/x/net@v0.8.0"
	var recs []collect.Record
	for _, c := range append(MainConds, "syft-spdx-r2") {
		if strings.HasPrefix(c, "trivy") {
			recs = append(recs, record(c, []string{"pkg:golang/golang.org/x/net"}, ""))
		} else {
			recs = append(recs, record(c, []string{net}, net))
		}
	}
	tb := analyze.Build(recs)
	dir := t.TempDir()
	s, err := analyze.Run(tb, dir)
	if err != nil {
		t.Fatal(err)
	}
	meta := &collect.Meta{RunDate: "2026-12-25", BOMHortSHA: "ecc08e3843a24117a8f937688ff1672e4f642b5f",
		Corpus: &corpus.Corpus{Images: []corpus.Image{{ID: "app", Ref: "x/app:1", Digest: "sha256:0123456789abcdef0123"}}},
		Env:    map[string]string{"SKIP_OSV": "false"}}
	out := filepath.Join(dir, "report")
	if err := Write(Build(tb, s, meta), out); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"index.html", "REPORT.md", "findings.svg", "checkability.svg", "licences.svg", "overlap.svg", "quality.svg"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	md, _ := os.ReadFile(filepath.Join(out, "REPORT.md"))
	for _, want := range []string{"| syft-spdx | 1 | 1 | 0.0% |", "| trivy-cdx | 1 | 0 | 100.0% |", "`version-missing`", "![Findings per image](findings.svg)", "`SKIP_OSV=false`"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("REPORT.md does not contain %q", want)
		}
	}
	page, _ := os.ReadFile(filepath.Join(out, "index.html"))
	if strings.Count(string(page), "<svg") != 5 || !strings.Contains(string(page), "sha256:0123456789ab…") {
		t.Error("index.html must inline five charts and shorten digests")
	}
}
