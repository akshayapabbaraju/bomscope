package analyze

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/collect"
)

func TestRunWritesEveryTable(t *testing.T) {
	net := "pkg:golang/golang.org/x/net@v0.8.0"
	recs := []collect.Record{
		rec("app", "syft-spdx", []string{net, ""}, map[string]string{"CVE-1": net}),
		rec("app", "syft-spdx-r2", []string{net, ""}, map[string]string{"CVE-1": net}),
		rec("app", "trivy-cdx", []string{"pkg:golang/golang.org/x/net"}, nil),
	}
	recs[0].SBOM.QualityScore, recs[2].SBOM.QualityScore = 80, 70
	dir := t.TempDir()
	s, err := Run(Build(recs), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"sboms.csv", "packages.csv", "findings.csv", "pairs.csv", "checkability.csv", "licenses.csv", "causes.csv", "summary.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s not written: %v", f, err)
		}
	}
	if s.SBOMs != 3 || s.Images != 1 || len(s.NoiseFloor) != 1 || s.Misses != 1 || s.Causes[CauseVersionMissing] != 1 {
		t.Fatalf("summary = %+v", s)
	}
	im := s.PerImage[0]
	if im.MinFindings != 0 || im.MaxFindings != 1 || im.MinFindJacc != 0 {
		t.Fatalf("image summary = %+v", im)
	}
	for _, c := range s.Conditions {
		if c.Condition == "trivy-cdx" && (c.NotCheckedShare != 1 || c.MeanQuality != 70) {
			t.Errorf("trivy-cdx summary = %+v", c)
		}
		if c.Condition == "syft-spdx" && c.NotCheckedShare != 0.5 {
			t.Errorf("syft-spdx summary = %+v", c)
		}
	}
}
