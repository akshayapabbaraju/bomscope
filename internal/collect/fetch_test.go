package collect

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/bomhort"
)

func TestParseSource(t *testing.T) {
	img, cond, err := ParseSource("kyverno/syft-spdx/kyverno.syft-spdx/sbom.json")
	if err != nil || img != "kyverno" || cond != "syft-spdx" {
		t.Fatalf("ParseSource = %q, %q, %v", img, cond, err)
	}
	for _, bad := range []string{"sbom.json", "a/b/c/sbom.json", "kyverno/x/kyverno.y/sbom.json"} {
		if _, _, err := ParseSource(bad); err == nil {
			t.Errorf("ParseSource(%q) should fail", bad)
		}
	}
}

func TestFetchAndLoadRoundTrip(t *testing.T) {
	src := func(img, cond string) bomhort.SBOM {
		p := img + "." + cond
		return bomhort.SBOM{ID: p, Project: p, SourceFile: img + "/" + cond + "/" + p + "/sbom.json", IngestedAt: "2026-12-25T10:0" + string(rune('0'+len(cond)%10)) + ":00Z"}
	}
	sboms := []bomhort.SBOM{src("kyverno", "trivy-cdx"), src("kyverno", "syft-spdx"), {ID: "x", SourceFile: "elsewhere.json"}}
	api := &fakeAPI{
		vulns:  map[string][]bomhort.Vulnerability{"kyverno.syft-spdx": {{VulnID: "GHSA-1", PURL: "pkg:golang/a@v1"}}},
		raw:    map[string]string{"/api/v1/stats/dashboard": `{"total_sboms":2}`},
		deps:   []map[string]int{{}},
		states: [][]bomhort.SBOM{nil},
	}
	api.call = 1
	dir := t.TempDir()
	meta := &Meta{BOMHortSHA: "ecc08e3"}
	recs, err := Fetch(context.Background(), api, sboms, dir, meta)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Condition != "syft-spdx" || len(recs[0].Vulnerabilities) != 1 {
		t.Fatalf("records = %+v", recs)
	}
	if len(meta.Notes) != 1 || !strings.Contains(meta.Notes[0], "elsewhere.json") {
		t.Fatalf("notes = %v", meta.Notes)
	}
	if meta.Snapshots["/api/v1/stats/dashboard"] != "raw/stats_dashboard.json" ||
		!strings.HasPrefix(meta.Snapshots["/api/v1/kev/status"], "unavailable") {
		t.Fatalf("snapshots = %v", meta.Snapshots)
	}
	if _, err := os.Stat(filepath.Join(dir, "raw", "kyverno.trivy-cdx.json")); err != nil {
		t.Fatal(err)
	}
	back, m2, err := Load(dir)
	if err != nil || len(back) != 2 || m2.BOMHortSHA != "ecc08e3" || back[0].Vulnerabilities[0].VulnID != "GHSA-1" {
		t.Fatalf("Load = %d records, %+v, %v", len(back), m2, err)
	}
}
