package analyze

import (
	"math"
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/collect"
)

func TestPairsKnownAnswers(t *testing.T) {
	net := "pkg:golang/golang.org/x/net@v0.8.0"
	tb := Build([]collect.Record{
		rec("app", "syft-spdx", []string{net, "pkg:golang/a/b@v1", "pkg:golang/c/d@v1"}, map[string]string{"CVE-1": net, "CVE-2": "pkg:golang/a/b@v1"}),
		rec("app", "syft-spdx-r2", []string{net, "pkg:golang/a/b@v1", "pkg:golang/c/d@v1"}, map[string]string{"CVE-1": net, "CVE-2": "pkg:golang/a/b@v1"}),
		// trivy writes the Go version without "v" (same key) and misses c/d and CVE-2
		rec("app", "trivy-cdx", []string{"pkg:golang/golang.org/x/net@0.8.0", "pkg:golang/a/b@v1"}, map[string]string{"CVE-1": net}),
		rec("empty", "syft-spdx", nil, nil),
		rec("empty", "trivy-cdx", nil, nil),
	})
	pairs := tb.Pairs()
	if len(pairs) != 4 {
		t.Fatalf("%d pairs, want 4 (3 for app, 1 for empty)", len(pairs))
	}
	byName := map[string]Pair{}
	for _, p := range pairs {
		byName[p.Image+":"+p.A+":"+p.B] = p
	}
	noise := byName["app:syft-spdx:syft-spdx-r2"]
	if !noise.NoiseFloor || noise.PkgJaccard != 1 || noise.FindJaccard != 1 {
		t.Errorf("noise floor pair = %+v", noise)
	}
	st := byName["app:syft-spdx:trivy-cdx"]
	if st.NoiseFloor || st.PkgShared != 2 || math.Abs(st.PkgJaccard-2.0/3) > 1e-9 || st.FindShared != 1 || st.FindJaccard != 0.5 {
		t.Errorf("syft vs trivy pair = %+v", st)
	}
	if e := byName["empty:syft-spdx:trivy-cdx"]; e.PkgJaccard != 1 || e.PkgA != 0 {
		t.Errorf("two empty SBOMs = %+v, want Jaccard 1", e)
	}
	if err := WritePairs(t.TempDir(), pairs); err != nil {
		t.Fatal(err)
	}
}
