package analyze

import (
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/collect"
)

func TestMissesAttributeCauses(t *testing.T) {
	a := rec("app", "syft-spdx", []string{
		"pkg:npm/gone@1.0.0",
		"pkg:npm/nopurl@1.0.0",
		"pkg:maven/org.x/jarlib@2.0",
		"pkg:npm/noversion@1.0.0",
		"pkg:npm/older@1.0.0",
		"pkg:npm/same@1.0.0",
	}, map[string]string{
		"CVE-1": "pkg:npm/gone@1.0.0",
		"CVE-2": "pkg:npm/nopurl@1.0.0",
		"CVE-3": "pkg:maven/org.x/jarlib@2.0",
		"CVE-4": "pkg:npm/noversion@1.0.0",
		"CVE-5": "pkg:npm/older@1.0.0",
		"CVE-6": "pkg:npm/same@1.0.0",
	})
	b := rec("app", "trivy-cdx", []string{
		"",                       // nopurl, listed by name only
		"pkg:generic/jarlib@2.0", // same name, other PURL type
		"pkg:npm/noversion",      // no version
		"pkg:npm/older@2.0.0",    // another version
		"pkg:npm/same@1.0.0",     // same package, finding still missing
	}, nil)
	b.Dependencies[0].Name = "nopurl"
	b.Dependencies[1].Name = "jarlib"
	r2 := rec("app", "syft-spdx-r2", nil, nil) // repeats are never compared
	tb := Build([]collect.Record{a, b, r2})

	got := map[string]string{}
	for _, m := range tb.Misses() {
		if m.A != "syft-spdx" || m.B != "trivy-cdx" {
			t.Fatalf("unexpected direction %s -> %s", m.A, m.B)
		}
		got[m.Group] = m.Cause
	}
	want := map[string]string{
		"CVE-1": CausePackageMissing,
		"CVE-2": CausePURLMissing,
		"CVE-3": CausePURLDiffers,
		"CVE-4": CauseVersionMissing,
		"CVE-5": CauseVersionDiffers,
		"CVE-6": CauseSamePackage,
	}
	for g, c := range want {
		if got[g] != c {
			t.Errorf("%s: cause %q, want %q", g, got[g], c)
		}
	}
	counts := CountCauses(tb.Misses())
	if len(counts) != 6 {
		t.Errorf("%d cause counts, want 6", len(counts))
	}
	if err := WriteCauses(t.TempDir(), tb.Misses()); err != nil {
		t.Fatal(err)
	}
}
