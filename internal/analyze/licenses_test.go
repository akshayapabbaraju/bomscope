package analyze

import (
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/collect"
)

func TestLicenseOutcome(t *testing.T) {
	tests := map[string][2]string{
		"declared":       {LicDeclared, "declared"},
		"depsdev":        {LicResolved, "depsdev"},
		"depsdev+latest": {LicResolved, "depsdev"},
		"pypi":           {LicResolved, "pypi"},
		"no-purl":        {LicUnknown, "no-purl"},
		"not-published":  {LicUnknown, "not-published"},
		"":               {LicUnknown, "none"},
	}
	for in, want := range tests {
		if g, d := LicenseOutcome(in); g != want[0] || d != want[1] {
			t.Errorf("LicenseOutcome(%q) = %s, %s; want %v", in, g, d, want)
		}
	}
}

func TestLicensesSummary(t *testing.T) {
	r := rec("app", "syft-spdx", []string{"pkg:npm/a@1", "pkg:npm/b@1", "pkg:npm/c@1", ""}, nil)
	for i, src := range []string{"declared", "npm", "npm+latest", "no-purl"} {
		r.Dependencies[i].LicenseSource = src
	}
	rows := Build([]collect.Record{r}).Licenses()
	want := []LicenseRow{
		{"app", "syft-spdx", LicDeclared, "declared", 1, 0.25},
		{"app", "syft-spdx", LicResolved, "npm", 2, 0.5},
		{"app", "syft-spdx", LicUnknown, "no-purl", 1, 0.25},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows = %+v", rows)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, rows[i], want[i])
		}
	}
	if err := WriteLicenses(t.TempDir(), rows); err != nil {
		t.Fatal(err)
	}
}
