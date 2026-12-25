package analyze

import (
	"strings"
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/collect"
)

func TestCheckability(t *testing.T) {
	vuln := "pkg:npm/lodash@4.17.20"
	tb := Build([]collect.Record{rec("app", "trivy-cdx", []string{
		"",                          // no purl
		"pkg:golang/github.com/x/y", // no version
		"pkg:generic/openssl@3.0",   // OSV has no "generic" ecosystem
		vuln,                        // has a finding
		"pkg:npm/left-pad@1.3.0",    // checked, nothing found
	}, map[string]string{"GHSA-1": vuln})})
	tb.Checkability()
	want := []string{NoPURL, NoVersion, NotInOSV, WithFindings, Clean}
	for i, p := range tb.Packages {
		if p.Checkability != want[i] {
			t.Errorf("%s: %s, want %s", p.PURL, p.Checkability, want[i])
		}
	}
	rows := tb.CheckSummary()
	if len(rows) != 1 || rows[0].Total != 5 || rows[0].NotCheckedShare() != 0.6 {
		t.Fatalf("summary = %+v share %.2f", rows, rows[0].NotCheckedShare())
	}
	if err := WriteCheckability(t.TempDir(), rows); err != nil {
		t.Fatal(err)
	}
	if (CheckRow{}).NotCheckedShare() != 0 {
		t.Error("empty row share must be 0")
	}
}

func TestBinaryNameOnly(t *testing.T) {
	syft := rec("img", "syft-spdx", []string{
		"pkg:apk/alpine/libssl3@3.1.2-r0?distro=alpine-3.18.3&upstream=openssl",
		"pkg:apk/alpine/musl@1.2.4-r1?distro=alpine-3.18.3&upstream=musl",
	}, nil)
	trivy := rec("img", "trivy-cdx", []string{
		"pkg:apk/alpine/libssl3@3.1.2-r0?distro=3.18.3", // source is openssl: queried under the wrong name
		"pkg:apk/alpine/musl@1.2.4-r1?distro=3.18.3",    // binary and source names match
	}, nil)
	tb := Build([]collect.Record{syft, trivy})
	tb.Checkability()
	for _, p := range tb.Packages {
		want := Clean
		if p.Condition == "trivy-cdx" && strings.Contains(p.PURL, "/libssl3@") {
			want = BinaryName
		}
		if p.Checkability != want {
			t.Errorf("%s %s: %s, want %s", p.Condition, p.PURL, p.Checkability, want)
		}
	}
}
