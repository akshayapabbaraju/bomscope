package analyze

import (
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/bomhort"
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
	// OS packages: syft adds the source package, trivy does not.
	a.Dependencies = append(a.Dependencies,
		dep("pkg:apk/alpine/libssl1.1@1.1.1t-r2?distro=alpine-3.16.5&upstream=openssl"),
		dep("pkg:deb/debian/zlib1g@1.2.13?distro=debian-12.1"),
		dep("pkg:apk/alpine/musl@1.2.3-r4?distro=alpine-3.16.5"),
		dep("pkg:deb/debian/login@1%3A4.8.1-1?distro=debian-11.5"))
	a.Vulnerabilities = append(a.Vulnerabilities,
		vuln("CVE-7", "pkg:apk/alpine/libssl1.1@1.1.1t-r2?distro=alpine-3.16.5&upstream=openssl"),
		vuln("CVE-8", "pkg:deb/debian/zlib1g@1.2.13?distro=debian-12.1"),
		vuln("CVE-9", "pkg:apk/alpine/musl@1.2.3-r4?distro=alpine-3.16.5"),
		vuln("CVE-10", "pkg:deb/debian/login@1%3A4.8.1-1?distro=debian-11.5"))
	b.Dependencies = append(b.Dependencies,
		dep("pkg:apk/alpine/libssl1.1@1.1.1t-r2?distro=3.16.5"),
		dep("pkg:deb/debian/zlib1g@1.2.13?distro=debian-11"),
		dep("pkg:apk/alpine/musl@1.2.3-r4?distro=3.16.7"),
		dep("pkg:deb/debian/login@4.8.1-1?distro=debian-11.5&epoch=1"))
	tb := Build([]collect.Record{a, b, r2})

	got := map[string]string{}
	for _, m := range tb.Misses() {
		if m.A != "syft-spdx" || m.B != "trivy-cdx" {
			t.Fatalf("unexpected direction %s -> %s", m.A, m.B)
		}
		got[m.Group] = m.Cause
	}
	want := map[string]string{
		"CVE-1":  CausePackageMissing,
		"CVE-2":  CausePURLMissing,
		"CVE-3":  CausePURLDiffers,
		"CVE-4":  CauseVersionMissing,
		"CVE-5":  CauseVersionDiffers,
		"CVE-6":  CauseSamePackage,
		"CVE-7":  CauseSourceMissing,
		"CVE-8":  CauseQualifierDiff, // Debian 12 vs Debian 11
		"CVE-9":  CauseSamePackage,   // 3.16.5 and 3.16.7 are both Alpine v3.16
		"CVE-10": CauseSamePackage,   // epoch in the version or in a qualifier: same
	}
	for g, c := range want {
		if got[g] != c {
			t.Errorf("%s: cause %q, want %q", g, got[g], c)
		}
	}
	counts := CountCauses(tb.Misses())
	if len(counts) != 8 {
		t.Errorf("%d cause counts, want 8", len(counts))
	}
	if err := WriteCauses(t.TempDir(), tb.Misses()); err != nil {
		t.Fatal(err)
	}
}

func dep(purl string) bomhort.Dependency {
	return bomhort.Dependency{Name: purl, PURL: purl}
}

func vuln(id, purl string) bomhort.Vulnerability {
	return bomhort.Vulnerability{VulnID: id, PURL: purl, Severity: "HIGH"}
}
