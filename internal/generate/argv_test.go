package generate

import (
	"strings"
	"testing"
)

var tools = Tools{Syft: "anchore/syft@sha256:aa", Trivy: "aquasec/trivy@sha256:bb"}
var job = Job{ImageID: "kyverno", ImagesDir: "/work/images", TrivyCache: "bomscope-trivy"}

func TestArgv(t *testing.T) {
	want := map[string]string{
		"syft-spdx":    "docker run --rm -v /work/images:/in:ro anchore/syft@sha256:aa scan --quiet docker-archive:/in/kyverno.tar -o spdx-json@2.3",
		"syft-cdx":     "docker run --rm -v /work/images:/in:ro anchore/syft@sha256:aa scan --quiet docker-archive:/in/kyverno.tar -o cyclonedx-json",
		"trivy-spdx":   "docker run --rm -v /work/images:/in:ro -v bomscope-trivy:/root/.cache/trivy aquasec/trivy@sha256:bb image --quiet --input /in/kyverno.tar --format spdx-json",
		"trivy-cdx":    "docker run --rm -v /work/images:/in:ro -v bomscope-trivy:/root/.cache/trivy aquasec/trivy@sha256:bb image --quiet --input /in/kyverno.tar --format cyclonedx",
		"syft-spdx-r2": "docker run --rm -v /work/images:/in:ro anchore/syft@sha256:aa scan --quiet docker-archive:/in/kyverno.tar -o spdx-json@2.3",
	}
	if len(Conditions) != len(want) {
		t.Fatalf("%d conditions, want %d", len(Conditions), len(want))
	}
	for _, c := range Conditions {
		argv, err := Argv(tools, c, job)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got := strings.Join(argv, " "); got != want[c.Name] {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, got, want[c.Name])
		}
	}
}

func TestArgvErrors(t *testing.T) {
	tests := []struct {
		name string
		t    Tools
		c    Condition
		j    Job
	}{
		{"no image id", tools, Conditions[0], Job{ImagesDir: "/x"}},
		{"no syft image", Tools{Trivy: "t"}, Conditions[0], job},
		{"no trivy cache", tools, Conditions[2], Job{ImageID: "a", ImagesDir: "/x"}},
		{"unknown tool", tools, Condition{"x", "grype", "spdx"}, job},
		{"unknown format", tools, Condition{"x", "syft", "xml"}, job},
	}
	for _, tt := range tests {
		if _, err := Argv(tt.t, tt.c, tt.j); err == nil {
			t.Errorf("%s: expected an error", tt.name)
		}
	}
}
