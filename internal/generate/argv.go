// Package generate runs SBOM generators (syft, trivy) as Docker containers
// against saved image archives, so every generator reads identical bytes.
package generate

import "fmt"

// Condition is one generator and output format combination.
type Condition struct {
	Name   string // directory and tag name, e.g. "syft-spdx"
	Tool   string // "syft" or "trivy"
	Format string // "spdx" or "cdx"
}

// Conditions are the four study conditions plus a repeated syft-spdx run
// that measures the noise floor (it should match syft-spdx exactly).
var Conditions = []Condition{
	{"syft-spdx", "syft", "spdx"},
	{"syft-cdx", "syft", "cdx"},
	{"trivy-spdx", "trivy", "spdx"},
	{"trivy-cdx", "trivy", "cdx"},
	{"syft-spdx-r2", "syft", "spdx"},
}

// Tools holds the pinned generator image references.
type Tools struct {
	Syft  string // e.g. anchore/syft@sha256:...
	Trivy string // e.g. aquasec/trivy@sha256:...
}

// Job describes one SBOM to generate.
type Job struct {
	ImageID    string // corpus id; the archive is <ImagesDir>/<ImageID>.tar
	ImagesDir  string // absolute host directory holding the archives
	TrivyCache string // Docker volume name for trivy's databases
}

// Argv returns the docker command line that writes one SBOM to stdout.
func Argv(t Tools, c Condition, j Job) ([]string, error) {
	if j.ImageID == "" || j.ImagesDir == "" {
		return nil, fmt.Errorf("job needs an image id and an images dir")
	}
	archive := "/in/" + j.ImageID + ".tar"
	base := []string{"docker", "run", "--rm", "-v", j.ImagesDir + ":/in:ro"}
	switch c.Tool {
	case "syft":
		if t.Syft == "" {
			return nil, fmt.Errorf("no syft image")
		}
		format := map[string]string{"spdx": "spdx-json@2.3", "cdx": "cyclonedx-json"}[c.Format]
		if format == "" {
			return nil, fmt.Errorf("syft: unknown format %q", c.Format)
		}
		return append(base, t.Syft, "scan", "--quiet", "docker-archive:"+archive, "-o", format), nil
	case "trivy":
		if t.Trivy == "" {
			return nil, fmt.Errorf("no trivy image")
		}
		format := map[string]string{"spdx": "spdx-json", "cdx": "cyclonedx"}[c.Format]
		if format == "" {
			return nil, fmt.Errorf("trivy: unknown format %q", c.Format)
		}
		if j.TrivyCache == "" {
			return nil, fmt.Errorf("trivy needs a cache volume")
		}
		return append(base, "-v", j.TrivyCache+":/root/.cache/trivy",
			t.Trivy, "image", "--quiet", "--input", archive, "--format", format), nil
	default:
		return nil, fmt.Errorf("unknown tool %q", c.Tool)
	}
}
