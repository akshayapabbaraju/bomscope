package generate

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
)

var versionLine = regexp.MustCompile(`(?m)^Version:\s*v?(\S+)`)

// RepoDigest pulls ref (for one platform, if given) and returns repo@sha256:...
// for the repository named in ref.
func RepoDigest(ctx context.Context, r Runner, ref, platform string) (string, error) {
	pull := []string{"docker", "pull", "--quiet"}
	if platform != "" {
		pull = append(pull, "--platform", platform)
	}
	if err := r.Run(ctx, append(pull, ref), &bytes.Buffer{}); err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := r.Run(ctx, []string{"docker", "image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", ref}, &out); err != nil {
		return "", err
	}
	repo := repoOf(ref)
	for _, line := range strings.Fields(out.String()) {
		if strings.HasPrefix(line, repo+"@sha256:") || strings.HasPrefix("docker.io/"+line, repo+"@sha256:") ||
			strings.HasPrefix(line, "docker.io/"+repo+"@sha256:") || strings.HasPrefix(line, "docker.io/library/"+repo+"@sha256:") {
			return line, nil
		}
	}
	return "", fmt.Errorf("%s: no repo digest for %s in %q", ref, repo, out.String())
}

// ToolVersion asks a generator image for its version.
func ToolVersion(ctx context.Context, r Runner, tool, image string) (string, error) {
	arg := map[string]string{"syft": "version", "trivy": "--version"}[tool]
	if arg == "" {
		return "", fmt.Errorf("unknown tool %q", tool)
	}
	var out bytes.Buffer
	if err := r.Run(ctx, []string{"docker", "run", "--rm", image, arg}, &out); err != nil {
		return "", err
	}
	m := versionLine.FindStringSubmatch(out.String())
	if m == nil {
		return "", fmt.Errorf("%s: no version in %q", tool, out.String())
	}
	return m[1], nil
}

// repoOf strips the tag or digest from an image reference.
func repoOf(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// DigestOf returns the sha256:... part of repo@sha256:...
func DigestOf(repoDigest string) string {
	if i := strings.Index(repoDigest, "@"); i >= 0 {
		return repoDigest[i+1:]
	}
	return ""
}
