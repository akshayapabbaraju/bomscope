package generate

import (
	"context"
	"testing"
)

const d = "sha256:59a01a747f3efd6d3356ab1fad19af2b71b604289adee6589bec600933d01a0e"

func TestRepoDigest(t *testing.T) {
	tests := []struct {
		ref, inspect, want string
	}{
		{"ghcr.io/kyverno/kyverno:v1.10.0", "ghcr.io/kyverno/kyverno@" + d + "\n", "ghcr.io/kyverno/kyverno@" + d},
		{"anchore/syft:latest", "anchore/syft@" + d + "\n", "anchore/syft@" + d},
		{"nodered/node-red:3.1.0", "other/repo@sha256:1\nnodered/node-red@" + d + "\n", "nodered/node-red@" + d},
		{"localhost:5000/app:1", "localhost:5000/app@" + d, "localhost:5000/app@" + d},
	}
	for _, tt := range tests {
		r := &fakeRunner{stdout: map[string]string{"docker image inspect": tt.inspect}}
		got, err := RepoDigest(context.Background(), r, tt.ref, "linux/amd64")
		if err != nil || got != tt.want {
			t.Errorf("RepoDigest(%q) = %q, %v; want %q", tt.ref, got, err, tt.want)
		}
		if r.calls[0] != "docker pull --quiet --platform linux/amd64 "+tt.ref {
			t.Errorf("first call %q", r.calls[0])
		}
	}
	r := &fakeRunner{stdout: map[string]string{"docker image inspect": "unrelated/x@" + d}}
	if _, err := RepoDigest(context.Background(), r, "a/b:1", ""); err == nil {
		t.Error("expected an error when no digest matches the repository")
	}
}

func TestToolVersion(t *testing.T) {
	r := &fakeRunner{stdout: map[string]string{
		"docker run --rm anchore/syft@x version":    "Application:   syft\nVersion:       1.58.0\n",
		"docker run --rm aquasec/trivy@y --version": "Version: 0.77.0\nVulnerability DB: ...\n",
	}}
	if v, err := ToolVersion(context.Background(), r, "syft", "anchore/syft@x"); err != nil || v != "1.58.0" {
		t.Errorf("syft version = %q, %v", v, err)
	}
	if v, err := ToolVersion(context.Background(), r, "trivy", "aquasec/trivy@y"); err != nil || v != "0.77.0" {
		t.Errorf("trivy version = %q, %v", v, err)
	}
	if _, err := ToolVersion(context.Background(), r, "grype", "g"); err == nil {
		t.Error("expected an error for an unknown tool")
	}
}

func TestDigestOf(t *testing.T) {
	if got := DigestOf("a/b@" + d); got != d {
		t.Errorf("DigestOf = %q", got)
	}
	if got := DigestOf("a/b:1"); got != "" {
		t.Errorf("DigestOf without digest = %q", got)
	}
}
