package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akshayapabbaraju/bomscope/internal/corpus"
	"github.com/akshayapabbaraju/bomscope/internal/generate"
)

const fakeDigest = "sha256:59a01a747f3efd6d3356ab1fad19af2b71b604289adee6589bec600933d01a0e"

// digestRunner answers "docker image inspect <ref>" with <repo>@fakeDigest
// and "docker run ... version" with a version line.
type digestRunner struct{}

func (digestRunner) Run(_ context.Context, argv []string, stdout io.Writer) error {
	line := strings.Join(argv, " ")
	switch {
	case strings.HasPrefix(line, "docker image inspect"):
		ref := argv[len(argv)-1]
		repo := ref[:strings.LastIndex(ref, ":")]
		_, err := io.WriteString(stdout, repo+"@"+fakeDigest+"\n")
		return err
	case strings.HasPrefix(line, "docker run"):
		_, err := io.WriteString(stdout, "Version: 9.9.9\n")
		return err
	}
	return nil
}

func TestCorpusPin(t *testing.T) {
	runner = digestRunner{}
	defer func() { runner = generate.ExecRunner{} }()
	data, err := os.ReadFile("../../corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "corpus.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"corpus", "pin", "-corpus", path}, &out, &errOut); code != 0 {
		t.Fatalf("pin exit %d: %s", code, errOut.String())
	}
	c, err := corpus.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(true); err != nil {
		t.Fatalf("pinned corpus does not validate: %v", err)
	}
	if g, ok := c.Generator("trivy"); !ok || g.Version != "9.9.9" || !strings.HasSuffix(g.Image, fakeDigest) {
		t.Fatalf("trivy generator = %+v", g)
	}
}
