package stage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestStage(t *testing.T) {
	src, root := t.TempDir(), filepath.Join(t.TempDir(), "sboms")
	write(t, filepath.Join(src, "kyverno", "syft-spdx.json"), `{"a":1}`)
	write(t, filepath.Join(src, "kyverno", "syft-spdx-r2.json"), `{"a":1}`) // identical bytes
	write(t, filepath.Join(src, "kyverno", "trivy-cdx.json"), `{"b":2}`)
	write(t, filepath.Join(root, "stale", "old.json"), `{}`) // removed by Stage
	before, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}

	m, err := Stage(src, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 2 || len(m.Duplicates) != 1 {
		t.Fatalf("files=%d duplicates=%d", len(m.Files), len(m.Duplicates))
	}
	if d := m.Duplicates[0]; d.Condition != "syft-spdx-r2" || d.SameAs != "kyverno/syft-spdx" {
		t.Fatalf("duplicate = %+v", d)
	}
	want := filepath.Join(root, "kyverno", "syft-spdx", "kyverno.syft-spdx", "sbom.json")
	if got, err := os.ReadFile(want); err != nil || string(got) != `{"a":1}` {
		t.Fatalf("staged file %s: %q, %v", want, got, err)
	}
	if _, err := os.Stat(filepath.Join(root, "stale")); !os.IsNotExist(err) {
		t.Fatal("stale files must be removed")
	}
	// The root itself must survive: BOMHort containers bind-mount it.
	after, err := os.Stat(root)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("the staging root was replaced instead of emptied")
	}
	if m.Files[0].Project != "kyverno.syft-spdx" || m.Layout != "parent/tag/project" {
		t.Fatalf("manifest = %+v", m)
	}
}

func TestStageRejects(t *testing.T) {
	tests := map[string]string{
		"_hidden/syft-spdx.json": "skipped by BOMHort",
		"app/my-vex.json":        "VEX",
		"app/syft-spdx.json":     "not valid JSON",
	}
	for rel, want := range tests {
		src := t.TempDir()
		write(t, filepath.Join(src, rel), "not json")
		_, err := Stage(src, filepath.Join(t.TempDir(), "out"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", rel, err, want)
		}
	}
	if _, err := Stage(t.TempDir(), t.TempDir()); err == nil {
		t.Error("expected an error for an empty source")
	}
}
