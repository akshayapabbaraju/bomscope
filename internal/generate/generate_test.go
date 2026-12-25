package generate

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateWritesAndResumes(t *testing.T) {
	dir := t.TempDir()
	out := Output(dir, "kyverno", "syft-spdx")
	r := &fakeRunner{stdout: map[string]string{"docker run": `{"spdxVersion":"SPDX-2.3"}`}}
	reused, err := Generate(context.Background(), r, tools, Conditions[0], job, out)
	if err != nil || reused {
		t.Fatalf("Generate = %v, %v", reused, err)
	}
	if got, _ := os.ReadFile(out); string(got) != `{"spdxVersion":"SPDX-2.3"}` {
		t.Fatalf("wrote %q", got)
	}
	r2 := &fakeRunner{}
	if reused, err := Generate(context.Background(), r2, tools, Conditions[0], job, out); err != nil || !reused || len(r2.calls) != 0 {
		t.Fatalf("resume = %v, %v, %d calls", reused, err, len(r2.calls))
	}
}

func TestGenerateRejectsNonJSON(t *testing.T) {
	out := filepath.Join(t.TempDir(), "a", "b.json")
	r := &fakeRunner{stdout: map[string]string{"docker run": "FATAL: no space left"}}
	if _, err := Generate(context.Background(), r, tools, Conditions[0], job, out); err == nil {
		t.Fatal("expected an error for non-JSON output")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("no file should be written for bad output")
	}
}
