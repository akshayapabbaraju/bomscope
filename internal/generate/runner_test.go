package generate

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRunner records command lines. For "docker save -o <file>" it creates the file.
type fakeRunner struct {
	calls  []string
	stdout map[string]string // command prefix -> output
	fail   string            // command prefix that fails
}

func (f *fakeRunner) Run(_ context.Context, argv []string, stdout io.Writer) error {
	line := strings.Join(argv, " ")
	f.calls = append(f.calls, line)
	if f.fail != "" && strings.HasPrefix(line, f.fail) {
		return errors.New("boom")
	}
	for i, a := range argv {
		if a == "-o" && len(argv) > i+1 && argv[1] == "save" {
			if err := os.WriteFile(argv[i+1], []byte("tar"), 0o644); err != nil {
				return err
			}
		}
	}
	for prefix, out := range f.stdout {
		if strings.HasPrefix(line, prefix) {
			_, err := io.WriteString(stdout, out)
			return err
		}
	}
	return nil
}

func TestSaveImage(t *testing.T) {
	out := filepath.Join(t.TempDir(), "images", "kyverno.tar")
	r := &fakeRunner{}
	reused, err := SaveImage(context.Background(), r, "ghcr.io/kyverno/kyverno:v1.10.0", "linux/amd64", out)
	if err != nil || reused {
		t.Fatalf("SaveImage = %v, %v", reused, err)
	}
	want := []string{
		"docker pull --quiet --platform linux/amd64 ghcr.io/kyverno/kyverno:v1.10.0",
		"docker save --platform linux/amd64 -o " + out + ".partial ghcr.io/kyverno/kyverno:v1.10.0",
	}
	if strings.Join(r.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(r.calls, "\n"), strings.Join(want, "\n"))
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("archive not written: %v", err)
	}
	// second call reuses the archive and runs nothing
	r2 := &fakeRunner{}
	if reused, err := SaveImage(context.Background(), r2, "x", "linux/amd64", out); err != nil || !reused || len(r2.calls) != 0 {
		t.Fatalf("second SaveImage = %v, %v, calls %v", reused, err, r2.calls)
	}
}

func TestSaveImageFailureLeavesNoArchive(t *testing.T) {
	out := filepath.Join(t.TempDir(), "a.tar")
	r := &fakeRunner{fail: "docker save"}
	if _, err := SaveImage(context.Background(), r, "x", "linux/amd64", out); err == nil {
		t.Fatal("expected an error")
	}
	for _, p := range []string{out, out + ".partial"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should not exist after a failed save", p)
		}
	}
}
