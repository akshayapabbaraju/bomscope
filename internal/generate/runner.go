package generate

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Runner runs a command line and writes its standard output to stdout.
// Tests replace it with a fake so nothing here needs Docker.
type Runner interface {
	Run(ctx context.Context, argv []string, stdout io.Writer) error
}

// ExecRunner runs real processes.
type ExecRunner struct{}

// Run implements Runner. Standard error is kept and returned with any failure.
func (ExecRunner) Run(ctx context.Context, argv []string, stdout io.Writer) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdout = stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(argv[:min(3, len(argv))], " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// SaveImage pulls ref for one platform and saves it as a tar archive, so that
// every generator later reads the same bytes. An existing archive is reused.
func SaveImage(ctx context.Context, r Runner, ref, platform, out string) (reused bool, err error) {
	if fi, err := os.Stat(out); err == nil && fi.Size() > 0 {
		return true, nil
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return false, err
	}
	if err := r.Run(ctx, []string{"docker", "pull", "--quiet", "--platform", platform, ref}, io.Discard); err != nil {
		return false, err
	}
	tmp := out + ".partial"
	if err := r.Run(ctx, []string{"docker", "save", "--platform", platform, "-o", tmp, ref}, io.Discard); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return false, os.Rename(tmp, out)
}
