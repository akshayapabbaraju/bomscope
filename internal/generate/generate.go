package generate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Output is where one generated SBOM is written: <dir>/<image>/<condition>.json
func Output(dir, imageID, condition string) string {
	return filepath.Join(dir, imageID, condition+".json")
}

// Generate runs one generator and writes its SBOM atomically. An existing,
// valid SBOM is kept so a long run can resume. The output must be a JSON object.
func Generate(ctx context.Context, r Runner, t Tools, c Condition, j Job, out string) (reused bool, err error) {
	if data, err := os.ReadFile(out); err == nil && json.Valid(data) {
		return true, nil
	}
	argv, err := Argv(t, c, j)
	if err != nil {
		return false, err
	}
	var buf bytes.Buffer
	if err := r.Run(ctx, argv, &buf); err != nil {
		return false, fmt.Errorf("%s/%s: %w", j.ImageID, c.Name, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		return false, fmt.Errorf("%s/%s: output is not a JSON object: %w", j.ImageID, c.Name, err)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return false, err
	}
	tmp := out + ".partial"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o644); err != nil {
		return false, err
	}
	return false, os.Rename(tmp, out)
}
