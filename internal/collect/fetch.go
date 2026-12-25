package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/akshayapabbaraju/bomscope/internal/bomhort"
	"github.com/akshayapabbaraju/bomscope/internal/corpus"
)

// Record is everything BOMHort said about one SBOM.
type Record struct {
	Image           string                  `json:"image"`
	Condition       string                  `json:"condition"`
	SBOM            bomhort.SBOM            `json:"sbom"`
	Detail          bomhort.Detail          `json:"detail"`
	Dependencies    []bomhort.Dependency    `json:"dependencies"`
	Vulnerabilities []bomhort.Vulnerability `json:"vulnerabilities"`
}

// Meta pins what a run measured, so it can be reproduced and compared.
type Meta struct {
	RunDate     string            `json:"run_date"`
	BOMHortSHA  string            `json:"bomhort_sha"`
	API         string            `json:"api"`
	Env         map[string]string `json:"bomhort_env"`
	Corpus      *corpus.Corpus    `json:"corpus"`
	SBOMs       int               `json:"sboms"`
	IngestFirst string            `json:"ingest_first"`
	IngestLast  string            `json:"ingest_last"`
	Snapshots   map[string]string `json:"snapshots"` // endpoint -> file, or "unavailable: ..."
	Notes       []string          `json:"notes,omitempty"`
}

// Snapshots are fleet-wide endpoints saved as-is for reproducibility.
var Snapshots = []string{
	"/api/v1/stats/dashboard",
	"/api/v1/stats/quality",
	"/api/v1/licenses/sources",
	"/api/v1/kev/status",
	"/api/v1/epss/status",
}

// ParseSource splits "<image>/<condition>/<image>.<condition>/sbom.json".
func ParseSource(sourceFile string) (image, condition string, err error) {
	parts := strings.Split(sourceFile, "/")
	if len(parts) != 4 || parts[2] != parts[0]+"."+parts[1] {
		return "", "", fmt.Errorf("source file %q is not in the bomscope layout", sourceFile)
	}
	return parts[0], parts[1], nil
}

// Fetch reads every SBOM's details, packages and findings, and writes them
// with the fleet-wide snapshots under dir/raw.
func Fetch(ctx context.Context, api API, sboms []bomhort.SBOM, dir string, meta *Meta) ([]Record, error) {
	raw := filepath.Join(dir, "raw")
	if err := os.MkdirAll(raw, 0o755); err != nil {
		return nil, err
	}
	var recs []Record
	for _, s := range sboms {
		image, cond, err := ParseSource(s.SourceFile)
		if err != nil {
			meta.Notes = append(meta.Notes, "ignored: "+err.Error())
			continue
		}
		r := Record{Image: image, Condition: cond, SBOM: s}
		if r.Detail, err = api.Detail(ctx, s.ID); err != nil {
			return nil, err
		}
		if r.Dependencies, err = api.Dependencies(ctx, s.ID); err != nil {
			return nil, err
		}
		if r.Vulnerabilities, err = api.Vulnerabilities(ctx, s.ID); err != nil {
			return nil, err
		}
		if err := writeJSON(filepath.Join(raw, s.Project+".json"), r); err != nil {
			return nil, err
		}
		recs = append(recs, r)
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Image != recs[j].Image {
			return recs[i].Image < recs[j].Image
		}
		return recs[i].Condition < recs[j].Condition
	})
	meta.Snapshots = map[string]string{}
	for _, path := range Snapshots {
		name := strings.ReplaceAll(strings.TrimPrefix(path, "/api/v1/"), "/", "_") + ".json"
		body, err := api.Get(ctx, path)
		if err != nil {
			meta.Snapshots[path] = "unavailable: " + err.Error()
			continue
		}
		if err := os.WriteFile(filepath.Join(raw, name), body, 0o644); err != nil {
			return nil, err
		}
		meta.Snapshots[path] = "raw/" + name
	}
	meta.SBOMs = len(recs)
	for _, r := range recs {
		at := r.SBOM.IngestedAt
		if meta.IngestFirst == "" || at < meta.IngestFirst {
			meta.IngestFirst = at
		}
		if at > meta.IngestLast {
			meta.IngestLast = at
		}
	}
	return recs, writeJSON(filepath.Join(dir, "meta.json"), meta)
}

// Load reads a collected run back from dir.
func Load(dir string) ([]Record, *Meta, error) {
	var meta Meta
	if err := readJSON(filepath.Join(dir, "meta.json"), &meta); err != nil {
		return nil, nil, err
	}
	files, err := filepath.Glob(filepath.Join(dir, "raw", "*.*.json"))
	if err != nil {
		return nil, nil, err
	}
	var recs []Record
	for _, f := range files {
		var r Record
		if err := readJSON(f, &r); err != nil {
			return nil, nil, err
		}
		if r.Image == "" { // a fleet-wide snapshot, not a record
			continue
		}
		recs = append(recs, r)
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Image != recs[j].Image {
			return recs[i].Image < recs[j].Image
		}
		return recs[i].Condition < recs[j].Condition
	})
	if len(recs) == 0 {
		return nil, nil, fmt.Errorf("no records under %s/raw", dir)
	}
	return recs, &meta, nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
