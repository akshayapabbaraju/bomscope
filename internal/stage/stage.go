// Package stage copies generated SBOMs into the directory tree that BOMHort's
// ingestion watcher reads, using INGEST_PATH_LAYOUT=parent/tag/project:
//
//	<root>/<image>/<condition>/<image>.<condition>/sbom.json
//
// so BOMHort records parent=image, tag=condition, project=image.condition.
package stage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Layout is the INGEST_PATH_LAYOUT value this tree is built for.
const Layout = "parent/tag/project"

// File is one staged SBOM.
type File struct {
	Image     string `json:"image"`
	Condition string `json:"condition"`
	Project   string `json:"project"`
	Path      string `json:"path"` // relative to the staging root
	SHA256    string `json:"sha256"`
}

// Duplicate is an SBOM left out because its bytes equal an earlier one.
// BOMHort's watcher would skip it anyway ("same content as an earlier file").
type Duplicate struct {
	Image, Condition, SameAs string
}

// Manifest lists what was staged. It is written outside the staging root,
// because every file under the root is offered to BOMHort as an SBOM.
type Manifest struct {
	Layout     string      `json:"layout"`
	Files      []File      `json:"files"`
	Duplicates []Duplicate `json:"duplicates,omitempty"`
}

// Stage copies <src>/<image>/<condition>.json into root. The root's contents
// are removed first, but the root directory itself is kept: running BOMHort
// containers bind-mount it, and on Docker Desktop a deleted and re-created
// directory is no longer the one they see.
func Stage(src, root string) (*Manifest, error) {
	inputs, err := filepath.Glob(filepath.Join(src, "*", "*.json"))
	if err != nil {
		return nil, err
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("no SBOMs under %s", src)
	}
	// Repeat runs ("-r2") sort after the original, so the original is staged
	// and the repeat is the one reported as a duplicate.
	sort.Slice(inputs, func(i, j int) bool {
		ri, rj := strings.HasSuffix(inputs[i], "-r2.json"), strings.HasSuffix(inputs[j], "-r2.json")
		if filepath.Dir(inputs[i]) != filepath.Dir(inputs[j]) || ri == rj {
			return inputs[i] < inputs[j]
		}
		return rj
	})
	if err := emptyDir(root); err != nil {
		return nil, err
	}
	m := &Manifest{Layout: Layout}
	seen := map[string]string{} // sha256 -> image/condition
	for _, in := range inputs {
		image := filepath.Base(filepath.Dir(in))
		cond := strings.TrimSuffix(filepath.Base(in), ".json")
		if err := checkName(image); err != nil {
			return nil, err
		}
		if err := checkName(cond); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(in)
		if err != nil {
			return nil, err
		}
		if !json.Valid(data) {
			return nil, fmt.Errorf("%s is not valid JSON", in)
		}
		sum := sha256.Sum256(data)
		hash := hex.EncodeToString(sum[:])
		if first, ok := seen[hash]; ok {
			m.Duplicates = append(m.Duplicates, Duplicate{Image: image, Condition: cond, SameAs: first})
			continue
		}
		seen[hash] = image + "/" + cond
		project := image + "." + cond
		rel := filepath.Join(image, cond, project, "sbom.json")
		dst := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return nil, err
		}
		m.Files = append(m.Files, File{Image: image, Condition: cond, Project: project, Path: rel, SHA256: hash})
	}
	return m, nil
}

// emptyDir removes everything inside dir, creating dir if it is missing.
func emptyDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// checkName rejects names BOMHort would skip or treat as VEX.
func checkName(name string) error {
	switch {
	case name == "" || strings.HasPrefix(name, "_") || strings.HasPrefix(name, "."):
		return fmt.Errorf("%q: names starting with _ or . are skipped by BOMHort", name)
	case strings.Contains(name, "vex"):
		return fmt.Errorf("%q: names containing \"vex\" may be read as VEX documents", name)
	}
	return nil
}

// Save writes the manifest as JSON.
func (m *Manifest) Save(path string) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
