// Package corpus describes the set of container images the study scans.
package corpus

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
)

// Image is one container image in the study.
type Image struct {
	ID        string `json:"id"`        // short name, also the BOMHort "parent"
	Ref       string `json:"ref"`       // registry/repo:tag as published
	Ecosystem string `json:"ecosystem"` // main language ecosystem: golang, npm, pypi, maven
	Base      string `json:"base"`      // base image family, for the report
	Why       string `json:"why"`       // one line: why this image is in the corpus
	Digest    string `json:"digest,omitempty"`
}

// Corpus is the content of corpus.json.
type Corpus struct {
	Platform   string      `json:"platform"`
	Images     []Image     `json:"images"`
	Generators []Generator `json:"generators,omitempty"`
}

// Generator is an SBOM generator pinned to one image digest.
type Generator struct {
	Name    string `json:"name"`    // "syft" or "trivy"
	Image   string `json:"image"`   // repo@sha256:...
	Version string `json:"version"` // as the tool reports it
}

// Save writes the corpus back as indented JSON.
func (c *Corpus) Save(path string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Generator returns the pinned generator with this name, if any.
func (c *Corpus) Generator(name string) (Generator, bool) {
	for _, g := range c.Generators {
		if g.Name == name {
			return g, true
		}
	}
	return Generator{}, false
}

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	ecosystems    = map[string]bool{"golang": true, "npm": true, "pypi": true, "maven": true}
)

// Load reads and validates a corpus file. Digests are optional here.
func Load(path string) (*Corpus, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Corpus
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(false); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Validate checks the corpus. With requireDigests, every image must be pinned.
// IDs must not start with "_" or "." because BOMHort's watcher skips such files.
func (c *Corpus) Validate(requireDigests bool) error {
	var errs []error
	if c.Platform == "" {
		errs = append(errs, errors.New("platform is empty"))
	}
	if len(c.Images) == 0 {
		errs = append(errs, errors.New("no images"))
	}
	seen := map[string]bool{}
	for i, img := range c.Images {
		where := fmt.Sprintf("images[%d] (%s)", i, img.ID)
		if !idPattern.MatchString(img.ID) {
			errs = append(errs, fmt.Errorf("%s: id must match %s", where, idPattern))
		}
		if seen[img.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", where))
		}
		seen[img.ID] = true
		if img.Ref == "" {
			errs = append(errs, fmt.Errorf("%s: ref is empty", where))
		}
		if !ecosystems[img.Ecosystem] {
			errs = append(errs, fmt.Errorf("%s: unknown ecosystem %q", where, img.Ecosystem))
		}
		switch {
		case img.Digest == "" && requireDigests:
			errs = append(errs, fmt.Errorf("%s: not pinned (run: bomscope corpus pin)", where))
		case img.Digest != "" && !digestPattern.MatchString(img.Digest):
			errs = append(errs, fmt.Errorf("%s: digest %q is not sha256:<64 hex>", where, img.Digest))
		}
	}
	return errors.Join(errs...)
}

// PinnedRef returns repo@digest when the image is pinned, otherwise Ref.
func (img Image) PinnedRef() string {
	if img.Digest == "" {
		return img.Ref
	}
	repo := img.Ref
	// strip the tag, keep a registry port such as localhost:5000/x
	for i := len(repo) - 1; i >= 0 && repo[i] != '/'; i-- {
		if repo[i] == ':' {
			repo = repo[:i]
			break
		}
	}
	return repo + "@" + img.Digest
}
