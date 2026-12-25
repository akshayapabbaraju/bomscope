package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/akshayapabbaraju/bomscope/internal/corpus"
	"github.com/akshayapabbaraju/bomscope/internal/generate"
)

// runGenerate saves every corpus image once, then runs every condition on it.
func runGenerate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	path := fs.String("corpus", "corpus.json", "pinned corpus file")
	cache := fs.String("cache", ".cache", "directory for image archives and generated SBOMs")
	only := fs.String("only", "", "generate for this image id only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := corpus.Load(*path)
	if err != nil {
		return err
	}
	if err := c.Validate(true); err != nil {
		return err
	}
	syft, ok1 := c.Generator("syft")
	trivy, ok2 := c.Generator("trivy")
	if !ok1 || !ok2 {
		return errors.New("generators are not pinned (run: bomscope corpus pin)")
	}
	tools := generate.Tools{Syft: syft.Image, Trivy: trivy.Image}
	images, err := filepath.Abs(filepath.Join(*cache, "images"))
	if err != nil {
		return err
	}
	ctx := context.Background()
	done := 0
	for _, img := range c.Images {
		if *only != "" && img.ID != *only {
			continue
		}
		archive := filepath.Join(images, img.ID+".tar")
		if _, err := generate.SaveImage(ctx, runner, img.PinnedRef(), c.Platform, archive); err != nil {
			return err
		}
		job := generate.Job{ImageID: img.ID, ImagesDir: images, TrivyCache: "bomscope-trivy"}
		for _, cond := range generate.Conditions {
			out := generate.Output(filepath.Join(*cache, "sboms"), img.ID, cond.Name)
			reused, err := generate.Generate(ctx, runner, tools, cond, job, out)
			if err != nil {
				return err
			}
			state := "generated"
			if reused {
				state = "kept"
			}
			fmt.Fprintf(stdout, "%-11s %-13s %s\n", img.ID, cond.Name, state)
			done++
		}
	}
	if done == 0 {
		return fmt.Errorf("no image matched %q", *only)
	}
	return nil
}
