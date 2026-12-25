package main

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/akshayapabbaraju/bomscope/internal/stage"
)

func runStage(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("stage", flag.ContinueOnError)
	cache := fs.String("cache", ".cache", "directory holding generated SBOMs")
	root := fs.String("out", "bench/sboms", "staging root mounted into BOMHort")
	if err := fs.Parse(args); err != nil {
		return err
	}
	m, err := stage.Stage(filepath.Join(*cache, "sboms"), *root)
	if err != nil {
		return err
	}
	for _, d := range m.Duplicates {
		fmt.Fprintf(stdout, "left out %s/%s: same bytes as %s\n", d.Image, d.Condition, d.SameAs)
	}
	fmt.Fprintf(stdout, "staged %d SBOMs under %s (layout %s)\n", len(m.Files), *root, m.Layout)
	return m.Save(filepath.Join(*cache, "staged.json"))
}
