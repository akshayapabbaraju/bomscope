package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/akshayapabbaraju/bomscope/internal/corpus"
)

func runCorpus(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("missing subcommand: check")
	}
	fs := flag.NewFlagSet("corpus "+args[0], flag.ContinueOnError)
	path := fs.String("corpus", "corpus.json", "corpus file")
	pinned := fs.Bool("pinned", false, "require every image to be pinned by digest")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "check":
		c, err := corpus.Load(*path)
		if err != nil {
			return err
		}
		if err := c.Validate(*pinned); err != nil {
			return err
		}
		for _, img := range c.Images {
			fmt.Fprintf(stdout, "%-11s %-7s %s\n", img.ID, img.Ecosystem, img.PinnedRef())
		}
		fmt.Fprintf(stdout, "%d images, platform %s: ok\n", len(c.Images), c.Platform)
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}
