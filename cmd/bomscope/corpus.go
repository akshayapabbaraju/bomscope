package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/akshayapabbaraju/bomscope/internal/corpus"
	"github.com/akshayapabbaraju/bomscope/internal/generate"
)

// runner is replaced in tests.
var runner generate.Runner = generate.ExecRunner{}

func runCorpus(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("missing subcommand: check or pin")
	}
	fs := flag.NewFlagSet("corpus "+args[0], flag.ContinueOnError)
	path := fs.String("corpus", "corpus.json", "corpus file")
	pinned := fs.Bool("pinned", false, "require every image to be pinned by digest")
	syft := fs.String("syft", "anchore/syft:latest", "syft image to pin (pin only)")
	trivy := fs.String("trivy", "aquasec/trivy:latest", "trivy image to pin (pin only)")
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
	case "pin":
		c, err := corpus.Load(*path)
		if err != nil {
			return err
		}
		if err := pin(context.Background(), c, *syft, *trivy, stdout); err != nil {
			return err
		}
		return c.Save(*path)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

// pin records the digest of every corpus image and of both generators.
func pin(ctx context.Context, c *corpus.Corpus, syft, trivy string, stdout io.Writer) error {
	for i, img := range c.Images {
		rd, err := generate.RepoDigest(ctx, runner, img.Ref, c.Platform)
		if err != nil {
			return err
		}
		c.Images[i].Digest = generate.DigestOf(rd)
		fmt.Fprintf(stdout, "%-11s %s\n", img.ID, c.Images[i].Digest)
	}
	c.Generators = nil
	for _, t := range []struct{ name, ref string }{{"syft", syft}, {"trivy", trivy}} {
		rd, err := generate.RepoDigest(ctx, runner, t.ref, "")
		if err != nil {
			return err
		}
		v, err := generate.ToolVersion(ctx, runner, t.name, rd)
		if err != nil {
			return err
		}
		c.Generators = append(c.Generators, corpus.Generator{Name: t.name, Image: rd, Version: v})
		fmt.Fprintf(stdout, "%-11s %s (%s)\n", t.name, rd, v)
	}
	return c.Validate(true)
}
