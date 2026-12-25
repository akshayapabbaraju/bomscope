package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/akshayapabbaraju/bomscope/internal/analyze"
	"github.com/akshayapabbaraju/bomscope/internal/collect"
)

func runAnalyze(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: bomscope analyze <results dir>")
	}
	dir := fs.Arg(0)
	recs, _, err := collect.Load(dir)
	if err != nil {
		return err
	}
	s, err := analyze.Run(analyze.Build(recs), dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%d SBOMs, %d images\n\n%-13s %9s %9s %12s %10s %8s\n", s.SBOMs, s.Images,
		"condition", "packages", "findings", "not checked", "lic unknwn", "quality")
	for _, c := range s.Conditions {
		fmt.Fprintf(stdout, "%-13s %9d %9d %11.1f%% %9.1f%% %8.1f\n", c.Condition, c.Packages, c.Findings,
			100*c.NotCheckedShare, 100*c.LicenceUnknown, c.MeanQuality)
	}
	fmt.Fprintf(stdout, "\n%d findings reported by one condition and missed by another:\n", s.Misses)
	for _, cause := range analyze.Causes {
		fmt.Fprintf(stdout, "  %-16s %d\n", cause, s.Causes[cause])
	}
	fmt.Fprintf(stdout, "\nwrote CSV tables and summary.json to %s\n", dir)
	return nil
}
