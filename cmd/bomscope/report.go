package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/akshayapabbaraju/bomscope/internal/analyze"
	"github.com/akshayapabbaraju/bomscope/internal/collect"
	"github.com/akshayapabbaraju/bomscope/internal/report"
)

func runReport(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: bomscope report <results dir>")
	}
	dir := fs.Arg(0)
	recs, meta, err := collect.Load(dir)
	if err != nil {
		return err
	}
	t := analyze.Build(recs)
	s, err := analyze.Run(t, dir)
	if err != nil {
		return err
	}
	out := filepath.Join(dir, "report")
	if err := report.Write(report.Build(t, s, meta), out); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s and %s\n", filepath.Join(out, "index.html"), filepath.Join(out, "REPORT.md"))
	return nil
}
