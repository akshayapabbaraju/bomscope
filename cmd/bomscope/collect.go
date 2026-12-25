package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/akshayapabbaraju/bomscope/internal/bomhort"
	"github.com/akshayapabbaraju/bomscope/internal/collect"
	"github.com/akshayapabbaraju/bomscope/internal/corpus"
	"github.com/akshayapabbaraju/bomscope/internal/stage"
)

func runCollect(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	api := fs.String("api", "http://localhost:8080", "BOMHort API gateway")
	cache := fs.String("cache", ".cache", "cache directory (reads staged.json)")
	corpusPath := fs.String("corpus", "corpus.json", "pinned corpus file")
	bench := fs.String("bench", "bench", "bench directory (reads lib.sh and bomhort.env)")
	out := fs.String("out", filepath.Join("results", time.Now().UTC().Format("2006-01-02")), "output directory")
	timeout := fs.Duration("timeout", 60*time.Minute, "how long to wait for ingestion")
	interval := fs.Duration("interval", 20*time.Second, "time between polls")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var staged stage.Manifest
	data, err := os.ReadFile(filepath.Join(*cache, "staged.json"))
	if err != nil {
		return fmt.Errorf("%w (run: bomscope stage)", err)
	}
	if err := json.Unmarshal(data, &staged); err != nil {
		return err
	}
	c, err := corpus.Load(*corpusPath)
	if err != nil {
		return err
	}
	env, err := readEnvFile(filepath.Join(*bench, "bomhort.env"))
	if err != nil {
		return err
	}
	lib, err := readEnvFile(filepath.Join(*bench, "lib.sh"))
	if err != nil {
		return err
	}
	meta := &collect.Meta{
		RunDate:    time.Now().UTC().Format(time.RFC3339),
		BOMHortSHA: lib["BOMHORT_SHA"],
		API:        *api,
		Env:        env,
		Corpus:     c,
	}
	for _, d := range staged.Duplicates {
		meta.Notes = append(meta.Notes, fmt.Sprintf("%s/%s not ingested: same bytes as %s", d.Image, d.Condition, d.SameAs))
	}
	ctx := context.Background()
	client := bomhort.New(*api)
	sboms, err := collect.Wait(ctx, client, collect.WaitConfig{
		Expect: len(staged.Files), Interval: *interval, Timeout: *timeout, Stable: 2,
	}, stdout)
	if err != nil {
		return err
	}
	recs, err := collect.Fetch(ctx, client, sboms, *out, meta)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "collected %d SBOMs into %s (BOMHort %s)\n", len(recs), *out, short(meta.BOMHortSHA))
	return nil
}

// readEnvFile reads KEY=value lines, skipping comments and shell code.
func readEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	env := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") || strings.ContainsAny(k, " \t") || strings.Contains(v, "$") {
			continue
		}
		env[k] = strings.Trim(v, `"'`)
	}
	return env, sc.Err()
}

func short(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}
