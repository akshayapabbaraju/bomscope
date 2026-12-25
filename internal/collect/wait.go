// Package collect waits until BOMHort has finished ingesting the staged SBOMs
// and then reads every answer the study needs through the REST API.
package collect

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/akshayapabbaraju/bomscope/internal/bomhort"
)

// API is the part of the BOMHort client the collector uses.
type API interface {
	SBOMs(ctx context.Context) ([]bomhort.SBOM, error)
	Dependencies(ctx context.Context, id string) ([]bomhort.Dependency, error)
	Vulnerabilities(ctx context.Context, id string) ([]bomhort.Vulnerability, error)
	Detail(ctx context.Context, id string) (bomhort.Detail, error)
	Get(ctx context.Context, path string) ([]byte, error)
}

// WaitConfig controls Wait.
type WaitConfig struct {
	Expect   int           // number of SBOMs that must be present
	Interval time.Duration // time between polls
	Timeout  time.Duration
	Stable   int // polls in a row with unchanged finding totals (at least 1)
	Sleep    func(context.Context, time.Duration) error
}

// Wait polls until all three hold:
//  1. at least Expect SBOMs are listed;
//  2. every SBOM has packages, and its dependency list is as long as its
//     package_count (the list is empty while BOMHort is still writing it);
//  3. the package and finding totals did not change for Stable polls in a row
//     (vulnerability matching finishes after the packages are written).
func Wait(ctx context.Context, api API, cfg WaitConfig, log io.Writer) ([]bomhort.SBOM, error) {
	if cfg.Stable < 1 {
		cfg.Stable = 1
	}
	sleep := cfg.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	deadline := time.Now().Add(cfg.Timeout)
	complete := map[string]bool{} // sbom id -> dependency list was complete
	lastSum, stable := "", 0
	for {
		sboms, err := api.SBOMs(ctx)
		if err != nil {
			return nil, err
		}
		var pending []string
		for _, s := range sboms {
			if complete[s.ID] {
				continue
			}
			if s.PackageCount == 0 {
				pending = append(pending, s.SourceFile+" (no packages yet)")
				continue
			}
			deps, err := api.Dependencies(ctx, s.ID)
			if err != nil && !bomhort.IsNotFound(err) {
				return nil, err
			}
			if len(deps) != s.PackageCount {
				pending = append(pending, fmt.Sprintf("%s (%d of %d packages)", s.SourceFile, len(deps), s.PackageCount))
				continue
			}
			complete[s.ID] = true
		}
		sum := totals(sboms)
		if len(sboms) >= cfg.Expect && len(pending) == 0 && sum == lastSum {
			stable++
		} else {
			stable = 0
		}
		lastSum = sum
		fmt.Fprintf(log, "%s  %d/%d SBOMs listed, %d still ingesting, totals %s\n",
			time.Now().Format("15:04:05"), len(sboms), cfg.Expect, len(pending), sum)
		if stable >= cfg.Stable {
			return sboms, nil
		}
		if time.Now().After(deadline) {
			sort.Strings(pending)
			return nil, fmt.Errorf("timed out: %d/%d SBOMs listed; still ingesting: %s",
				len(sboms), cfg.Expect, strings.Join(pending, "; "))
		}
		if err := sleep(ctx, cfg.Interval); err != nil {
			return nil, err
		}
	}
}

// totals summarises what BOMHort reports, to see when matching has settled.
func totals(sboms []bomhort.SBOM) string {
	pkgs, vulns := 0, 0
	for _, s := range sboms {
		pkgs += s.PackageCount
		vulns += s.VulnCount
	}
	return fmt.Sprintf("packages=%d findings=%d", pkgs, vulns)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
