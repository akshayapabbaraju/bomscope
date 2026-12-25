package collect

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/akshayapabbaraju/bomscope/internal/bomhort"
)

// fakeAPI replays a sequence of states, one per SBOMs() call.
type fakeAPI struct {
	states [][]bomhort.SBOM
	deps   []map[string]int // per state: sbom id -> length of its dependency list
	call   int
	vulns  map[string][]bomhort.Vulnerability
	raw    map[string]string
}

func (f *fakeAPI) SBOMs(context.Context) ([]bomhort.SBOM, error) {
	i := min(f.call, len(f.states)-1)
	f.call++
	return f.states[i], nil
}

func (f *fakeAPI) Dependencies(_ context.Context, id string) ([]bomhort.Dependency, error) {
	i := min(f.call-1, len(f.deps)-1)
	return make([]bomhort.Dependency, f.deps[i][id]), nil
}

func (f *fakeAPI) Vulnerabilities(_ context.Context, id string) ([]bomhort.Vulnerability, error) {
	return f.vulns[id], nil
}

func (f *fakeAPI) Detail(_ context.Context, id string) (bomhort.Detail, error) {
	return bomhort.Detail{SBOM: bomhort.SBOM{ID: id}}, nil
}

func (f *fakeAPI) Get(_ context.Context, path string) ([]byte, error) {
	if s, ok := f.raw[path]; ok {
		return []byte(s), nil
	}
	return nil, errors.New("no fixture for " + path)
}

func sb(id string, pkgs, vulns int) bomhort.SBOM {
	return bomhort.SBOM{ID: id, SourceFile: id + "/sbom.json", PackageCount: pkgs, VulnCount: vulns}
}

func noSleep(context.Context, time.Duration) error { return nil }

func TestWaitForCompleteAndStableIngestion(t *testing.T) {
	api := &fakeAPI{
		states: [][]bomhort.SBOM{
			{sb("a", 0, 0)},                 // a listed, packages not written
			{sb("a", 10, 0), sb("b", 5, 0)}, // a written but its list is still empty (mid-ingest)
			{sb("a", 10, 3), sb("b", 5, 1)}, // everything written, findings still arriving
			{sb("a", 10, 4), sb("b", 5, 1)}, // findings changed
			{sb("a", 10, 4), sb("b", 5, 1)}, // unchanged once
			{sb("a", 10, 4), sb("b", 5, 1)}, // unchanged twice -> done
		},
		deps: []map[string]int{{}, {"a": 0, "b": 5}, {"a": 10, "b": 5}},
	}
	got, err := Wait(context.Background(), api, WaitConfig{Expect: 2, Timeout: time.Hour, Stable: 2, Sleep: noSleep}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || api.call != 6 {
		t.Fatalf("returned %d SBOMs after %d polls, want 2 after 6", len(got), api.call)
	}
}

func TestWaitTimesOutAndNamesPendingSBOMs(t *testing.T) {
	api := &fakeAPI{
		states: [][]bomhort.SBOM{{sb("a", 10, 0), sb("b", 0, 0)}},
		deps:   []map[string]int{{"a": 4}},
	}
	_, err := Wait(context.Background(), api, WaitConfig{Expect: 3, Timeout: -time.Second, Sleep: noSleep}, io.Discard)
	if err == nil {
		t.Fatal("expected a timeout")
	}
	for _, want := range []string{"2/3 SBOMs", "a/sbom.json (4 of 10 packages)", "b/sbom.json (no packages yet)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}
