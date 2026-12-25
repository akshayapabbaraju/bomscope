package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		args     []string
		code     int
		contains string
	}{
		{nil, 0, "Usage"},
		{[]string{"nope"}, 2, "unknown command"},
		{[]string{"corpus"}, 1, "missing subcommand"},
		{[]string{"corpus", "check", "-corpus", "../../corpus.json"}, 0, "8 images, platform linux/amd64: ok"},
		{[]string{"corpus", "check", "-corpus", "missing.json"}, 1, "no such file"},
	}
	for _, tt := range tests {
		var out, errOut bytes.Buffer
		code := run(tt.args, &out, &errOut)
		if code != tt.code {
			t.Errorf("run(%q) = %d, want %d (stderr: %s)", tt.args, code, tt.code, errOut.String())
		}
		if got := out.String() + errOut.String(); !strings.Contains(got, tt.contains) {
			t.Errorf("run(%q) output %q does not contain %q", tt.args, got, tt.contains)
		}
	}
}
