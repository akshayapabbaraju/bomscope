package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadEnvFile(t *testing.T) {
	for _, f := range []string{"../../bench/bomhort.env", "../../bench/lib.sh"} {
		if _, err := os.Stat(f); err != nil {
			t.Fatal(err)
		}
	}
	env, err := readEnvFile("../../bench/bomhort.env")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"SKIP_OSV": "false", "SBOM_LIMIT": "0", "SKIP_GITHUB_RESOLVE": "true", "INGEST_PATH_LAYOUT": "parent/tag/project"}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("%s = %q, want %q", k, env[k], v)
		}
	}
	lib, err := readEnvFile("../../bench/lib.sh")
	if err != nil || len(lib["BOMHORT_SHA"]) != 40 {
		t.Fatalf("BOMHORT_SHA = %q, %v", lib["BOMHORT_SHA"], err)
	}
	if _, ok := lib["ROOT"]; ok {
		t.Error("shell expressions such as ROOT=\"$(...)\" must be skipped")
	}
	path := filepath.Join(t.TempDir(), "x.env")
	os.WriteFile(path, []byte("# c\nA='1'\n\nB=\"two\"\n"), 0o644)
	if env, _ := readEnvFile(path); env["A"] != "1" || env["B"] != "two" || len(env) != 2 {
		t.Fatalf("env = %v", env)
	}
}
