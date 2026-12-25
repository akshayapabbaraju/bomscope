package corpus

import "testing"

// The study corpus in the repository root must always load.
func TestStudyCorpusLoads(t *testing.T) {
	c, err := Load("../../corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(c.Images); got != 8 {
		t.Fatalf("study corpus has %d images, want 8", got)
	}
	per := map[string]int{}
	for _, img := range c.Images {
		per[img.Ecosystem]++
	}
	for _, eco := range []string{"golang", "npm", "pypi", "maven"} {
		if per[eco] == 0 {
			t.Errorf("no image for ecosystem %s", eco)
		}
	}
}
