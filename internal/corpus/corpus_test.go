package corpus

import (
	"strings"
	"testing"
)

const goodDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func valid() Corpus {
	return Corpus{Platform: "linux/amd64", Images: []Image{
		{ID: "kyverno", Ref: "ghcr.io/kyverno/kyverno:v1.10.0", Ecosystem: "golang"},
		{ID: "nodered", Ref: "nodered/node-red:3.1.0", Ecosystem: "npm"},
	}}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Corpus)
		digests bool
		wantErr string
	}{
		{"valid", func(*Corpus) {}, false, ""},
		{"no platform", func(c *Corpus) { c.Platform = "" }, false, "platform is empty"},
		{"no images", func(c *Corpus) { c.Images = nil }, false, "no images"},
		{"duplicate id", func(c *Corpus) { c.Images[1].ID = "kyverno" }, false, "duplicate id"},
		{"underscore id is skipped by BOMHort", func(c *Corpus) { c.Images[0].ID = "_x" }, false, "id must match"},
		{"empty ref", func(c *Corpus) { c.Images[0].Ref = "" }, false, "ref is empty"},
		{"unknown ecosystem", func(c *Corpus) { c.Images[0].Ecosystem = "cargo" }, false, "unknown ecosystem"},
		{"missing digest when required", func(*Corpus) {}, true, "not pinned"},
		{"bad digest", func(c *Corpus) { c.Images[0].Digest = "sha256:xyz" }, false, "is not sha256"},
		{"pinned", func(c *Corpus) { c.Images[0].Digest = goodDigest; c.Images[1].Digest = goodDigest }, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := valid()
			tt.mutate(&c)
			err := c.Validate(tt.digests)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestPinnedRef(t *testing.T) {
	tests := []struct{ ref, digest, want string }{
		{"nodered/node-red:3.1.0", "", "nodered/node-red:3.1.0"},
		{"nodered/node-red:3.1.0", goodDigest, "nodered/node-red@" + goodDigest},
		{"localhost:5000/app:1", goodDigest, "localhost:5000/app@" + goodDigest},
		{"localhost:5000/app", goodDigest, "localhost:5000/app@" + goodDigest},
	}
	for _, tt := range tests {
		got := Image{Ref: tt.ref, Digest: tt.digest}.PinnedRef()
		if got != tt.want {
			t.Errorf("PinnedRef(%q) = %q, want %q", tt.ref, got, tt.want)
		}
	}
}
