package bomhort

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

// fixtureServer serves the recorded API answers in testdata/api.
func fixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	serve := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			data, err := os.ReadFile("../../testdata/api/" + name)
			if err != nil {
				t.Errorf("fixture %s: %v", name, err)
				w.WriteHeader(500)
				return
			}
			w.Write(data)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms", serve("sboms.json"))
	mux.HandleFunc("GET /api/v1/sboms/{id}/dependencies", serve("dependencies.json"))
	mux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", serve("vulnerabilities.json"))
	mux.HandleFunc("GET /api/v1/sboms/{id}/detail", serve("detail.json"))
	return httptest.NewServer(mux)
}

func TestDecodeRecordedAnswers(t *testing.T) {
	srv := fixtureServer(t)
	defer srv.Close()
	c := newTestClient(srv, nil)
	ctx := context.Background()

	sboms, err := c.SBOMs(ctx)
	if err != nil || len(sboms) != 5 {
		t.Fatalf("SBOMs = %d, %v", len(sboms), err)
	}
	var trivy SBOM
	for _, s := range sboms {
		if s.Project == "kyverno.trivy-cdx" {
			trivy = s
		}
	}
	if trivy.PackageCount != 289 || trivy.QualityScore != 70 || trivy.SpecVersion != "CycloneDX-1.7" ||
		!strings.HasSuffix(trivy.SourceFile, "kyverno.trivy-cdx/sbom.json") || len(trivy.QualityFlags) == 0 {
		t.Fatalf("trivy-cdx SBOM decoded as %+v", trivy)
	}

	deps, err := c.Dependencies(ctx, trivy.ID)
	if err != nil || len(deps) == 0 {
		t.Fatalf("Dependencies = %d, %v", len(deps), err)
	}
	if deps[0].PURL != "" || deps[0].LicenseSource != "no-purl" || deps[0].Scope == "" {
		t.Fatalf("first dependency = %+v", deps[0])
	}

	vulns, err := c.Vulnerabilities(ctx, trivy.ID)
	if err != nil || len(vulns) == 0 || vulns[0].PURL == "" || vulns[0].VulnID == "" {
		t.Fatalf("Vulnerabilities = %+v, %v", vulns, err)
	}

	d, err := c.Detail(ctx, trivy.ID)
	if err != nil || d.Critical+d.High+d.Medium+d.Low != d.VulnCount || d.ScopeBreakdown["transitive"].Total == 0 {
		t.Fatalf("Detail = %+v, %v", d, err)
	}
}

func TestSBOMsFollowsPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if r.URL.Query().Get("page_size") != "500" {
			t.Errorf("page_size = %s", r.URL.Query().Get("page_size"))
		}
		// 3 SBOMs, served 2 per page regardless of page_size
		rows := map[int]string{1: `{"sbom_id":"a"},{"sbom_id":"b"}`, 2: `{"sbom_id":"c"}`}[page]
		fmt.Fprintf(w, `{"data":[%s],"total":3,"page":%d,"page_size":2}`, rows, page)
	}))
	defer srv.Close()
	sboms, err := newTestClient(srv, nil).SBOMs(context.Background())
	if err != nil || len(sboms) != 3 || sboms[2].ID != "c" {
		t.Fatalf("SBOMs = %+v, %v", sboms, err)
	}
}
