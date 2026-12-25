package bomhort

import (
	"context"
	"fmt"
	"net/url"
)

// SBOM is one row of GET /api/v1/sboms.
type SBOM struct {
	ID           string   `json:"sbom_id"`
	SourceFile   string   `json:"source_file"`
	SpecVersion  string   `json:"spdx_version"` // e.g. "SPDX-2.3" or "CycloneDX-1.7"
	DocumentName string   `json:"document_name"`
	PackageCount int      `json:"package_count"`
	VulnCount    int      `json:"vuln_count"`
	IngestedAt   string   `json:"ingested_at"`
	Project      string   `json:"project"`
	QualityScore int      `json:"quality_score"`
	QualityFlags []string `json:"quality_flags"`
}

// Dependency is one package of GET /api/v1/sboms/{id}/dependencies.
type Dependency struct {
	Index         int    `json:"index"`
	SPDXID        string `json:"spdx_id"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	PURL          string `json:"purl"`
	License       string `json:"license"`
	LicenseSource string `json:"license_source"` // why BOMHort has (or lacks) a licence: declared, depsdev, no-purl, ...
	Children      []int  `json:"children"`
	Scope         string `json:"dependency_scope"` // root, direct, transitive or unknown
	Depth         int    `json:"dependency_depth"`
}

// Vulnerability is one finding of GET /api/v1/sboms/{id}/vulnerabilities.
type Vulnerability struct {
	VulnID         string   `json:"vuln_id"`
	CVEID          string   `json:"cve_id"`
	Aliases        []string `json:"aliases"`
	Severity       string   `json:"severity"`
	CVSSScore      float64  `json:"cvss_score"`
	PURL           string   `json:"purl"`
	FixedVersion   string   `json:"fixed_version"`
	SourceFile     string   `json:"source_file"`
	AdvisorySource string   `json:"advisory_source"`
	Scope          string   `json:"dependency_scope"`
	KEVListed      bool     `json:"kev_listed"`
}

// SeverityCounts is a severity breakdown.
type SeverityCounts struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Detail is GET /api/v1/sboms/{id}/detail.
type Detail struct {
	SBOM
	Critical       int                       `json:"critical_vulns"`
	High           int                       `json:"high_vulns"`
	Medium         int                       `json:"medium_vulns"`
	Low            int                       `json:"low_vulns"`
	ScopeBreakdown map[string]SeverityCounts `json:"scope_breakdown"`
}

type sbomPage struct {
	Data     []SBOM `json:"data"`
	Total    int    `json:"total"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

// pageSize is the API maximum (clampPageSize in the gateway).
const pageSize = 500

// SBOMs lists every SBOM, following pages until the reported total is reached.
func (c *Client) SBOMs(ctx context.Context) ([]SBOM, error) {
	var all []SBOM
	for page := 1; ; page++ {
		var p sbomPage
		if err := c.GetJSON(ctx, fmt.Sprintf("/api/v1/sboms?page=%d&page_size=%d", page, pageSize), &p); err != nil {
			return nil, err
		}
		all = append(all, p.Data...)
		if len(p.Data) == 0 || len(all) >= p.Total {
			return all, nil
		}
	}
}

// Dependencies returns the packages of one SBOM. While BOMHort is still
// writing an SBOM this list can be empty: compare with SBOM.PackageCount.
func (c *Client) Dependencies(ctx context.Context, id string) ([]Dependency, error) {
	var deps []Dependency
	err := c.GetJSON(ctx, "/api/v1/sboms/"+url.PathEscape(id)+"/dependencies", &deps)
	return deps, err
}

// Vulnerabilities returns the findings of one SBOM.
func (c *Client) Vulnerabilities(ctx context.Context, id string) ([]Vulnerability, error) {
	var vulns []Vulnerability
	err := c.GetJSON(ctx, "/api/v1/sboms/"+url.PathEscape(id)+"/vulnerabilities", &vulns)
	return vulns, err
}

// Detail returns the severity and scope breakdown of one SBOM.
func (c *Client) Detail(ctx context.Context, id string) (Detail, error) {
	var d Detail
	err := c.GetJSON(ctx, "/api/v1/sboms/"+url.PathEscape(id)+"/detail", &d)
	return d, err
}
