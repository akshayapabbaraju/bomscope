// Package purlkey parses package URLs and turns them into comparison keys, so
// the same package described by two generators compares equal.
package purlkey

import (
	"net/url"
	"regexp"
	"strings"
)

// PURL is a parsed package URL: pkg:type/namespace/name@version?qualifiers#subpath
type PURL struct {
	Type, Namespace, Name, Version string
	Qualifiers                     map[string]string
}

// Parse parses s. It returns false for anything that is not a pkg: URL.
func Parse(s string) (PURL, bool) {
	s = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok || rest == "" {
		return PURL{}, false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	var p PURL
	p.Qualifiers = map[string]string{}
	if query != "" {
		for _, kv := range strings.Split(query, "&") {
			k, v, _ := strings.Cut(kv, "=")
			if dk, err := url.QueryUnescape(k); err == nil {
				k = dk
			}
			if dv, err := url.QueryUnescape(v); err == nil {
				v = dv
			}
			p.Qualifiers[strings.ToLower(k)] = v
		}
	}
	// the version follows the last "@" of the path (npm scopes are %40-encoded)
	if i := strings.LastIndex(rest, "@"); i > strings.LastIndex(rest, "/") {
		p.Version = unescape(rest[i+1:])
		rest = rest[:i]
	}
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	if len(segs) < 2 || segs[0] == "" || segs[len(segs)-1] == "" {
		return PURL{}, false
	}
	p.Type = strings.ToLower(segs[0])
	p.Name = unescape(segs[len(segs)-1])
	ns := make([]string, 0, len(segs)-2)
	for _, s := range segs[1 : len(segs)-1] {
		ns = append(ns, unescape(s))
	}
	p.Namespace = strings.Join(ns, "/")
	return p, true
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

var pypiSep = regexp.MustCompile(`[-_.]+`)

// normal applies the PURL spec's per-type name rules and small version
// differences seen between generators (a leading "v" on Go versions).
func normal(p PURL) PURL {
	switch p.Type {
	case "pypi":
		p.Name = pypiSep.ReplaceAllString(strings.ToLower(p.Name), "-")
	case "npm", "apk", "deb", "rpm", "gem", "cargo", "nuget", "composer":
		p.Namespace = strings.ToLower(p.Namespace)
		p.Name = strings.ToLower(p.Name)
		// syft writes the epoch into the version ("1:2.36.1"), trivy into an
		// epoch qualifier: both mean the same version.
		if e := strings.TrimSpace(p.Qualifiers["epoch"]); e != "" && (p.Type == "deb" || p.Type == "rpm") && !strings.Contains(p.Version, ":") {
			p.Version = e + ":" + p.Version
		}
	case "golang":
		p.Version = strings.TrimPrefix(p.Version, "v")
	}
	return p
}

// PackageKey identifies a package without its version: type/namespace/name.
func PackageKey(p PURL) string {
	p = normal(p)
	if p.Namespace == "" {
		return p.Type + "/" + p.Name
	}
	return p.Type + "/" + p.Namespace + "/" + p.Name
}

// Key identifies a package version: type/namespace/name@version.
// Qualifiers (arch, distro, ...) are dropped on purpose: generators disagree on them.
func Key(p PURL) string {
	return PackageKey(p) + "@" + normal(p).Version
}

// Class groups package types for reporting.
func Class(typ string) string {
	switch {
	case languageTypes[typ]:
		return "language"
	case osTypes[typ]:
		return "os"
	default:
		return "other"
	}
}

// OSVMatchable reports whether OSV publishes advisories for this package type,
// that is, whether BOMHort can match vulnerabilities for it at all.
func OSVMatchable(typ string) bool { return languageTypes[typ] || osTypes[typ] }

var languageTypes = map[string]bool{
	"golang": true, "npm": true, "pypi": true, "maven": true, "nuget": true, "cargo": true,
	"gem": true, "composer": true, "hex": true, "pub": true, "swift": true, "conan": true,
	"hackage": true, "cran": true,
}

var osTypes = map[string]bool{"apk": true, "deb": true, "rpm": true}
