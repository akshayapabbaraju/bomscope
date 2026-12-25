package purlkey

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		in                           string
		typ, ns, name, version, qual string
	}{
		{"pkg:golang/golang.org/x/crypto@v0.7.0", "golang", "golang.org/x", "crypto", "v0.7.0", ""},
		{"pkg:npm/%40babel/core@7.22.5", "npm", "@babel", "core", "7.22.5", ""},
		{"pkg:pypi/Requests@2.31.0", "pypi", "", "Requests", "2.31.0", ""},
		{"pkg:maven/org.keycloak/keycloak-core@21.1.2?type=jar", "maven", "org.keycloak", "keycloak-core", "21.1.2", "jar"},
		{"pkg:apk/alpine/musl@1.2.4-r1?arch=x86_64&distro=alpine-3.18.2", "apk", "alpine", "musl", "1.2.4-r1", ""},
		{"pkg:golang/github.com/foo/bar", "golang", "github.com/foo", "bar", "", ""},
		{"pkg:deb/debian/libssl3@3.0.9-1%2Bdeb12u1#sub/path", "deb", "debian", "libssl3", "3.0.9-1+deb12u1", ""},
	}
	for _, tt := range tests {
		p, ok := Parse(tt.in)
		if !ok || p.Type != tt.typ || p.Namespace != tt.ns || p.Name != tt.name || p.Version != tt.version {
			t.Errorf("Parse(%q) = %+v, %v", tt.in, p, ok)
		}
		if tt.qual != "" && p.Qualifiers["type"] != tt.qual {
			t.Errorf("Parse(%q) qualifiers = %v", tt.in, p.Qualifiers)
		}
	}
	for _, bad := range []string{"", "golang/x@1", "pkg:", "pkg:npm", "pkg:npm/"} {
		if _, ok := Parse(bad); ok {
			t.Errorf("Parse(%q) should fail", bad)
		}
	}
}

func TestKeysCompareAcrossGenerators(t *testing.T) {
	same := [][2]string{
		{"pkg:golang/golang.org/x/net@v0.8.0", "pkg:golang/golang.org/x/net@0.8.0"},
		{"pkg:pypi/zope.interface@6.0", "pkg:pypi/Zope_Interface@6.0"},
		{"pkg:apk/alpine/musl@1.2.4-r1?arch=x86_64", "pkg:apk/alpine/musl@1.2.4-r1?distro=alpine-3.18.2"},
		{"pkg:npm/%40babel/core@7.22.5", "pkg:npm/@babel/core@7.22.5"},
		{"pkg:deb/debian/login@1%3A4.8.1-1?arch=amd64", "pkg:deb/debian/login@4.8.1-1?epoch=1"},
	}
	for _, pair := range same {
		a, _ := Parse(pair[0])
		b, _ := Parse(pair[1])
		if Key(a) != Key(b) {
			t.Errorf("Key(%s) = %s, Key(%s) = %s; want equal", pair[0], Key(a), pair[1], Key(b))
		}
	}
	a, _ := Parse("pkg:maven/org.example/Lib@1.0")
	b, _ := Parse("pkg:maven/org.example/lib@1.0")
	if Key(a) == Key(b) {
		t.Error("maven names are case-sensitive and must not be folded")
	}
	if got := PackageKey(a); got != "maven/org.example/Lib" {
		t.Errorf("PackageKey = %s", got)
	}
}

func TestClass(t *testing.T) {
	for typ, want := range map[string]string{"golang": "language", "pypi": "language", "deb": "os", "rpm": "os", "generic": "other", "binary": "other"} {
		if got := Class(typ); got != want {
			t.Errorf("Class(%s) = %s, want %s", typ, got, want)
		}
		if OSVMatchable(typ) != (want != "other") {
			t.Errorf("OSVMatchable(%s) wrong", typ)
		}
	}
}
