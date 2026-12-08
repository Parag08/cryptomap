package deps

import (
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Parag08/cryptomap/data"
)

func embedded(t *testing.T) *Libraries {
	t.Helper()
	libs, err := LoadLibraries(data.FS(""))
	if err != nil {
		t.Fatal(err)
	}
	return libs
}

// TestEmbeddedLibraries: the shipped file loads, every entry cites a source,
// and the packages the plan names are in it.
func TestEmbeddedLibraries(t *testing.T) {
	libs := embedded(t)
	for _, l := range libs.libs {
		if u, err := url.Parse(l.Source); err != nil || u.Scheme != "https" || u.Host == "" {
			t.Errorf("%s %s: source %q is not an https URL", l.Ecosystem, l.Name, l.Source)
		}
		if l.Notes == "" {
			t.Errorf("%s %s: no notes", l.Ecosystem, l.Name)
		}
	}
	for _, p := range []Package{
		{Go, GoToolchain, ""},
		{Go, "github.com/open-quantum-safe/liboqs-go", ""},
		{Maven, "org.bouncycastle:bcprov-jdk18on", ""},
		{Maven, "org.bouncycastle:bcprov-jdk15on", ""},
		{PyPI, "cryptography", ""},
		{PyPI, "pycryptodome", ""},
		{PyPI, "liboqs-python", ""},
		{PyPI, "pyopenssl", ""},
		{NPM, "node-forge", ""},
		{NPM, "jose", ""},
		{NPM, "jsonwebtoken", ""},
	} {
		if _, ok := libs.Find(p); !ok {
			t.Errorf("%s %s is not listed", p.Ecosystem, p.Name)
		}
	}
	for _, p := range []Package{
		{NPM, "cryptography", ""},                       // the PyPI name in another ecosystem
		{Maven, "org.bouncycastle:bcpkix-jdk18on", ""},  // not bcprov-*
		{Maven, "com.acme:org.bouncycastle:bcprov", ""}, // the pattern is anchored
		{NPM, "jose-extra", ""},
		{Go, "golang.org/x/text", ""},
	} {
		if _, ok := libs.Find(p); ok {
			t.Errorf("%s %s is taken for a crypto library", p.Ecosystem, p.Name)
		}
	}
}

func TestMeets(t *testing.T) {
	libs := embedded(t)
	yes, no := true, false
	for _, tc := range []struct {
		pkg  Package
		want *bool // nil: cannot be told
	}{
		{Package{Go, GoToolchain, "1.23.4"}, &no},
		{Package{Go, GoToolchain, "1.24"}, &yes},
		{Package{Go, GoToolchain, "1.26.1"}, &yes},
		{Package{Go, GoToolchain, "1.24rc1"}, &no},
		{Package{Go, GoToolchain, "1.24.1-custom"}, &yes},
		{Package{NPM, "jose", "6.1.0-next.1"}, &no},
		{Package{PyPI, "cryptography", "48.0.0-1"}, &yes},
		{Package{Maven, "org.bouncycastle:bcprov-jdk18on", "1.78.1"}, &no},
		{Package{Maven, "org.bouncycastle:bcprov-jdk18on", "1.79"}, &yes},
		{Package{PyPI, "cryptography", "47.0.0"}, &no},
		{Package{PyPI, "cryptography", "48.0.0"}, &yes},
		{Package{PyPI, "pycryptodome", "4.2.0rc1"}, &no},
		{Package{NPM, "jose", "6.0.13"}, &no},
		{Package{NPM, "jose", "6.1.0"}, &yes},
		// Support that does not depend on the version.
		{Package{NPM, "node-forge", "1.3.1"}, &no},
		{Package{NPM, "jsonwebtoken", ""}, &no},
		{Package{PyPI, "liboqs-python", ""}, &yes},
		{Package{PyPI, "pyopenssl", "24.0.0"}, nil},
		// A version that is unknown or not a version.
		{Package{PyPI, "cryptography", ""}, nil},
		{Package{NPM, "jose", "latest"}, nil},
		{Package{Maven, "org.bouncycastle:bcprov-jdk18on", "${bc.version}"}, nil},
	} {
		lib, ok := libs.Find(tc.pkg)
		if !ok {
			t.Errorf("%v is not listed", tc.pkg)
			continue
		}
		meets, known := lib.Meets(tc.pkg.Version)
		switch {
		case tc.want == nil && known:
			t.Errorf("%v: told %v, want unknown", tc.pkg, meets)
		case tc.want != nil && (!known || meets != *tc.want):
			t.Errorf("%v: meets %v (known %v), want %v", tc.pkg, meets, known, *tc.want)
		}
	}
}

func TestLoadLibrariesRejects(t *testing.T) {
	entry := func(body string) string { return "libraries:\n  - " + strings.ReplaceAll(body, "\n", "\n    ") + "\n" }
	good := "ecosystem: npm\nname: jose\nsupport: version\nmin_version: \"6.1.0\"\nsource: https://example.com"
	if _, err := LoadLibraries(fstest.MapFS{LibrariesFile: {Data: []byte(entry(good))}}); err != nil {
		t.Fatalf("a good file is refused: %v", err)
	}
	for name, tc := range map[string]struct{ content, want string }{
		"empty":              {"libraries: []\n", "lists no library"},
		"unknown field":      {entry(good + "\nminimum: 1"), "minimum"},
		"bad ecosystem":      {entry(strings.Replace(good, "npm", "cargo", 1)), "ecosystem must be"},
		"no name":            {entry(strings.Replace(good, "name: jose", "name: \"\"", 1)), "name is missing"},
		"no source":          {entry(strings.Replace(good, "source: https://example.com", "notes: x", 1)), "source is missing"},
		"bad support":        {entry(strings.Replace(good, "support: version", "support: maybe", 1)), "support must be"},
		"no min version":     {entry(strings.Replace(good, "min_version: \"6.1.0\"", "notes: x", 1)), "is not a release version"},
		"pre-release min":    {entry(strings.Replace(good, "6.1.0", "6.1.0-rc.1", 1)), "is not a release version"},
		"min without need":   {entry(strings.Replace(good, "support: version", "support: none", 1)), "goes with support: version only"},
		"twice":              {entry(good) + "  - " + strings.ReplaceAll(good, "\n", "\n    ") + "\n", "listed twice"},
		"twice after naming": {entry("ecosystem: pypi\nname: Lib_OQS\nsupport: all\nsource: https://example.com") + "  - ecosystem: pypi\n    name: lib-oqs\n    support: all\n    source: https://example.com\n", "listed twice"},
	} {
		_, err := LoadLibraries(fstest.MapFS{LibrariesFile: {Data: []byte(tc.content)}})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want %q", name, err, tc.want)
		}
	}
	if _, err := LoadLibraries(fstest.MapFS{}); err == nil {
		t.Error("a missing file is accepted")
	}
}
