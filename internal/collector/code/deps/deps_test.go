package deps

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestParsers reads one fixture per manifest format and version of it.
func TestParsers(t *testing.T) {
	for _, tc := range []struct {
		file string
		want []Package
	}{
		{"gomod/go.mod", []Package{
			{Go, "example.com/fork", "v1.4.2"},        // replaced by another module
			{Go, "example.com/local", ""},             // replaced by a directory
			{Go, "example.com/pinned-fork", "v1.0.1"}, // the replacement of this version, not of the path
			{Go, "github.com/cloudflare/circl", "v1.3.7"},
			{Go, "github.com/open-quantum-safe/liboqs-go", "v0.0.0-20240101000000-abcdef123456"},
			{Go, "go", "1.23.4"}, // the toolchain directive wins over go
			{Go, "golang.org/x/crypto", "v0.31.0"},
		}},
		{"gomod-go-only/go.mod", []Package{{Go, "go", "1.21"}}},
		{"npm-v3/package-lock.json", []Package{
			{NPM, "@scope/crypto-utils", "2.0.0-beta.1"},
			{NPM, "from-git", ""},
			{NPM, "jose", "5.2.0"},
			{NPM, "jose", "6.1.0"}, // nested under jsonwebtoken
			{NPM, "jsonwebtoken", "9.0.2"},
			{NPM, "node-forge", "1.3.1"}, // installed under an alias
		}},
		{"npm-v1/package-lock.json", []Package{
			{NPM, "from-github", ""},
			{NPM, "jose", "4.15.4"},
			{NPM, "jsonwebtoken", "8.5.1"},
			{NPM, "node-forge", "0.10.0"},
			{NPM, "node-forge", "1.3.1"},
		}},
		{"pnpm-v5/pnpm-lock.yaml", []Package{
			{NPM, "@scope/crypto-utils", "2.0.0"},
			{NPM, "jose", "4.15.4"},
			{NPM, "node-forge", "1.3.1"},
		}},
		{"pnpm-v6/pnpm-lock.yaml", []Package{
			{NPM, "@scope/crypto-utils", "2.0.0"},
			{NPM, "jose", "5.2.0"},
			{NPM, "jsonwebtoken", "9.0.2"},
		}},
		{"pnpm-v9/pnpm-lock.yaml", []Package{
			{NPM, "@scope/crypto-utils", "2.0.0"},
			{NPM, "jose", "6.1.0"},
			{NPM, "node-forge", "1.3.1"}, // from a tarball: named in the entry
		}},
		{"yarn-v1/yarn.lock", []Package{
			{NPM, "@scope/crypto-utils", "1.9.0"}, // installed under an alias
			{NPM, "@scope/crypto-utils", "2.0.0"},
			{NPM, "jose", "4.15.4"},
			{NPM, "jose", "6.1.0"},
			{NPM, "jsonwebtoken", "9.0.2"},
			{NPM, "node-forge", "1.3.1"}, // installed under an alias
		}},
		{"yarn-berry/yarn.lock", []Package{
			{NPM, "@scope/crypto-utils", "2.0.0"},
			{NPM, "jose", "5.2.0"},
			{NPM, "node-forge", "1.3.1"},
		}},
		{"py/requirements.txt", []Package{
			{PyPI, "cryptography", "41.0.7"},
			{PyPI, "django", ""},
			{PyPI, "liboqs-python", "0.10.0"},
			{PyPI, "pycryptodome", "3.20.0"},
			{PyPI, "pyjwt", ""},
			{PyPI, "pyopenssl", "24.0.0"},
			{PyPI, "requests", ""},
			{PyPI, "urllib3", ""},
		}},
		{"poetry/poetry.lock", []Package{
			{PyPI, "cryptography", "48.0.0"},
			{PyPI, "pycryptodome", "4.2.0rc1"},
			{PyPI, "zope-interface", "6.1"},
		}},
		{"maven/pom.xml", []Package{
			{Maven, "com.example:billing-api", "2.3.0"},
			{Maven, "com.nimbusds:nimbus-jose-jwt", ""},    // property not in this file
			{Maven, "org.bouncycastle:bcmail-jdk18on", ""}, // a property of another profile
			{Maven, "org.bouncycastle:bcpkix-jdk18on", "1.78.1"},
			{Maven, "org.bouncycastle:bcprov-ext-jdk18on", "1.80"}, // its profile's property, not the project's
			{Maven, "org.bouncycastle:bcprov-jdk15on", "1.70"},
			{Maven, "org.bouncycastle:bcprov-jdk18on", "1.78.1"}, // once: the managed version
			{Maven, "org.bouncycastle:bcutil-jdk18on", "1.81"},
			{Maven, "org.springframework.boot:spring-boot-starter", ""},
		}},
		{"gradle/build.gradle", []Package{
			{Maven, "com.google.guava:guava", "33.0.0-jre"},
			{Maven, "com.nimbusds:nimbus-jose-jwt", "9.37"},
			{Maven, "junit:junit", "4.13.2"},
			{Maven, "org.bouncycastle:bcpkix-jdk18on", ""},
			{Maven, "org.bouncycastle:bcprov-debug-jdk18on", ""}, // latest.release
			{Maven, "org.bouncycastle:bcprov-ext-jdk18on", ""},   // 1.+
			{Maven, "org.bouncycastle:bcprov-jdk18on", "1.77"},
			{Maven, "org.bouncycastle:bcprov-lts8on", ""}, // a range
			{Maven, "org.bouncycastle:bcutil-jdk18on", ""},
			{Maven, "org.postgresql:postgresql", ""},
			{Maven, "org.springframework.boot:spring-boot-dependencies", "3.2.0"},
			{Maven, "org.springframework.boot:spring-boot-starter", ""},
		}},
		{"gradle-kts/build.gradle.kts", []Package{
			{Maven, "com.nimbusds:nimbus-jose-jwt", "9.37"},
			{Maven, "org.bouncycastle:bcpkix-jdk18on", ""},
			{Maven, "org.bouncycastle:bcprov-jdk18on", "1.79"},
		}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			if !IsManifest(tc.file) {
				t.Fatal("not taken for a manifest")
			}
			got, err := Parse(tc.file, fixture(t, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("packages\n got %v\nwant %v", got, tc.want)
			}
		})
	}
}

func TestBrokenManifests(t *testing.T) {
	for file, want := range map[string]string{
		"gomod-bad/go.mod":          "go.mod:",
		"npm-bad/package-lock.json": "package-lock.json:",
		"maven-bad/pom.xml":         "pom.xml:",
	} {
		if _, err := Parse(file, fixture(t, file)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", file, err, want)
		}
	}
	for file, content := range map[string]string{
		"pnpm-lock.yaml": "packages: [unclosed",
		"yarn.lock":      "__metadata:\n  version: 8\n\"a@npm:1\": [unclosed",
	} {
		if _, err := Parse(file, []byte(content)); err == nil || !strings.Contains(err.Error(), file) {
			t.Errorf("%s: error %v", file, err)
		}
	}
	// What is not broken, only empty or of another shape, yields nothing.
	for file, content := range map[string]string{
		"package-lock.json": `{}`,
		"pnpm-lock.yaml":    "lockfileVersion: '9.0'\n",
		"yarn.lock":         "",
		"requirements.txt":  "\n# nothing\n",
		"poetry.lock":       "[metadata]\nlock-version = \"2.0\"\n",
		"pom.xml":           "<project></project>",
		"build.gradle":      "apply plugin: 'java'\n",
		"go.mod":            "module example.com/x\n",
	} {
		if got, err := Parse(file, []byte(content)); err != nil || len(got) != 0 {
			t.Errorf("%s: %v, %v", file, got, err)
		}
	}
}

func TestIsManifest(t *testing.T) {
	for name, want := range map[string]bool{
		"go.mod":                       true,
		"services/api/go.mod":          true,
		"package-lock.json":            true,
		"pnpm-lock.yaml":               true,
		"yarn.lock":                    true,
		"requirements.txt":             true,
		"requirements-dev.txt":         true,
		"deploy/requirements_prod.txt": true,
		"poetry.lock":                  true,
		"pom.xml":                      true,
		"build.gradle":                 true,
		"app/build.gradle.kts":         true,
		"go.sum":                       false,
		"package.json":                 false,
		"requirements.in":              false,
		"notes.txt":                    false,
		"settings.gradle":              false,
		"go.mod.bak":                   false,
	} {
		if got := IsManifest(name); got != want {
			t.Errorf("IsManifest(%q) = %v, want %v", name, got, want)
		}
	}
	if got, err := Parse("README.md", []byte("x")); got != nil || err != nil {
		t.Errorf("a file that is not a manifest: %v, %v", got, err)
	}
}

func TestVersions(t *testing.T) {
	for _, tc := range []struct {
		ecosystem, v, minimum string
		want                  bool
	}{
		{Maven, "1.79", "1.79", true},
		{Maven, "1.78.1", "1.79", false},
		{Maven, "1.80", "1.79", true},
		{Maven, "1.9", "1.79", false}, // numbers, not text
		{Maven, "1.79.0", "1.79", true},
		{Maven, "2", "1.79", true},
		{Maven, "1.79-SNAPSHOT", "1.79", false},
		{Maven, "1.79-M1", "1.79", false},
		{Maven, "1.79-RC2", "1.79", false},
		{Maven, "1.79.Beta1", "1.79", false},
		{Maven, "1.79-0-SNAPSHOT", "1.79", false},
		{Maven, "1.79-1-SNAPSHOT", "1.79", true},
		{Maven, "33.0.0-jre", "33.0.0", true},
		{Maven, "5.3.0.Final", "5.3.0", true},
		{NPM, "6.1.0", "6.1.0", true},
		{NPM, "6.1.0-rc.1", "6.1.0", false},
		{NPM, "6.1.0-next.1", "6.1.0", false},
		{NPM, "6.1.0-0", "6.1.0", false},
		{NPM, "6.1.1-rc.1", "6.1.0", true},
		{NPM, "6.1.0+build.5", "6.1.0", true},
		{Go, "v6.1.0", "6.1.0", true},
		{Go, "v0.0.0-20240101000000-abcdef123456", "0.1.0", false},
		{Go, "v1.2.0-0.20240101000000-abcdef123456", "1.2.0", false},
		{Go, "v2.0.0+incompatible", "2.0.0", true},
		{goToolchain, "1.24", "1.24.0", true},
		{goToolchain, "1.24rc1", "1.24", false},
		{goToolchain, "1.24beta1", "1.24", false},
		{goToolchain, "1.24.1-custom", "1.24", true},
		{goToolchain, "1.24-custom", "1.24", true},
		{PyPI, "48.0.0rc1", "48.0.0", false},
		{PyPI, "48.0.0.dev1", "48.0.0", false},
		{PyPI, "48.0.0b2", "48.0.0", false},
		{PyPI, "48.0.0-alpha.1", "48.0.0", false},
		{PyPI, "48.0.0rc1dev1", "48.0.0", false},
		{PyPI, "48.0.0.post1", "48.0.0", true},
		{PyPI, "48.0.0.post1.dev1", "48.0.0", true},
		{PyPI, "48.0.0-1", "48.0.0", true}, // a post-release
		{PyPI, "48.0.0+local", "48.0.0", true},
	} {
		v, ok := parseVersion(tc.ecosystem, tc.v)
		m, ok2 := parseVersion(tc.ecosystem, tc.minimum)
		if !ok || !ok2 {
			t.Errorf("%q or %q does not parse", tc.v, tc.minimum)
			continue
		}
		if got := v.atLeast(m); got != tc.want {
			t.Errorf("%s: %s at least %s = %v, want %v", tc.ecosystem, tc.v, tc.minimum, got, tc.want)
		}
	}
	for _, bad := range []string{"", "latest", "^1.2.3", ">=1.0", "1!2.0", "${bc.version}", "$bcVersion", "x.y.z", "99999999999999999999.1"} {
		if _, ok := parseVersion(PyPI, bad); ok {
			t.Errorf("%q parsed as a version", bad)
		}
	}
	if _, ok := parseVersion("cargo", "1.0.0"); ok {
		t.Error("a version of an unknown ecosystem parsed")
	}
}
