// Package deps reads the dependency manifests and lock files of a repository
// and tells which of the packages they name are crypto libraries.
//
// A parser only reads the bytes it is given: nothing is resolved, downloaded
// or run.
package deps

import (
	"cmp"
	"path"
	"slices"
	"strings"
)

// Ecosystems a package belongs to.
const (
	Go    = "go"
	NPM   = "npm"
	PyPI  = "pypi"
	Maven = "maven"
)

// Package is one package a manifest names.
type Package struct {
	Ecosystem string
	// Name is the package as its ecosystem names it: a Go module path, an npm
	// name, a normalized PyPI name, or "group:artifact" for Maven. The Go
	// toolchain is the package "go".
	Name string
	// Version is the exact version, or "" when the manifest does not fix one
	// (a range, a variable, a version managed elsewhere).
	Version string
}

// parsers maps a manifest's file name to its parser.
var parsers = map[string]func([]byte) ([]Package, error){
	"go.mod":            parseGoMod,
	"package-lock.json": parsePackageLock,
	"pnpm-lock.yaml":    parsePNPMLock,
	"yarn.lock":         parseYarnLock,
	"poetry.lock":       parsePoetryLock,
	"pom.xml":           parsePOM,
	"build.gradle":      parseGradle,
	"build.gradle.kts":  parseGradle,
}

// IsManifest reports whether a file of this name is one Parse reads.
func IsManifest(name string) bool {
	return parserFor(name) != nil
}

func parserFor(name string) func([]byte) ([]Package, error) {
	base := path.Base(name)
	if p, ok := parsers[base]; ok {
		return p
	}
	// requirements.txt, requirements-dev.txt, requirements_test.txt, ...
	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return parseRequirements
	}
	return nil
}

// Parse reads the manifest called name. It returns each package once per
// version, sorted, and nil for a file that is not a manifest. A package with
// an unknown version is left out when the same manifest also gives it a known
// one.
func Parse(name string, content []byte) ([]Package, error) {
	parse := parserFor(name)
	if parse == nil {
		return nil, nil
	}
	pkgs, err := parse(content)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(pkgs, func(a, b Package) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	pkgs = slices.Compact(pkgs)
	// Sorted, a package's unknown version comes just before its known ones.
	out := pkgs[:0:0]
	for i, p := range pkgs {
		if p.Name == "" {
			continue
		}
		if p.Version == "" && i+1 < len(pkgs) && pkgs[i+1].Ecosystem == p.Ecosystem && pkgs[i+1].Name == p.Name {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}
