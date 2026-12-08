package deps

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"github.com/Parag08/cryptomap/data"
)

// LibrariesFile is the data file that lists the crypto libraries.
const LibrariesFile = "crypto-libraries.yaml"

// How a library supports post-quantum algorithms.
const (
	// SupportVersion: from MinVersion on.
	SupportVersion = "version"
	// SupportNone: in no release.
	SupportNone = "none"
	// SupportAll: in every release.
	SupportAll = "all"
	// SupportExternal: it depends on a library the package is built against,
	// which its version does not tell.
	SupportExternal = "external"
)

// Library is one entry of crypto-libraries.yaml.
type Library struct {
	Ecosystem string `yaml:"ecosystem"`
	// Name is the package; * stands for any run of characters.
	Name    string `yaml:"name"`
	Support string `yaml:"support"`
	// MinVersion is the first release with post-quantum support, for
	// SupportVersion.
	MinVersion string `yaml:"min_version"`
	Notes      string `yaml:"notes"`
	// Source is where the support and the version were read.
	Source string `yaml:"source"`

	name    *regexp.Regexp
	minimum version
}

// Libraries is the list of crypto libraries.
type Libraries struct {
	libs []Library
}

// LoadLibraries reads and checks crypto-libraries.yaml.
func LoadLibraries(fsys fs.FS) (*Libraries, error) {
	var file struct {
		Libraries []Library `yaml:"libraries"`
	}
	if err := data.Decode(fsys, LibrariesFile, &file); err != nil {
		return nil, err
	}
	if len(file.Libraries) == 0 {
		return nil, fmt.Errorf("%s lists no library", LibrariesFile)
	}
	seen := map[string]bool{}
	for i := range file.Libraries {
		l := &file.Libraries[i]
		fail := func(format string, args ...any) error {
			return fmt.Errorf("%s: library %d (%s %s): %s", LibrariesFile, i+1, l.Ecosystem, l.Name, fmt.Sprintf(format, args...))
		}
		switch l.Ecosystem {
		case Go, NPM, PyPI, Maven:
		default:
			return nil, fail("ecosystem must be go, npm, pypi or maven")
		}
		if l.Name == "" {
			return nil, fail("name is missing")
		}
		if l.Ecosystem == PyPI {
			l.Name = pypiName(l.Name)
		}
		if seen[l.Ecosystem+" "+l.Name] {
			return nil, fail("listed twice")
		}
		seen[l.Ecosystem+" "+l.Name] = true
		parts := strings.Split(l.Name, "*")
		for j, p := range parts {
			parts[j] = regexp.QuoteMeta(p)
		}
		re, err := regexp.Compile("^" + strings.Join(parts, ".*") + "$")
		if err != nil {
			return nil, fail("name: %v", err)
		}
		l.name = re
		if l.Source == "" {
			return nil, fail("source is missing")
		}
		switch l.Support {
		case SupportVersion:
			v, ok := parseVersion(l.ordering(), l.MinVersion)
			if !ok || v.pre {
				return nil, fail("min_version %q is not a release version", l.MinVersion)
			}
			l.minimum = v
		case SupportNone, SupportAll, SupportExternal:
			if l.MinVersion != "" {
				return nil, fail("min_version goes with support: version only")
			}
		default:
			return nil, fail("support must be version, none, all or external")
		}
	}
	return &Libraries{libs: file.Libraries}, nil
}

// ordering is the ecosystem whose rules order the library's versions.
func (lib Library) ordering() string {
	if lib.Ecosystem == Go && lib.Name == GoToolchain {
		return goToolchain
	}
	return lib.Ecosystem
}

// Find returns the entry for a package; the first that matches wins.
func (l *Libraries) Find(p Package) (Library, bool) {
	for _, lib := range l.libs {
		if lib.Ecosystem == p.Ecosystem && lib.name.MatchString(p.Name) {
			return lib, true
		}
	}
	return Library{}, false
}

// Meets tells whether this version of the library supports post-quantum
// algorithms. known is false when that cannot be told: the version is unknown
// or unreadable, or the support is external.
func (lib Library) Meets(v string) (meets, known bool) {
	switch lib.Support {
	case SupportAll:
		return true, true
	case SupportNone:
		return false, true
	case SupportVersion:
		if parsed, ok := parseVersion(lib.ordering(), v); ok {
			return parsed.atLeast(lib.minimum), true
		}
	}
	return false, false
}
