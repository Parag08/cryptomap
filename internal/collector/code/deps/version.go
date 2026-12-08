package deps

import (
	"regexp"
	"strconv"
	"strings"
)

// version is the part of a version string that orders it: the numbers of its
// release, and whether it is a pre-release of it.
type version struct {
	release []int
	pre     bool
}

// goToolchain orders the versions of the Go toolchain, which is in the
// ecosystem go but is not versioned as a module.
const goToolchain = "go toolchain"

var (
	versionForm = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)(.*)$`)
	// What follows the numbers of a pre-release, by ecosystem.
	preReleases = map[string]*regexp.Regexp{
		// Semantic versioning: anything after a hyphen, as in 1.0.0-rc.1,
		// 1.0.0-next.1 and the pseudo-version 1.0.0-0.20240101-abcdef.
		Go:  regexp.MustCompile(`^-`),
		NPM: regexp.MustCompile(`^-`),
		// 1.24rc1 and 1.24beta1; 1.24.1-custom is a build of the release.
		goToolchain: regexp.MustCompile(`^(?:rc|beta)\d`),
		// PEP 440: 1.0a1, 1.0b1, 1.0rc1, 1.0.dev1 and their spellings.
		// 1.0.post1 and 1.0-1 come after the release.
		PyPI: regexp.MustCompile(`^[-._]?(?:a|b|c|rc|alpha|beta|pre|preview|dev)`),
		// Maven qualifiers that come before the release; any other
		// (1.0-jre, 1.0.Final) is taken for the release. Maven drops a zero
		// in between: 1.0-0-SNAPSHOT is 1.0-SNAPSHOT.
		Maven: regexp.MustCompile(`^(?:[-._]0+)*[-._]?(?:alpha|beta|milestone|rc|cr|snapshot|[abm]\d)`),
	}
)

// parseVersion reads a version as its ecosystem orders it. It fails for what
// is not a plain version, such as one with a PEP 440 epoch.
func parseVersion(ecosystem, s string) (version, bool) {
	m := versionForm.FindStringSubmatch(strings.TrimSpace(s))
	pre := preReleases[ecosystem]
	if m == nil || pre == nil || strings.Contains(m[2], "!") {
		return version{}, false
	}
	var v version
	for part := range strings.SplitSeq(m[1], ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return version{}, false
		}
		v.release = append(v.release, n)
	}
	rest, _, _ := strings.Cut(m[2], "+") // build metadata does not order
	v.pre = pre.MatchString(strings.ToLower(rest))
	return v, true
}

// atLeast reports whether v is the release minimum or a later one. A
// pre-release of the minimum is not: it may lack what the release brought.
func (v version) atLeast(minimum version) bool {
	for i := range max(len(v.release), len(minimum.release)) {
		var a, b int
		if i < len(v.release) {
			a = v.release[i]
		}
		if i < len(minimum.release) {
			b = minimum.release[i]
		}
		if a != b {
			return a > b
		}
	}
	return !v.pre
}
