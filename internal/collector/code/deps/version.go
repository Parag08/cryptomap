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

var (
	versionForm = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)(.*)$`)
	// preRelease starts the rest of a version that comes before its release:
	// 1.0.0-rc.1 and 1.0.0-0.20240101-abcdef (semver, Go), 1.0rc1 and
	// 1.0.dev1 (PEP 440), 1.0-SNAPSHOT and 1.0-M1 (Maven).
	preRelease = regexp.MustCompile(`^[-._]?(?:alpha|beta|rc|cr|pre|preview|dev|snapshot|m\d|[abc]\d|\d)`)
)

// parseVersion reads a version of any of the ecosystems. It fails for what is
// not a plain version, such as one with a PEP 440 epoch.
func parseVersion(s string) (version, bool) {
	m := versionForm.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil || strings.Contains(m[2], "!") {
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
	v.pre = preRelease.MatchString(strings.ToLower(rest))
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
