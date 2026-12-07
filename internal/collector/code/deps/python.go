package deps

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

var (
	pypiSeparators = regexp.MustCompile(`[-_.]+`)
	// requirement is the start of a requirement line: the name, extras, and
	// what follows.
	requirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	// pinned is "== 1.2.3" or "=== 1.2.3" as the only version clause.
	pinned = regexp.MustCompile(`^===?\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)$`)
	// tomlString is `key = "value"` in poetry.lock.
	tomlString = regexp.MustCompile(`^(name|version)\s*=\s*"([^"]*)"\s*$`)
)

// pypiName normalizes a project name as PEP 503 does.
func pypiName(name string) string {
	return strings.ToLower(pypiSeparators.ReplaceAllString(name, "-"))
}

// parseRequirements reads a pip requirements file. Only "==" fixes a version;
// options (-r, -e, --hash), URLs and paths are skipped.
func parseRequirements(content []byte) ([]Package, error) {
	var out []Package
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(nil, len(content)+1)
	var joined string
	for sc.Scan() {
		line := sc.Text()
		// A backslash continues the line, as before each --hash.
		if cut, ok := strings.CutSuffix(line, `\`); ok {
			joined += cut + " "
			continue
		}
		line, joined = joined+line, ""
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '-' {
			continue
		}
		// Environment markers and per-requirement options end the specifier.
		line, _, _ = strings.Cut(line, ";")
		line, _, _ = strings.Cut(line, " --")
		m := requirement.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || strings.HasPrefix(m[2], "@") || strings.ContainsAny(m[1]+m[2], "/\\:") {
			continue // a URL, a path, or "name @ url"
		}
		var version string
		if p := pinned.FindStringSubmatch(strings.TrimSpace(m[2])); p != nil {
			version = p[1]
		}
		out = append(out, Package{PyPI, pypiName(m[1]), version})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("requirements: %w", err)
	}
	return out, nil
}

// parsePoetryLock reads the [[package]] tables of poetry.lock. The file is
// generated, one `key = "value"` per line, so it is read by line.
func parsePoetryLock(content []byte) ([]Package, error) {
	var out []Package
	var cur *Package
	flush := func() {
		if cur != nil && cur.Name != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(nil, len(content)+1)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "[[package]]":
			flush()
			cur = &Package{Ecosystem: PyPI}
		case strings.HasPrefix(line, "["):
			// [package.dependencies], [metadata], ...: not the package's own keys.
			flush()
		case cur != nil:
			if m := tomlString.FindStringSubmatch(line); m != nil {
				if m[1] == "name" {
					cur.Name = pypiName(m[2])
				} else {
					cur.Version = m[2]
				}
			}
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("poetry.lock: %w", err)
	}
	return out, nil
}
