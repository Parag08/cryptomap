package code

import (
	"regexp"
	"strings"
)

// globs matches slash-separated paths against patterns in which `**` spans
// directories, `*` and `?` stay inside one path segment.
type globs []*regexp.Regexp

func compileGlobs(patterns []string) (globs, error) {
	var out globs
	for _, p := range patterns {
		var b strings.Builder
		b.WriteString("^")
		for i := 0; i < len(p); {
			switch {
			case strings.HasPrefix(p[i:], "**/"):
				b.WriteString("(?:.*/)?")
				i += 3
			case strings.HasPrefix(p[i:], "**"):
				b.WriteString(".*")
				i += 2
			case p[i] == '*':
				b.WriteString("[^/]*")
				i++
			case p[i] == '?':
				b.WriteString("[^/]")
				i++
			default:
				b.WriteString(regexp.QuoteMeta(p[i : i+1]))
				i++
			}
		}
		b.WriteString("$")
		re, err := regexp.Compile(b.String())
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

func (g globs) match(path string) bool {
	for _, re := range g {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}
