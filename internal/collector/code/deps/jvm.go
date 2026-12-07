package deps

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"strings"
)

// parsePOM reads pom.xml: every <dependency> of the file, wherever it is
// (dependencies, dependencyManagement, profiles, plugins). A version given as
// ${property} is resolved from the file's own <properties>; one that comes
// from a parent POM or a BOM is unknown. Inside a <profile>, the profile's
// own <properties> come before the project's.
func parsePOM(content []byte) ([]Package, error) {
	dec := xml.NewDecoder(bytes.NewReader(content))
	props := map[string]string{}
	type dep struct {
		group, artifact, version string
		profile                  map[string]string // the properties of its profile, if it is in one
	}
	var deps []dep
	var profile map[string]string
	var cur *dep
	var stack []string
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("pom.xml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			text.Reset()
			switch {
			case t.Name.Local == "dependency":
				cur = &dep{profile: profile}
			case len(stack) == 3 && stack[0] == "project" && stack[1] == "profiles" && t.Name.Local == "profile":
				profile = map[string]string{}
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			value := strings.TrimSpace(text.String())
			text.Reset()
			depth := len(stack)
			stack = stack[:depth-1]
			switch {
			case t.Name.Local == "dependency" && cur != nil:
				deps = append(deps, *cur)
				cur = nil
			// A direct child of <dependency>, not of its <exclusions>.
			case cur != nil && depth >= 2 && stack[depth-2] == "dependency":
				switch t.Name.Local {
				case "groupId":
					cur.group = value
				case "artifactId":
					cur.artifact = value
				case "version":
					cur.version = value
				}
			case depth == 3 && stack[0] == "project" && stack[1] == "properties":
				props[t.Name.Local] = value
			case depth == 5 && profile != nil && stack[3] == "properties":
				profile[t.Name.Local] = value
			case depth == 3 && profile != nil && t.Name.Local == "profile":
				profile = nil
			case depth == 2 && stack[0] == "project" && (t.Name.Local == "version" || t.Name.Local == "groupId"):
				props["project."+t.Name.Local] = value
			}
		}
	}
	var out []Package
	for _, d := range deps {
		// A profile's properties may be declared after its dependencies, so
		// they are applied only now.
		scope := props
		if len(d.profile) > 0 {
			scope = maps.Clone(props)
			maps.Copy(scope, d.profile)
		}
		group, artifact := resolveProps(d.group, scope), resolveProps(d.artifact, scope)
		if group == "" || artifact == "" {
			continue
		}
		out = append(out, Package{Maven, group + ":" + artifact, exactVersion(resolveProps(d.version, scope))})
	}
	return out, nil
}

var propRef = regexp.MustCompile(`\$\{([^}]+)\}`)

// resolveProps replaces ${name} by the property's value; a property may
// refer to another. A reference that cannot be resolved makes the value "".
func resolveProps(s string, props map[string]string) string {
	for range 5 {
		if !strings.Contains(s, "${") {
			return s
		}
		s = propRef.ReplaceAllStringFunc(s, func(ref string) string {
			if v, ok := props[ref[2:len(ref)-1]]; ok {
				return v
			}
			return ref
		})
	}
	if strings.Contains(s, "${") {
		return ""
	}
	return s
}

var (
	// gradleString is "group:artifact:version" in quotes, the version and what
	// follows it (classifier, @ext) optional.
	gradleString = regexp.MustCompile(`["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::([^"':@]*))?(?:[:@][^"']*)?["']`)
	// gradleMap is group: 'g', name: 'a', version: 'v' (Groovy) or
	// group = "g", name = "a", version = "v" (Kotlin).
	gradleMap = regexp.MustCompile(`group\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["'](?:\s*,\s*version\s*[:=]\s*["']([^"']*)["'])?`)
	// gradleComments are // to the end of the line (not the // of a URL) and
	// /* ... */.
	gradleComments = regexp.MustCompile(`(?s:/\*.*?\*/)|(?m:(?:^|[^:"'])//.*$)`)
)

// parseGradle reads build.gradle and build.gradle.kts as far as a regular
// expression can: dependencies declared with their coordinates as literals.
// A version from a variable, a version catalog or a platform is unknown.
func parseGradle(content []byte) ([]Package, error) {
	src := gradleComments.ReplaceAllString(string(content), "")
	var out []Package
	for _, re := range []*regexp.Regexp{gradleString, gradleMap} {
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			version := exactVersion(m[3])
			// "1.+" and "1.2+" are dynamic: Gradle picks the newest that fits.
			if strings.HasSuffix(version, "+") {
				version = ""
			}
			out = append(out, Package{Maven, m[1] + ":" + m[2], version})
		}
	}
	return out, nil
}
