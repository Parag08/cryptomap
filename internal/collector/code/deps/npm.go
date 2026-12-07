package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// exactVersion returns v when it is a version rather than a URL, a git
// reference, a range or a variable.
func exactVersion(v string) string {
	if v == "" || v[0] < '0' || v[0] > '9' || strings.ContainsAny(v, " :/$,<>=|^~*") {
		return ""
	}
	return v
}

// specName is the package of a "name@range" specifier; the name may start
// with the @ of a scope.
func specName(spec string) string {
	if len(spec) < 2 {
		return ""
	}
	if i := strings.Index(spec[1:], "@"); i >= 0 {
		return spec[:i+1]
	}
	return spec
}

// npmAlias resolves the version "npm:real@1.2.3" of an aliased package.
func npmAlias(name, version string) (string, string) {
	if rest, ok := strings.CutPrefix(version, "npm:"); ok {
		if i := strings.LastIndex(rest, "@"); i > 0 {
			return rest[:i], rest[i+1:]
		}
	}
	return name, version
}

type packageLock struct {
	// Packages is lockfileVersion 2 and 3: "node_modules/a/node_modules/b" -> entry.
	Packages map[string]struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Link    bool   `json:"link"`
	} `json:"packages"`
	// Dependencies is lockfileVersion 1, nested.
	Dependencies map[string]packageLockDep `json:"dependencies"`
}

type packageLockDep struct {
	Version      string                    `json:"version"`
	Dependencies map[string]packageLockDep `json:"dependencies"`
}

// parsePackageLock reads package-lock.json, lockfileVersion 1 to 3.
func parsePackageLock(content []byte) ([]Package, error) {
	var lock packageLock
	if err := json.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("package-lock.json: %w", err)
	}
	var out []Package
	if lock.Packages != nil {
		const dir = "node_modules/"
		for key, p := range lock.Packages {
			i := strings.LastIndex(key, dir)
			// The root project, a workspace member, or a link to one.
			if i < 0 || p.Link {
				continue
			}
			name := key[i+len(dir):]
			if p.Name != "" {
				name = p.Name // an alias: the key is the alias, name the package
			}
			out = append(out, Package{NPM, name, exactVersion(p.Version)})
		}
		return out, nil
	}
	var walk func(map[string]packageLockDep)
	walk = func(deps map[string]packageLockDep) {
		for name, d := range deps {
			name, version := npmAlias(name, d.Version)
			out = append(out, Package{NPM, name, exactVersion(version)})
			walk(d.Dependencies)
		}
	}
	walk(lock.Dependencies)
	return out, nil
}

// parsePNPMLock reads pnpm-lock.yaml. The keys of "packages" changed with
// the lockfile version: "/name/1.2.3_peer" (5), "/name@1.2.3(peer)" (6) and
// "name@1.2.3" (9).
func parsePNPMLock(content []byte) ([]Package, error) {
	var lock struct {
		Packages map[string]struct {
			Name    string `yaml:"name"`
			Version string `yaml:"version"`
		} `yaml:"packages"`
	}
	if err := yaml.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("pnpm-lock.yaml: %w", err)
	}
	var out []Package
	for key, p := range lock.Packages {
		key, slash := strings.CutPrefix(key, "/")
		if i := strings.Index(key, "("); i >= 0 {
			key = key[:i]
		}
		var name, version string
		i := strings.LastIndex(key, "/")
		last, _, _ := strings.Cut(key[i+1:], "_") // "_peer@1.0.0" follows a version 5 key
		switch at := strings.LastIndex(key, "@"); {
		case slash && i > 0 && !strings.Contains(last, "@"):
			name, version = key[:i], last
		case at > 0:
			name, version = key[:at], key[at+1:]
		default:
			continue
		}
		// A package from a tarball or git names itself in the entry.
		if p.Name != "" {
			name = p.Name
		}
		if p.Version != "" {
			version = p.Version
		}
		out = append(out, Package{NPM, name, exactVersion(version)})
	}
	return out, nil
}

// parseYarnLock reads yarn.lock, both the format of Yarn 1 and the YAML of
// Yarn 2 and later ("berry").
func parseYarnLock(content []byte) ([]Package, error) {
	if bytes.Contains(content, []byte("\n__metadata:")) || bytes.HasPrefix(content, []byte("__metadata:")) {
		return parseYarnBerry(content)
	}
	var out []Package
	var name string
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(nil, len(content)+1)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case line[0] != ' ':
			// `"@scope/a@^1.0.0", "@scope/a@^1.2.0":` or `a@^1.0.0:`
			name = ""
			if header, ok := strings.CutSuffix(strings.TrimSpace(line), ":"); ok {
				first, _, _ := strings.Cut(header, ",")
				spec := strings.Trim(strings.TrimSpace(first), `"`)
				name = specName(spec)
				// An alias, "alias@npm:real@^1.0.0", installs real.
				if _, target, ok := strings.Cut(spec, "@npm:"); ok && len(name) < len(spec) && strings.HasPrefix(spec[len(name):], "@npm:") {
					name = specName(target)
				}
			}
		case name != "" && strings.HasPrefix(line, "  version "):
			version := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "  version ")), `"`)
			out = append(out, Package{NPM, name, exactVersion(version)})
			name = ""
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("yarn.lock: %w", err)
	}
	return out, nil
}

func parseYarnBerry(content []byte) ([]Package, error) {
	var lock map[string]struct {
		Version    string `yaml:"version"`
		Resolution string `yaml:"resolution"`
	}
	if err := yaml.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("yarn.lock: %w", err)
	}
	var out []Package
	for key, e := range lock {
		// The resolution names the package itself; the key may be an alias.
		spec := e.Resolution
		if spec == "" {
			spec, _, _ = strings.Cut(key, ",")
		}
		spec = strings.TrimSpace(spec)
		if key == "__metadata" || strings.Contains(spec, "@workspace:") {
			continue
		}
		out = append(out, Package{NPM, specName(spec), exactVersion(e.Version)})
	}
	return out, nil
}
