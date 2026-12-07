package deps

import (
	"fmt"
	"strings"

	"golang.org/x/mod/modfile"
)

// GoToolchain is the name of the Go toolchain as a package.
const GoToolchain = "go"

// parseGoMod reads go.mod: the required modules, with replacements applied,
// and the toolchain from the toolchain directive, or else the go directive.
func parseGoMod(content []byte) ([]Package, error) {
	f, err := modfile.Parse("go.mod", content, nil)
	if err != nil {
		return nil, fmt.Errorf("go.mod: %w", err)
	}
	var out []Package
	switch {
	case f.Toolchain != nil && strings.HasPrefix(f.Toolchain.Name, "go"):
		// "go1.24.1" or "go1.24.1-custom"
		out = append(out, Package{Go, GoToolchain, strings.TrimPrefix(f.Toolchain.Name, "go")})
	case f.Go != nil:
		out = append(out, Package{Go, GoToolchain, f.Go.Version})
	}
	for _, r := range f.Require {
		mod := r.Mod
		for _, rep := range f.Replace {
			if rep.Old.Path != mod.Path || rep.Old.Version != "" && rep.Old.Version != mod.Version {
				continue
			}
			// A replacement by a directory has no version.
			mod = rep.New
			if rep.New.Version == "" {
				mod.Path = r.Mod.Path
			}
		}
		out = append(out, Package{Go, mod.Path, mod.Version})
	}
	return out, nil
}
