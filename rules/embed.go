// Package rules holds the Semgrep rule pack embedded in the binary.
package rules

import (
	"embed"
	"io/fs"
	"os"
)

// Dir is the directory of the rule files inside FS.
const Dir = "semgrep"

//go:embed semgrep/*.yaml
var embedded embed.FS

// FS returns the rule files under Dir: the embedded ones, or those in dir
// when CRYPTOMAP_RULES_DIR is set (dir then holds the semgrep directory).
func FS(dir string) fs.FS {
	if dir == "" {
		return embedded
	}
	return os.DirFS(dir)
}
