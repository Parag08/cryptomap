// Package data holds the tunable data files embedded in the binary:
// the algorithm registry, the risk model and the finding rules; crypto
// libraries later.
package data

import (
	"embed"
	"io/fs"
	"os"
)

//go:embed *.yaml
var embedded embed.FS

// FS returns the data files: the embedded ones, or those in dir when
// CRYPTOMAP_DATA_DIR is set.
func FS(dir string) fs.FS {
	if dir == "" {
		return embedded
	}
	return os.DirFS(dir)
}
