//go:build !unix

package code

import "os/exec"

// ownGroup does nothing here: a cancelled context kills the process itself.
func ownGroup(*exec.Cmd) {}
