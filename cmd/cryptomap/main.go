// Command cryptomap is the Cryptomap CLI and server.
package main

import (
	"errors"
	"fmt"
	"os"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		code := 1
		if ec, ok := errors.AsType[*exitCodeError](err); ok {
			code = ec.code
		}
		os.Exit(code)
	}
}
