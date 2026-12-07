package version

// Set at build time with -ldflags "-X ...". The values below only mark a
// binary that was built without them (for example with plain `go build`).
var (
	Version = "dev"
	Commit  = "unknown"
)

// String returns the version and commit in one line.
func String() string {
	return "cryptomap " + Version + " (commit " + Commit + ")"
}
