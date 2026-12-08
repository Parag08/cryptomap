package code

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/collector/code/deps"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// DepsSource is the source of the Dependency observations, which the
// collector reads itself rather than through Semgrep.
const DepsSource = "code.deps"

// dependencies walks the repository for dependency manifests and lock files
// and emits one Dependency per crypto library and version each names. A
// manifest that cannot be read or parsed is a scan error; the walk goes on.
// Symbolic links are not followed and .git is not entered.
func (c *Collector) dependencies(ctx context.Context, root *os.Root, name, commit string, emit collector.Emitter) error {
	fail := func(p string, err error) {
		emit.Error(model.ScanError{
			Source: DepsSource, Subject: model.SubjectRef{Repo: name, Path: p}, At: c.now(),
			// A parser may quote the line it could not read.
			Message: c.redactor.redact(err.Error()),
		})
	}
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			fail(p, err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !deps.IsManifest(p) {
			return nil
		}
		content, err := c.manifest(root, p)
		if err != nil {
			fail(p, err)
			return nil
		}
		pkgs, err := deps.Parse(p, content)
		if err != nil {
			fail(p, err)
			return nil
		}
		for _, pkg := range pkgs {
			lib, ok := c.libraries.Find(pkg)
			if !ok {
				continue
			}
			dep := payload.Dependency{
				Repo: name, Commit: commit, Ecosystem: pkg.Ecosystem, Name: pkg.Name, Version: pkg.Version,
				ManifestPath: p, PQMinVersion: lib.MinVersion, LowConfidence: c.low.match(p),
			}
			if meets, known := lib.Meets(pkg.Version); known {
				dep.MeetsPQMin = &meets
			}
			body, err := json.Marshal(dep)
			if err != nil {
				return err
			}
			emit.Observation(model.Observation{
				Source: DepsSource, ObservedAt: c.now(), Subject: model.SubjectRef{Repo: name, Path: p},
				Kind: model.ObsDependency, PayloadVersion: payload.DependencyVersion, Payload: body,
			})
		}
		return nil
	})
}

// manifest reads a file of the repository, up to the size limit.
func (c *Collector) manifest(root *os.Root, p string) ([]byte, error) {
	f, err := root.Open(filepath.FromSlash(p))
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only handle
	limit := int64(c.cfg.ManifestMaxBytes)
	content, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes (CRYPTOMAP_CODE_MANIFEST_MAX_BYTES) and was not read", path.Base(p), limit)
	}
	return content, nil
}
