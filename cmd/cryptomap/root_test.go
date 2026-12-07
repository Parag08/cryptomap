package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/version"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestVersionPrintsVersionAndCommit(t *testing.T) {
	oldV, oldC := version.Version, version.Commit
	t.Cleanup(func() { version.Version, version.Commit = oldV, oldC })
	version.Version, version.Commit = "1.2.3", "abc1234"

	out, err := run(t, "version")
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if want := "cryptomap 1.2.3 (commit abc1234)\n"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

func TestCommandErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"unknown command", []string{"nope"}, "unknown command"},
		{"version takes no arguments", []string{"version", "extra"}, "unknown command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := run(t, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got error %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestMigrateNeedsDatabaseURL(t *testing.T) {
	t.Setenv("CRYPTOMAP_DATABASE_URL", "")
	t.Setenv("CRYPTOMAP_ENV", "production") // do not read a developer's .env
	for _, sub := range []string{"up", "down", "status"} {
		_, err := run(t, "migrate", sub)
		if err == nil || !strings.Contains(err.Error(), "CRYPTOMAP_DATABASE_URL is required") {
			t.Errorf("migrate %s: got %v, want the missing variable named", sub, err)
		}
	}
}

func TestMigrateDoesNotPrintDatabasePassword(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_DATABASE_URL", "postgres://u:s3cr3t-pw@127.0.0.1:1/x?sslmode=disable&connect_timeout=2")
	out, err := run(t, "migrate", "status")
	if err == nil {
		t.Fatal("want an error for an unreachable database")
	}
	if strings.Contains(err.Error()+out, "s3cr3t-pw") {
		t.Errorf("password leaked: %v %s", err, out)
	}
}

func TestMigrateRejectsUnknownSubcommand(t *testing.T) {
	if _, err := run(t, "migrate", "upp"); err == nil || !strings.Contains(err.Error(), "upp") {
		t.Errorf("got %v, want an error naming the unknown subcommand", err)
	}
}
