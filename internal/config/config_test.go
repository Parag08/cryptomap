package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

var validKey = base64.StdEncoding.EncodeToString(make([]byte, 32))

func source(t *testing.T, env map[string]string) Source {
	t.Helper()
	src, err := NewSource(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, "")
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func serverEnv() map[string]string {
	return map[string]string{
		"CRYPTOMAP_HTTP_ADDR":    ":8080",
		"CRYPTOMAP_DATABASE_URL": "postgres://u:hunter2@db/c",
		"CRYPTOMAP_SECRET_KEY":   validKey,
	}
}

func TestMissingRequiredAreAllReportedAtOnce(t *testing.T) {
	var s Server
	var d Database
	err := Load(source(t, nil), &s, &d)
	var errs Errors
	if !errors.As(err, &errs) {
		t.Fatalf("got %v, want Errors", err)
	}
	for _, name := range []string{"CRYPTOMAP_HTTP_ADDR", "CRYPTOMAP_DATABASE_URL", "CRYPTOMAP_SECRET_KEY"} {
		if !strings.Contains(err.Error(), name+" is required") {
			t.Errorf("error does not report %s:\n%v", name, err)
		}
	}
	if len(errs) != 3 {
		t.Errorf("got %d errors, want 3:\n%v", len(errs), err)
	}
}

func TestInvalidValues(t *testing.T) {
	tests := []struct {
		name, key, value, want string
	}{
		{"duration", "CRYPTOMAP_SCAN_TIMEOUT", "ten seconds", "must be a duration"},
		{"duration without unit", "CRYPTOMAP_SCAN_TIMEOUT", "15", "must be a duration"},
		{"zero duration", "CRYPTOMAP_SCAN_TIMEOUT", "0s", "must be greater than zero"},
		{"int", "CRYPTOMAP_SCAN_CONCURRENCY", "many", "must be a whole number"},
		{"int below minimum", "CRYPTOMAP_SCAN_CONCURRENCY", "0", "must be at least 1"},
		{"float", "CRYPTOMAP_SCAN_RATE_PER_HOST", "fast", "must be a number"},
		{"float below minimum", "CRYPTOMAP_SCAN_RATE_PER_HOST", "-5", "must be at least 0.01"},
		{"int list", "CRYPTOMAP_SCAN_PORTS", "443,https", "item 2: must be a whole number"},
		{"int list below minimum", "CRYPTOMAP_SCAN_PORTS", "443,0", "item 2: must be at least 1"},
		{"list with empty item", "CRYPTOMAP_TLS_PROBE_GROUPS", "X25519,,P-256", "item 2 of the comma-separated list is empty"},
		{"enum", "CRYPTOMAP_ENV", "staging", "must be one of development, production"},
		{"secret key not base64", "CRYPTOMAP_SECRET_KEY", "not base64!", "must be base64"},
		{"secret key wrong length", "CRYPTOMAP_SECRET_KEY", "c2hvcnQ=", "must decode to 32 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := serverEnv()
			env[tt.key] = tt.value
			var c Config
			err := Load(source(t, env), &c)
			if err == nil || !strings.Contains(err.Error(), tt.key+": "+tt.want) {
				t.Fatalf("got %v, want %s: %s", err, tt.key, tt.want)
			}
			if strings.Contains(err.Error(), tt.value) {
				t.Errorf("error quotes the value %q: %v", tt.value, err)
			}
		})
	}
}

func TestSeveralInvalidValuesAreAllReported(t *testing.T) {
	var c Config
	err := Load(source(t, map[string]string{
		"CRYPTOMAP_SCAN_TIMEOUT":     "x",
		"CRYPTOMAP_SCAN_CONCURRENCY": "x",
	}), &c)
	var errs Errors
	if !errors.As(err, &errs) || len(errs) != 5 { // 2 invalid + 3 required
		t.Fatalf("want 5 problems, got: %v", err)
	}
}

func TestDefaultsAndOverride(t *testing.T) {
	var s Scan
	if err := Load(source(t, nil), &s); err != nil {
		t.Fatalf("scan section must load with an empty environment: %v", err)
	}
	if s.Timeout != 10*time.Second || s.Concurrency != 32 || !reflect.DeepEqual(s.Ports, []int{443, 8443, 22}) {
		t.Errorf("defaults not applied: %+v", s)
	}

	if err := Load(source(t, map[string]string{
		"CRYPTOMAP_SCAN_TIMEOUT": "3s",
		"CRYPTOMAP_SCAN_PORTS":   " 443 , 9443 ",
	}), &s); err != nil {
		t.Fatal(err)
	}
	if s.Timeout != 3*time.Second || !reflect.DeepEqual(s.Ports, []int{443, 9443}) {
		t.Errorf("environment did not override the default: %+v", s)
	}
	if s.Concurrency != 32 {
		t.Errorf("unrelated default changed: %d", s.Concurrency)
	}
}

func TestEmptyValueFallsBackToDefault(t *testing.T) {
	var s Scan
	if err := Load(source(t, map[string]string{"CRYPTOMAP_SCAN_TIMEOUT": ""}), &s); err != nil {
		t.Fatal(err)
	}
	if s.Timeout != 10*time.Second {
		t.Errorf("got %v, want the default", s.Timeout)
	}
}

func TestSectionScopedLoading(t *testing.T) {
	// `scan domain` needs no configuration at all.
	var g General
	var s Scan
	var r Risk
	if err := Load(source(t, nil), &g, &s, &r); err != nil {
		t.Fatalf("general+scan+risk must not need any variable: %v", err)
	}
	// A broken server variable must not affect commands that do not load Server.
	if err := Load(source(t, map[string]string{"CRYPTOMAP_SECRET_KEY": "broken"}), &g, &s); err != nil {
		t.Fatalf("scan sections read a server variable: %v", err)
	}
	// `serve` requires its three variables.
	var srv Server
	var db Database
	if err := Load(source(t, nil), &g, &srv, &db); err == nil {
		t.Fatal("server section loaded without its required variables")
	}
	if err := Load(source(t, serverEnv()), &g, &srv, &db); err != nil {
		t.Fatal(err)
	}
	if srv.HTTPAddr != ":8080" || len(srv.SecretKey.Bytes()) != 32 || db.URL.Reveal() != "postgres://u:hunter2@db/c" {
		t.Errorf("server section not filled: %+v", srv)
	}
}

func TestLoadRejectsNonPointer(t *testing.T) {
	if err := Load(source(t, nil), Scan{}); err == nil {
		t.Fatal("want an error for a non-pointer section")
	}
}

func TestSecretsDoNotPrint(t *testing.T) {
	var srv struct {
		Server
		Database
	}
	if err := Load(source(t, serverEnv()), &srv.Server, &srv.Database); err != nil {
		t.Fatal(err)
	}
	js, err := json.Marshal(srv)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprintf("%v %+v %#v %s", srv, srv, srv, srv.URL), string(js)} {
		if strings.Contains(out, "hunter2") || strings.Contains(out, validKey) || strings.Contains(out, "[0 0 0") {
			t.Errorf("secret printed: %s", out)
		}
	}
}

func TestDotEnvOnlyInDevelopment(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("CRYPTOMAP_SCAN_TIMEOUT=7s\nCRYPTOMAP_SCAN_CONCURRENCY=4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(env map[string]string, p string) (Scan, error) {
		src, err := NewSource(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, p)
		if err != nil {
			return Scan{}, err
		}
		var s Scan
		return s, Load(src, &s)
	}

	s, err := load(map[string]string{"CRYPTOMAP_ENV": "development", "CRYPTOMAP_SCAN_CONCURRENCY": "8"}, path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Timeout != 7*time.Second {
		t.Errorf("development did not read .env: %v", s.Timeout)
	}
	if s.Concurrency != 8 {
		t.Errorf("the real environment must win over .env: %d", s.Concurrency)
	}

	if s, err = load(nil, path); err != nil || s.Timeout != 10*time.Second {
		t.Errorf("production read .env: %v %v", s.Timeout, err)
	}
	if _, err = load(map[string]string{"CRYPTOMAP_ENV": "development"}, filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Errorf("a missing .env must not be an error: %v", err)
	}
	if _, err = load(map[string]string{"CRYPTOMAP_ENV": "development"}, t.TempDir()); err == nil {
		t.Error("an unreadable .env must be an error")
	}
}

type field struct {
	env                string
	required, optional bool
}

func fields(t reflect.Type) []field {
	var out []field
	for i := range t.NumField() {
		f := t.Field(i)
		if name, ok := f.Tag.Lookup("env"); ok {
			out = append(out, field{name, f.Tag.Get("required") == "true", f.Tag.Get("optional") == "true"})
		} else if f.Type.Kind() == reflect.Struct {
			out = append(out, fields(f.Type)...)
		}
	}
	return out
}

// Every field is exactly one of defaulted, required or optional; every default
// maps to a field; every variable is documented in .env.example.
func TestDefaultsFieldsAndExampleAgree(t *testing.T) {
	defaults, err := Defaults()
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^#? ?(CRYPTOMAP_[A-Z0-9_]+)=([^#\n]*)`).FindAllStringSubmatch(string(example), -1) {
		documented[m[1]] = strings.TrimSpace(m[2])
	}

	known := map[string]bool{}
	for _, f := range append(fields(reflect.TypeFor[Config]()), fields(reflect.TypeFor[Push]())...) {
		if known[f.env] {
			t.Errorf("%s is used by two fields", f.env)
		}
		known[f.env] = true
		_, hasDefault := defaults[f.env]
		n := 0
		for _, b := range []bool{hasDefault, f.required, f.optional} {
			if b {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s must be exactly one of: in defaults.env (%v), required (%v), optional (%v)", f.env, hasDefault, f.required, f.optional)
		}
		if _, ok := documented[f.env]; !ok {
			t.Errorf("%s is not listed in .env.example", f.env)
		}
		if hasDefault && documented[f.env] != defaults[f.env] {
			t.Errorf("%s: .env.example shows %q but defaults.env has %q", f.env, documented[f.env], defaults[f.env])
		}
	}

	var unknown []string
	for k := range defaults {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		t.Errorf("defaults.env keys with no Config field: %v", unknown)
	}
}

func TestAllDefaultsAreValid(t *testing.T) {
	var c Config
	if err := Load(source(t, serverEnv()), &c); err != nil {
		t.Fatalf("defaults.env does not load: %v", err)
	}
}

func TestPushSection(t *testing.T) {
	var p Push
	err := Load(source(t, nil), &p)
	for _, name := range []string{"CRYPTOMAP_SERVER_URL", "CRYPTOMAP_API_TOKEN"} {
		if err == nil || !strings.Contains(err.Error(), name+" is required") {
			t.Errorf("%s missing: %v", name, err)
		}
	}
	const token = "cmt_not-a-real-token"
	if err := Load(source(t, map[string]string{"CRYPTOMAP_SERVER_URL": "https://cryptomap.example.com", "CRYPTOMAP_API_TOKEN": token}), &p); err != nil {
		t.Fatal(err)
	}
	if p.ServerURL != "https://cryptomap.example.com" || p.APIToken.Reveal() != token || p.Timeout <= 0 {
		t.Errorf("loaded %+v", p)
	}
	if shown := fmt.Sprintf("%v %+v %s", p, p, p.APIToken); strings.Contains(shown, token) {
		t.Errorf("the token is printed: %s", shown)
	}
}
