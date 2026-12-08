package config

import (
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

//go:embed defaults.env
var defaultsFile string

// Duration is a time.Duration; the distinct type lets the loader tell it from
// a plain integer.
type Duration = time.Duration

const (
	envVar         = "CRYPTOMAP_ENV"
	envDevelopment = "development"
)

// Source resolves a variable: the environment first, then (in development) the
// .env file, then defaults.env.
type Source struct {
	getenv   func(string) (string, bool)
	dotenv   map[string]string
	defaults map[string]string
}

// Defaults returns the parsed embedded defaults.env.
func Defaults() (map[string]string, error) {
	m, err := godotenv.Unmarshal(defaultsFile)
	if err != nil {
		return nil, fmt.Errorf("parse embedded defaults.env: %w", err)
	}
	return m, nil
}

// NewSource builds a Source from a lookup function such as os.LookupEnv.
// dotenvPath is read only when CRYPTOMAP_ENV=development is set in the real
// environment; a missing file is not an error.
func NewSource(getenv func(string) (string, bool), dotenvPath string) (Source, error) {
	defaults, err := Defaults()
	if err != nil {
		return Source{}, err
	}
	src := Source{getenv: getenv, defaults: defaults}
	if v, _ := getenv(envVar); v == envDevelopment && dotenvPath != "" {
		m, err := godotenv.Read(dotenvPath)
		switch {
		case err == nil:
			src.dotenv = m
		case !errors.Is(err, fs.ErrNotExist):
			return Source{}, fmt.Errorf("read %s: %w", dotenvPath, err)
		}
	}
	return src, nil
}

// FromOS is the Source used by the commands: the process environment plus
// ./.env in development.
func FromOS() (Source, error) { return NewSource(os.LookupEnv, ".env") }

// Has reports whether name is set in the environment or the env file,
// defaults aside.
func (s Source) Has(name string) bool {
	if v, ok := s.getenv(name); ok && v != "" {
		return true
	}
	return s.dotenv[name] != ""
}

// lookup returns the value for name. An empty value counts as unset, so
// `NAME=` in an env file falls through to the default.
func (s Source) lookup(name string) (string, bool) {
	if v, ok := s.getenv(name); ok && v != "" {
		return v, true
	}
	if v := s.dotenv[name]; v != "" {
		return v, true
	}
	if v := s.defaults[name]; v != "" {
		return v, true
	}
	return "", false
}

// Errors is every problem found in one Load, reported together.
type Errors []error

func (e Errors) Error() string {
	lines := make([]string, len(e))
	for i, err := range e {
		lines[i] = "  " + err.Error()
	}
	return fmt.Sprintf("invalid configuration (%d problem(s)):\n%s", len(e), strings.Join(lines, "\n"))
}

// Unwrap exposes the individual errors to errors.Is / errors.As.
func (e Errors) Unwrap() []error { return e }

// Load fills the given section structs (pointers, for example &General{} or
// &Config{}). It checks every field before returning, so the error lists all
// missing and invalid variables at once. Error messages never contain values.
func Load(src Source, sections ...any) error {
	var errs Errors
	for _, sec := range sections {
		v := reflect.ValueOf(sec)
		if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
			return fmt.Errorf("config.Load: %T is not a pointer to a struct", sec)
		}
		loadStruct(src, v.Elem(), &errs)
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

func loadStruct(src Source, v reflect.Value, errs *Errors) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		name, ok := f.Tag.Lookup("env")
		if !ok {
			if f.Type.Kind() == reflect.Struct {
				loadStruct(src, v.Field(i), errs)
			}
			continue
		}
		raw, found := src.lookup(name)
		if !found {
			switch {
			case f.Tag.Get("optional") == "true":
			case f.Tag.Get("required") == "true":
				*errs = append(*errs, fmt.Errorf("%s is required but not set", name))
			default:
				*errs = append(*errs, fmt.Errorf("%s has no value and no default in defaults.env", name))
			}
			continue
		}
		if err := setField(v.Field(i), f, raw); err != nil {
			*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		}
	}
}

var (
	durationType  = reflect.TypeFor[time.Duration]()
	secretKeyType = reflect.TypeFor[SecretKey]()
)

func setField(v reflect.Value, f reflect.StructField, raw string) error {
	minTag := f.Tag.Get("min")
	switch {
	case f.Type == secretKeyType:
		k, err := parseSecretKey(raw)
		if err != nil {
			return err
		}
		v.Set(reflect.ValueOf(k))
	case f.Type == durationType:
		d, err := time.ParseDuration(raw)
		if err != nil {
			return errors.New("must be a duration such as 10s or 12h")
		}
		if minTag != "" && d <= 0 {
			return errors.New("must be greater than zero")
		}
		v.SetInt(int64(d))
	case f.Type.Kind() == reflect.String:
		if allowed := f.Tag.Get("oneof"); allowed != "" && !contains(strings.Split(allowed, "|"), raw) {
			return fmt.Errorf("must be one of %s", strings.ReplaceAll(allowed, "|", ", "))
		}
		v.SetString(raw)
	case f.Type.Kind() == reflect.Int:
		n, err := parseInt(raw, minTag)
		if err != nil {
			return err
		}
		v.SetInt(int64(n))
	case f.Type.Kind() == reflect.Float64:
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return errors.New("must be a number")
		}
		if minTag != "" {
			if lo, _ := strconv.ParseFloat(minTag, 64); n < lo {
				return fmt.Errorf("must be at least %s", minTag)
			}
		}
		v.SetFloat(n)
	case f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.String:
		items, err := splitList(raw)
		if err != nil {
			return err
		}
		v.Set(reflect.ValueOf(items))
	case f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Int:
		items, err := splitList(raw)
		if err != nil {
			return err
		}
		nums := make([]int, len(items))
		for i, item := range items {
			if nums[i], err = parseInt(item, minTag); err != nil {
				return fmt.Errorf("item %d: %w", i+1, err)
			}
		}
		v.Set(reflect.ValueOf(nums))
	default:
		return fmt.Errorf("unsupported config field type %s", f.Type)
	}
	return nil
}

func parseInt(raw, minTag string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, errors.New("must be a whole number")
	}
	if minTag != "" {
		if lo, _ := strconv.Atoi(minTag); n < lo {
			return 0, fmt.Errorf("must be at least %s", minTag)
		}
	}
	return n, nil
}

// splitList splits a comma-separated list. Empty items are an error rather
// than silently dropped.
func splitList(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
		if parts[i] == "" {
			return nil, fmt.Errorf("item %d of the comma-separated list is empty", i+1)
		}
	}
	return parts, nil
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}
