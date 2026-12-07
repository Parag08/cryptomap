// Package config loads settings from the environment, falling back to the
// embedded defaults.env, and validates them at startup.
//
// There are no defaults in Go code. Every field of a section struct carries an
// `env` tag and is exactly one of: defaulted in defaults.env, `required`, or
// `optional`. Commands load only the sections they need.
package config
