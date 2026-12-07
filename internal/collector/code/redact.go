package code

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const redacted = "[redacted]"

var (
	// pemBlock is a PEM block, or its start when the snippet ends inside it.
	pemBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|\z)`)
	// pemTail is the end of a PEM block that started before the snippet.
	pemTail = regexp.MustCompile(`(?s)\A.*-----END [A-Z0-9 ]+-----`)
	// assignment is a value given to a name that says it is a secret:
	// `password = "x"`, `"client_secret": "x"`, `token: str = "x"`.
	assignment = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key)[A-Za-z0-9_-]*["']?\s*(?::=|={1,3}|:)\s*)` +
		secretValue + `(?:(\s*=\s*)` + secretValue + `)?`)
	// reference is a value that is a call or a lookup, not a literal.
	reference = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*[(\[]`)
	hexRun    = regexp.MustCompile(`^(?:0[xX])?[0-9a-fA-F]+$`)
)

const secretValue = `("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,;)]+)` // #nosec G101 -- a pattern, not a credential

// redactor removes secrets from code snippets.
type redactor struct {
	long *regexp.Regexp // a run of base64 or hex characters of the minimum length
}

func newRedactor(minLength int) (*redactor, error) {
	long, err := regexp.Compile(`[A-Za-z0-9+/_-]{` + strconv.Itoa(minLength) + `,}={0,2}`)
	if err != nil {
		return nil, err
	}
	return &redactor{long: long}, nil
}

// redact replaces PEM blocks, long base64 or hex runs and the values of
// secret-looking assignments.
func (r *redactor) redact(s string) string {
	s = pemBlock.ReplaceAllString(s, redacted)
	s = pemTail.ReplaceAllString(s, redacted)
	s = assignment.ReplaceAllStringFunc(s, func(m string) string {
		g := assignment.FindStringSubmatch(m)
		out := g[1] + redactValue(g[2])
		if g[4] != "" {
			out += g[3] + redactValue(g[4])
		}
		return out
	})
	return r.long.ReplaceAllStringFunc(s, func(m string) string {
		if hexRun.MatchString(m) || mixed(m) {
			return redacted
		}
		return m
	})
}

func redactValue(v string) string {
	if reference.MatchString(v) {
		return v
	}
	return redacted
}

// mixed reports whether s has an upper-case letter, a lower-case letter and a
// digit, which a long identifier or path rarely has and base64 nearly always.
func mixed(s string) bool {
	return strings.IndexFunc(s, unicode.IsUpper) >= 0 && strings.IndexFunc(s, unicode.IsLower) >= 0 && strings.IndexFunc(s, unicode.IsDigit) >= 0
}
