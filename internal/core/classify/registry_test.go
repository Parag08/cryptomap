package classify_test

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/model"
)

const (
	vulnerable = model.StatusVulnerable
	weakened   = model.StatusWeakened
	safe       = model.StatusSafe
	hybrid     = model.StatusHybrid
)

func load(t *testing.T) *classify.Registry {
	t.Helper()
	r, err := classify.Load(data.FS(""), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The tables of docs/CLASSIFICATION.md "Initial registry contents", one row
// per canonical id with every alias the document lists for it.
var registryTable = []struct {
	id      string
	status  model.QuantumStatus
	purpose model.Purpose
	aliases []string
}{
	// Key exchange (TLS groups, SSH KEX)
	{"x25519mlkem768", hybrid, model.PurposeKeyExchange, []string{"X25519MLKEM768", "0x11ec", "0x11EC", "4588"}},
	{"secp256r1mlkem768", hybrid, model.PurposeKeyExchange, []string{"SecP256r1MLKEM768", "0x11eb", "4587"}},
	{"secp384r1mlkem1024", hybrid, model.PurposeKeyExchange, []string{"SecP384r1MLKEM1024", "0x11ed", "4589"}},
	{"x25519kyber768draft00", hybrid, model.PurposeKeyExchange, []string{"X25519Kyber768Draft00", "0x6399", "25497"}},
	{"mlkem768x25519-sha256", hybrid, model.PurposeKeyExchange, []string{"mlkem768x25519-sha256"}},
	{"mlkem768nistp256-sha256", hybrid, model.PurposeKeyExchange, nil},
	{"mlkem1024nistp384-sha384", hybrid, model.PurposeKeyExchange, nil},
	{"sntrup761x25519-sha512", hybrid, model.PurposeKeyExchange, []string{"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}},
	{"mlkem512", safe, model.PurposeKeyExchange, []string{"ML-KEM-512", "0x0200", "512"}},
	{"mlkem768", safe, model.PurposeKeyExchange, []string{"ML-KEM-768", "0x0201", "513"}},
	{"mlkem1024", safe, model.PurposeKeyExchange, []string{"ML-KEM-1024", "0x0202", "514"}},
	{"ecdhe-x25519", vulnerable, model.PurposeKeyExchange, []string{"X25519", "x25519", "curve25519-sha256", "curve25519-sha256@libssh.org", "0x001d", "0x1d", "29"}},
	{"ecdh", vulnerable, model.PurposeKeyExchange, []string{"ECDH", "ECDHE", "ECDH-ES"}},
	{"ecdhe-x448", vulnerable, model.PurposeKeyExchange, []string{"X448", "0x001e", "30"}},
	{"ecdhe-p256", vulnerable, model.PurposeKeyExchange, []string{"P-256", "secp256r1", "prime256v1", "ecdh-sha2-nistp256", "0x0017", "23"}},
	{"ecdhe-p384", vulnerable, model.PurposeKeyExchange, []string{"P-384", "secp384r1", "ecdh-sha2-nistp384", "0x0018", "24"}},
	{"ecdhe-p521", vulnerable, model.PurposeKeyExchange, []string{"P-521", "secp521r1", "ecdh-sha2-nistp521", "0x0019", "25"}},
	{"dh", vulnerable, model.PurposeKeyExchange, []string{
		"ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192", "0x0100", "256",
		"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1",
	}},
	{"rsa-kex", vulnerable, model.PurposeKeyExchange, []string{"TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}},

	// Signatures and public keys
	{"rsa", vulnerable, model.PurposeSignature, []string{
		"RSA", "rsaEncryption", "sha256WithRSAEncryption", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512",
		"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "RSA_2048", "RSA_3072", "RSA_4096", "RSA_1024",
		"RSA_SIGN_PKCS1_2048_SHA256", "RSA_SIGN_PSS_4096_SHA512", "SHA256-RSA", "SHA256-RSAPSS",
	}},
	{"ecdsa", vulnerable, model.PurposeSignature, []string{
		"ECDSA", "ecdsa-with-SHA256", "ecdsa-with-SHA384", "ecdsa-with-SHA512",
		"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ES256", "ES384", "ES512",
		"EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
		"ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521", "ECC_SECG_P256K1", "ECDSA-SHA256",
	}},
	{"ed25519", vulnerable, model.PurposeSignature, []string{"ssh-ed25519", "Ed25519", "EdDSA"}},
	{"ed448", vulnerable, model.PurposeSignature, []string{"Ed448"}},
	{"sm2", vulnerable, model.PurposeSignature, []string{"SM2", "SM2DSA"}},
	{"dsa", vulnerable, model.PurposeSignature, []string{"ssh-dss", "DSA"}},
	{"ml-dsa-44", safe, model.PurposeSignature, []string{"ML-DSA-44", "ML_DSA_44", "id-ml-dsa-44"}},
	{"ml-dsa-65", safe, model.PurposeSignature, []string{"ML-DSA-65", "ML_DSA_65", "id-ml-dsa-65"}},
	{"ml-dsa-87", safe, model.PurposeSignature, []string{"ML-DSA-87", "ML_DSA_87", "id-ml-dsa-87"}},
	{"slh-dsa", safe, model.PurposeSignature, []string{"SLH-DSA", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f", "SPHINCS+", "SPHINCS+-SHA2-128s"}},
	{"fn-dsa", safe, model.PurposeSignature, []string{"FN-DSA", "Falcon", "FN-DSA-512", "FN-DSA-1024", "Falcon-512", "Falcon-1024"}},
	{"lms", safe, model.PurposeSignature, []string{"LMS", "HSS"}},
	{"xmss", safe, model.PurposeSignature, []string{"XMSS"}},
	{"composite-mldsa", hybrid, model.PurposeSignature, []string{"id-MLDSA44-ECDSA-P256-SHA256", "id-MLDSA65-RSA3072-PSS-SHA512", "id-MLDSA87-ECDSA-P384-SHA512"}},

	// Symmetric, hash, MAC
	{"aes-128-gcm", weakened, model.PurposeEncryption, []string{"aes-128-gcm", "AES_128_GCM", "aes128-gcm@openssh.com"}},
	{"aes-128-cbc", weakened, model.PurposeEncryption, []string{"aes-128-cbc", "aes128-cbc"}},
	{"aes-128-ccm", weakened, model.PurposeEncryption, []string{"aes-128-ccm"}},
	{"aes-128-ctr", weakened, model.PurposeEncryption, []string{"aes128-ctr"}},
	{"aes-192-gcm", safe, model.PurposeEncryption, []string{"aes-192-gcm"}},
	{"aes-192-cbc", safe, model.PurposeEncryption, []string{"aes-192-cbc", "aes192-cbc"}},
	{"aes-192-ctr", safe, model.PurposeEncryption, []string{"aes192-ctr"}},
	{"aes-256-gcm", safe, model.PurposeEncryption, []string{"aes-256-gcm", "AES_256_GCM", "aes256-gcm@openssh.com", "SYMMETRIC_DEFAULT"}},
	{"aes-256-cbc", safe, model.PurposeEncryption, []string{"aes-256-cbc", "aes256-cbc"}},
	{"aes-256-ccm", safe, model.PurposeEncryption, []string{"aes-256-ccm"}},
	{"aes-256-ctr", safe, model.PurposeEncryption, []string{"aes256-ctr"}},
	{"chacha20-poly1305", safe, model.PurposeEncryption, []string{"chacha20-poly1305", "CHACHA20_POLY1305", "chacha20-poly1305@openssh.com"}},
	{"3des", weakened, model.PurposeEncryption, []string{"3des", "3des-cbc", "3DES_EDE_CBC"}},
	{"des", weakened, model.PurposeEncryption, []string{"des"}},
	{"rc4", weakened, model.PurposeEncryption, []string{"rc4", "arcfour"}},
	{"md5", weakened, model.PurposeHash, []string{"md5", "MD5"}},
	{"sha1", weakened, model.PurposeHash, []string{"sha1", "SHA-1"}},
	{"sha224", weakened, model.PurposeHash, []string{"sha224", "SHA-224"}},
	{"sha256", safe, model.PurposeHash, []string{"sha256", "SHA-256"}},
	{"sha384", safe, model.PurposeHash, []string{"sha384", "SHA-384"}},
	{"sha512", safe, model.PurposeHash, []string{"sha512", "SHA-512"}},
	{"sha3-256", safe, model.PurposeHash, []string{"sha3-256", "SHA3-256"}},
	{"sha3-384", safe, model.PurposeHash, []string{"sha3-384"}},
	{"sha3-512", safe, model.PurposeHash, []string{"sha3-512"}},
	{"hmac-sha1", safe, model.PurposeMAC, []string{"hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com"}},
	{"hmac-md5", safe, model.PurposeMAC, []string{"hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com"}},
	{"umac-64", model.StatusWeakened, model.PurposeMAC, []string{"umac-64@openssh.com", "umac-64-etm@openssh.com"}},
	{"umac-128", safe, model.PurposeMAC, []string{"umac-128@openssh.com", "umac-128-etm@openssh.com"}},
	{"hmac-sha224", safe, model.PurposeMAC, []string{"HMAC_224"}},
	{"hmac-sha256", safe, model.PurposeMAC, []string{"hmac-sha256", "HMAC_256", "hmac-sha2-256"}},
	{"hmac-sha384", safe, model.PurposeMAC, []string{"hmac-sha384", "HMAC_384"}},
	{"hmac-sha512", safe, model.PurposeMAC, []string{"hmac-sha512", "HMAC_512", "hmac-sha2-512"}},
}

func TestResolveEveryDocumentedAlias(t *testing.T) {
	r := load(t)
	covered := map[string]bool{}
	for _, row := range registryTable {
		covered[row.id] = true
		for _, alias := range append([]string{row.id}, row.aliases...) {
			// Spellings are matched whatever their case or surrounding space.
			for _, raw := range []string{alias, strings.ToUpper(alias), strings.ToLower(alias), "  " + alias + "\t"} {
				got, ok := r.Resolve(raw, classify.Hints{})
				if !ok || got.ID != row.id || got.Status != row.status {
					t.Errorf("Resolve(%q) = %s/%s (found %v), want %s/%s", raw, got.ID, got.Status, ok, row.id, row.status)
					continue
				}
				if !slices.Contains(got.Purposes, row.purpose) {
					t.Errorf("Resolve(%q) purposes %v, want %s among them", raw, got.Purposes, row.purpose)
				}
				if got.Raw != raw {
					t.Errorf("Resolve(%q) kept raw %q", raw, got.Raw)
				}
			}
		}
	}
	// Every entry in the file is in the table above, so nothing ships untested.
	for _, id := range r.IDs() {
		if !covered[id] {
			t.Errorf("%s is in algorithms.yaml but not in this test's table", id)
		}
	}
	if r.Version() < 1 {
		t.Errorf("version %d", r.Version())
	}
}

func TestResolveParameters(t *testing.T) {
	r := load(t)
	for _, tc := range []struct {
		raw   string
		hints classify.Hints
		id    string
		bits  int
		curve string
	}{
		// The AWS tables: KMS and ACM key specs carry the size or curve.
		{"RSA_2048", classify.Hints{}, "rsa", 2048, ""},
		{"RSA_3072", classify.Hints{}, "rsa", 3072, ""},
		{"RSA_4096", classify.Hints{}, "rsa", 4096, ""},
		{"RSA_1024", classify.Hints{}, "rsa", 1024, ""},
		{"rsa-2048", classify.Hints{}, "rsa", 2048, ""},
		{"ECC_NIST_P256", classify.Hints{}, "ecdsa", 0, "P-256"},
		{"ECC_NIST_P384", classify.Hints{}, "ecdsa", 0, "P-384"},
		{"ECC_NIST_P521", classify.Hints{}, "ecdsa", 0, "P-521"},
		{"ECC_SECG_P256K1", classify.Hints{}, "ecdsa", 0, "secp256k1"},
		{"EC_prime256v1", classify.Hints{}, "ecdsa", 0, "P-256"},
		{"EC_secp384r1", classify.Hints{}, "ecdsa", 0, "P-384"},
		{"EC_secp521r1", classify.Hints{}, "ecdsa", 0, "P-521"},
		{"ecdsa-sha2-nistp384", classify.Hints{}, "ecdsa", 0, "P-384"},
		{"ES512", classify.Hints{}, "ecdsa", 0, "P-521"},
		{"FN-DSA-1024", classify.Hints{}, "fn-dsa", 1024, ""},
		// A certificate: the collector reports the name and what it measured.
		{"RSA", classify.Hints{Bits: 2048}, "rsa", 2048, ""},
		{"sha256WithRSAEncryption", classify.Hints{Bits: 4096}, "rsa", 4096, ""},
		{"ECDSA", classify.Hints{Curve: "prime256v1"}, "ecdsa", 0, "P-256"},
		{"ECDSA", classify.Hints{Curve: " SECP384R1 "}, "ecdsa", 0, "P-384"},
		{"ecdsa-with-SHA256", classify.Hints{Curve: "P-521"}, "ecdsa", 0, "P-521"},
		// No parameter known.
		{"RSA", classify.Hints{}, "rsa", 0, ""},
		{"ECDSA", classify.Hints{}, "ecdsa", 0, ""},
		// The measurement wins over the name.
		{"RSA_2048", classify.Hints{Bits: 3072}, "rsa", 3072, ""},
		{"ES256", classify.Hints{Curve: "secp384r1"}, "ecdsa", 0, "P-384"},
		// A curve the registry does not list is kept as reported.
		{"ECDSA", classify.Hints{Curve: "brainpoolP256r1"}, "ecdsa", 0, "brainpoolP256r1"},
		// Hints do not leak into the wrong kind of entry.
		{"RSA", classify.Hints{Curve: "P-256"}, "rsa", 0, ""},
		{"ECDSA", classify.Hints{Bits: 256}, "ecdsa", 0, ""},
		{"X25519", classify.Hints{Bits: 255, Curve: "P-256"}, "ecdhe-x25519", 0, ""},
	} {
		got, ok := r.Resolve(tc.raw, tc.hints)
		if !ok || got.ID != tc.id || got.Bits != tc.bits || got.Curve != tc.curve {
			t.Errorf("Resolve(%q, %+v) = %s bits=%d curve=%q (found %v), want %s bits=%d curve=%q",
				tc.raw, tc.hints, got.ID, got.Bits, got.Curve, ok, tc.id, tc.bits, tc.curve)
		}
	}
}

func TestResolveDetails(t *testing.T) {
	r := load(t)
	rsa, _ := r.Resolve("RSA", classify.Hints{})
	if want := []model.Purpose{model.PurposeSignature, model.PurposeEncryption, model.PurposeKeyWrap}; !slices.Equal(rsa.Purposes, want) {
		t.Errorf("rsa purposes %v, want %v", rsa.Purposes, want)
	}
	if rsa.Recommendation == "" || rsa.Family != "rsa" {
		t.Errorf("rsa: %+v", rsa)
	}
	draft, _ := r.Resolve("0x6399", classify.Hints{})
	if !draft.Deprecated {
		t.Error("the Kyber draft group is not marked deprecated")
	}
	current, _ := r.Resolve("X25519MLKEM768", classify.Hints{})
	if current.Deprecated || !slices.Contains(current.Standards, "FIPS-203") {
		t.Errorf("x25519mlkem768: %+v", current)
	}
	for raw, want := range map[string]classify.Hygiene{
		"md5": classify.HygieneBroken, "sha1": classify.HygieneBroken, "3des": classify.HygieneBroken,
		"des": classify.HygieneBroken, "rc4": classify.HygieneBroken, "hmac-sha1": classify.HygieneLow, "hmac-md5": classify.HygieneBroken,
		"sha256": classify.HygieneNone, "aes-128-gcm": classify.HygieneNone,
	} {
		if got, _ := r.Resolve(raw, classify.Hints{}); got.Hygiene != want {
			t.Errorf("%s hygiene %q, want %q", raw, got.Hygiene, want)
		}
	}
	// The caller cannot change the registry through a result.
	current.Standards[0] = "changed"
	rsa.Purposes[0] = "changed"
	again, _ := r.Resolve("X25519MLKEM768", classify.Hints{})
	rsaAgain, _ := r.Resolve("RSA", classify.Hints{})
	if again.Standards[0] == "changed" || rsaAgain.Purposes[0] == "changed" {
		t.Error("a result shares memory with the registry")
	}
}

type logBuffer struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}

func TestUnknownIsLoggedOnce(t *testing.T) {
	var out logBuffer
	r, err := classify.Load(data.FS(""), slog.New(slog.NewTextHandler(&out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 5000)
	for _, raw := range []string{
		"", " ", "rot13", "ROT13", " rot13 ", "0xffff", "65535", "70000", "0x", "0xzz", "TLS_RSA", "x25519mlkem", "rsa2048",
		"my-homegrown-cipher", long, long + "y",
	} {
		got, ok := r.Resolve(raw, classify.Hints{Bits: 2048, Curve: "P-256"})
		if ok || got.ID != classify.UnknownID || got.Status != model.StatusUnknown || got.Raw != raw {
			t.Errorf("Resolve(%q) = %+v (found %v), want unknown with the raw string kept", raw, got, ok)
		}
		if !slices.Equal(got.Purposes, []model.Purpose{model.PurposeUnknown}) || got.Bits != 0 || got.Curve != "" {
			t.Errorf("Resolve(%q) = %+v, want purpose unknown and no parameters", raw, got)
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				r.Resolve("Rot13", classify.Hints{})
				r.Resolve("X25519", classify.Hints{})
			}
		})
	}
	wg.Wait()

	logs := out.String()
	if n := strings.Count(strings.ToLower(logs), "algorithm=rot13"); n != 1 {
		t.Errorf("rot13 was logged %d times, want once:\n%s", n, logs)
	}
	if n := strings.Count(logs, "my-homegrown-cipher"); n != 1 {
		t.Errorf("my-homegrown-cipher was logged %d times, want once", n)
	}
	if strings.Contains(logs, "X25519") {
		t.Error("a known algorithm was logged")
	}
	if len(logs) > 4000 || strings.Count(logs, "algorithm=xxxx") != 1 {
		t.Errorf("a 5000-character name was not truncated to one short log line (%d bytes of logs)", len(logs))
	}
	if !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "registry_version=") {
		t.Errorf("log line: %s", logs)
	}
}

// Names come from scanned hosts, so a host cannot grow the logged set forever.
func TestUnknownLogIsBounded(t *testing.T) {
	var out logBuffer
	r, err := classify.Load(data.FS(""), slog.New(slog.NewTextHandler(&out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6000 {
		r.Resolve("bogus-"+strings.Repeat("a", i%7)+string(rune('a'+i%26))+strings.Repeat("b", i), classify.Hints{})
	}
	if n := strings.Count(out.String(), "\n"); n > 4096 {
		t.Errorf("%d unknown names logged, want at most 4096", n)
	}
}

func TestTLSGroup(t *testing.T) {
	r := load(t)
	for raw, want := range map[string]struct {
		id   string
		code uint16
	}{
		"X25519MLKEM768":     {"x25519mlkem768", 0x11ec},
		"SecP256r1MLKEM768":  {"secp256r1mlkem768", 0x11eb},
		"SecP384r1MLKEM1024": {"secp384r1mlkem1024", 0x11ed},
		"X25519":             {"ecdhe-x25519", 0x001d},
		"p-256":              {"ecdhe-p256", 0x0017},
		"secp384r1":          {"ecdhe-p384", 0x0018},
		"0x0019":             {"ecdhe-p521", 0x0019},
		"29":                 {"ecdhe-x25519", 0x001d},
		"ML-KEM-768":         {"mlkem768", 0x0201},
	} {
		id, code, ok := r.TLSGroup(raw)
		if !ok || id != want.id || code != want.code {
			t.Errorf("TLSGroup(%q) = %s, %#04x, %v; want %s, %#04x", raw, id, code, ok, want.id, want.code)
		}
	}
	for _, raw := range []string{
		"", "rot13",
		"ffdhe2048",             // dh has several codepoints
		"mlkem768x25519-sha256", // an SSH key exchange, no TLS codepoint
		"RSA", "sha256",         // not key exchange
		"TLS_RSA_WITH_AES_128_GCM_SHA256", // matched by prefix only
	} {
		if id, code, ok := r.TLSGroup(raw); ok {
			t.Errorf("TLSGroup(%q) = %s, %#04x; want not a group", raw, id, code)
		}
	}
}

func TestNilLogger(t *testing.T) {
	r, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Resolve("rot13", classify.Hints{}); ok {
		t.Error("rot13 resolved")
	}
}

func TestParseRejects(t *testing.T) {
	const ok = "version: 1\nalgorithms:\n"
	entry := func(id, extra string) string {
		return "  - id: " + id + "\n    family: f\n    purpose: hash\n    status: safe\n" + extra
	}
	for name, tc := range map[string]struct{ yaml, want string }{
		"duplicate id":                 {ok + entry("sha256", "") + entry("sha256", ""), "sha256: duplicate id"},
		"duplicate alias":              {ok + entry("a", "    aliases: [X]\n") + entry("b", "    aliases: [x]\n"), `b: alias "x" already belongs to a`},
		"alias repeated in one entry":  {ok + entry("a", "    aliases: [X, x]\n"), `a: alias "x" is listed twice`},
		"alias equal to another id":    {ok + entry("a", "") + entry("b", "    aliases: [A]\n"), `b: alias "A" already belongs to a`},
		"id equal to an earlier alias": {ok + entry("a", "    aliases: [b]\n") + entry("b", ""), `b: alias "b" already belongs to a`},
		"hex and decimal of one codepoint": {
			ok + entry("a", `    aliases: ["0x001d"]`+"\n") + entry("b", `    aliases: ["29"]`+"\n"), `b: alias "29" already belongs to a`,
		},
		"alias_params repeats an alias": {
			ok + entry("a", "    parameterized: bits\n    aliases: [A_1]\n    alias_params: {a_1: 1}\n"), `a: alias "a_1" is listed twice`,
		},
		"duplicate prefix":       {ok + entry("a", "    prefixes: [TLS_]\n") + entry("b", "    prefixes: [tls_]\n"), `b: prefix "tls_" already belongs to a`},
		"empty alias":            {ok + entry("a", `    aliases: [" "]`+"\n"), "a: empty alias"},
		"empty prefix":           {ok + entry("a", `    prefixes: [""]`+"\n"), "a: empty prefix"},
		"no id":                  {ok + "  - family: f\n    purpose: hash\n    status: safe\n", "algorithm #1: no id"},
		"upper-case id":          {ok + entry("SHA256", ""), "an id must be lower-case"},
		"id unknown":             {ok + entry("unknown", ""), "an id must be lower-case and not"},
		"bad status":             {ok + "  - id: a\n    purpose: hash\n    status: quantum-proof\n", `a: status "quantum-proof"`},
		"status unknown":         {ok + "  - id: a\n    purpose: hash\n    status: unknown\n", `a: status "unknown"`},
		"no status":              {ok + "  - id: a\n    purpose: hash\n", `a: status ""`},
		"no purpose":             {ok + "  - id: a\n    status: safe\n", "a: no purpose"},
		"bad purpose":            {ok + "  - id: a\n    purpose: [hash, magic]\n    status: safe\n", `a: unknown purpose "magic"`},
		"purpose is a map":       {ok + "  - id: a\n    purpose: {x: y}\n    status: safe\n", "purpose must be a name or a list"},
		"bad hygiene":            {ok + entry("a", "    hygiene: terrible\n"), `a: hygiene "terrible"`},
		"bad primitive":          {ok + entry("a", "    primitive: cipher\n"), `a: primitive "cipher" is not one of`},
		"NIST level 0":           {ok + entry("a", "    nist_level: 0\n"), "a: nist_level 0 is not 1 to 5"},
		"NIST level 6":           {ok + entry("a", "    nist_level: 6\n"), "a: nist_level 6 is not 1 to 5"},
		"bad parameterized":      {ok + entry("a", "    parameterized: colour\n"), `a: parameterized "colour"`},
		"params without kind":    {ok + entry("a", "    alias_params: {a-1: 1}\n"), "a: alias_params needs parameterized"},
		"bits not a number":      {ok + entry("a", "    parameterized: bits\n    alias_params: {a-big: big}\n"), `"big" is not a key size`},
		"negative bits":          {ok + entry("a", "    parameterized: bits\n    alias_params: {a-neg: -1}\n"), `"-1" is not a key size`},
		"unlisted curve":         {ok + entry("a", "    parameterized: curve\n    alias_params: {a-c: P-999}\n"), `curve "P-999" is not under curves`},
		"curve under two names":  {"version: 1\ncurves:\n  P-256: [prime256v1]\n  P-384: [PRIME256V1]\nalgorithms:\n" + entry("a", ""), `curve name "PRIME256V1" is listed for both P-256 and P-384`},
		"version missing":        {"algorithms:\n" + entry("a", ""), "version must be 1 or more"},
		"no algorithms":          {"version: 1\n", "no algorithms"},
		"unknown field":          {ok + entry("a", "    statuss: safe\n"), "field statuss not found"},
		"not yaml":               {"version: [1\n", "parse algorithms.yaml"},
		"second document":        {ok + entry("a", "") + "---\nversion: 1\nalgorithms:\n" + entry("b", ""), "must hold one YAML document"},
		"broken second document": {ok + entry("a", "") + "---\nversion: [1\n", "must hold one YAML document"},
		"empty file":             {"", "parse algorithms.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := classify.Parse([]byte(tc.yaml), nil)
			if err == nil {
				t.Fatalf("accepted; resolves %v", r.IDs())
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
		})
	}

	t.Run("every problem is reported at once", func(t *testing.T) {
		_, err := classify.Parse([]byte(ok+entry("a", "    hygiene: x\n")+entry("a", "")+entry("b", "    aliases: [A]\n")), nil)
		for _, want := range []string{`a: hygiene "x"`, "a: duplicate id", `b: alias "A" already belongs to a`} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("error %v does not contain %q", err, want)
			}
		}
	})
}

func TestParseAccepts(t *testing.T) {
	// The id written as an alias in its usual capitals is not a duplicate
	// (docs/CLASSIFICATION.md lists X25519MLKEM768 under x25519mlkem768).
	r, err := classify.Parse([]byte(`
version: 7
algorithms:
  - id: x25519mlkem768
    purpose: key-exchange
    status: hybrid
    aliases: [X25519MLKEM768, "0x11ec"]
  - id: tls-anything
    purpose: encryption
    status: safe
    prefixes: [TLS_]
  - id: tls-rsa
    purpose: key-exchange
    status: vulnerable
    aliases: [TLS_EXACT]
    prefixes: [TLS_RSA_]
  - id: mystery
    purpose: encryption
    status: safe
    primitive: unknown
`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Version() != 7 {
		t.Errorf("version %d, want 7", r.Version())
	}
	for raw, want := range map[string]string{
		"4588":             "x25519mlkem768",
		"TLS_RSA_WITH_X":   "tls-rsa",      // the longest prefix wins
		"TLS_ECDHE_WITH_X": "tls-anything", //
		"tls_exact":        "tls-rsa",      // an exact alias wins over a prefix
		"TLS_":             "tls-anything",
	} {
		if got, _ := r.Resolve(raw, classify.Hints{}); got.ID != want {
			t.Errorf("Resolve(%q) = %s, want %s", raw, got.ID, want)
		}
	}
}

func TestLoadFromDataDir(t *testing.T) {
	// CRYPTOMAP_DATA_DIR replaces the embedded file.
	dir := t.TempDir()
	if _, err := classify.Load(data.FS(dir), nil); err == nil || !strings.Contains(err.Error(), "read algorithm registry") {
		t.Errorf("a directory without the file: %v", err)
	}
}

func TestMarkers(t *testing.T) {
	r, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"ext-info-s": true, "KEX-STRICT-S-V00@openssh.com": true, "curve25519-sha256": false, "": false,
	} {
		if r.Marker(name) != want {
			t.Errorf("Marker(%q) = %v", name, !want)
		}
	}
	bad := "version: 1\nmarkers: [a, A]\nalgorithms:\n  - {id: x, family: x, purpose: hash, status: safe}\n"
	if _, err := classify.Parse([]byte(bad), nil); err == nil || !strings.Contains(err.Error(), "listed twice") {
		t.Errorf("duplicate marker: got %v", err)
	}
}

// Describe resolves the name stored on a crypto use back to its entry.
func TestDescribe(t *testing.T) {
	var logs bytes.Buffer
	reg, err := classify.Load(data.FS(""), slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	level := func(n int) *int { return &n }
	tests := []struct {
		name, id, primitive string
		bits                int
		curve               string
		level               *int
		status              model.QuantumStatus
	}{
		{"x25519mlkem768", "x25519mlkem768", "kem", 0, "", level(3), model.StatusHybrid},
		{"ML-KEM-1024", "mlkem1024", "kem", 0, "", level(5), model.StatusSafe},
		{"rsa-2048", "rsa", "", 2048, "", nil, model.StatusVulnerable},
		{"ecdsa-p384", "ecdsa", "", 0, "P-384", nil, model.StatusVulnerable},
		{"aes-256-gcm", "aes-256-gcm", "ae", 0, "", level(5), model.StatusSafe},
	}
	for _, tt := range tests {
		a, ok := reg.Describe(tt.name)
		if !ok {
			t.Errorf("%s: not described", tt.name)
			continue
		}
		if a.ID != tt.id || a.Primitive != tt.primitive || a.Bits != tt.bits || a.Curve != tt.curve || a.Status != tt.status ||
			(a.NISTLevel == nil) != (tt.level == nil) || (a.NISTLevel != nil && *a.NISTLevel != *tt.level) {
			t.Errorf("%s: %+v", tt.name, a)
		}
	}
	// The level is a copy: changing it does not change the registry.
	a, _ := reg.Describe("mlkem768")
	*a.NISTLevel = 1
	if b, _ := reg.Describe("mlkem768"); *b.NISTLevel != 3 {
		t.Errorf("the registry's level changed to %d", *b.NISTLevel)
	}
	for _, name := range []string{"", "made-up", "made-up-2048", "rsa-many", "rsa-0", "sha256-2048", "x25519mlkem768-1"} {
		if a, ok := reg.Describe(name); ok {
			t.Errorf("%q described as %+v", name, a)
		}
	}
	if logs.Len() != 0 {
		t.Errorf("Describe logged: %s", logs.String())
	}
}
