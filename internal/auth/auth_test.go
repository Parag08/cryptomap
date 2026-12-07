package auth

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Small costs keep the tests fast; production values come from configuration.
var testParams = Params{MemoryKiB: 64, Time: 1, Threads: 1}

func TestHashAndVerify(t *testing.T) {
	h := Hash("correct horse", testParams)
	if !strings.HasPrefix(h, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("unexpected encoding: %s", h)
	}
	if strings.Contains(h, "correct horse") {
		t.Fatal("hash contains the password")
	}
	if Hash("correct horse", testParams) == h {
		t.Error("two hashes of one password are equal: salt is not random")
	}
	for password, want := range map[string]bool{"correct horse": true, "Correct horse": false, "": false, "correct horse ": false} {
		got, err := Verify(password, h)
		if err != nil || got != want {
			t.Errorf("Verify(%q) = %v, %v; want %v", password, got, err, want)
		}
	}
}

func TestVerifyUsesTheStoredCost(t *testing.T) {
	// A hash made under old settings still verifies after the settings change.
	old := Hash("pw", Params{MemoryKiB: 32, Time: 2, Threads: 2})
	if ok, err := Verify("pw", old); err != nil || !ok {
		t.Errorf("got %v, %v", ok, err)
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	good := Hash("pw", testParams)
	parts := strings.Split(good, "$")
	for name, h := range map[string]string{
		"empty":         "",
		"plain text":    "pw",
		"bcrypt":        "$2a$10$abcdefghijklmnopqrstuv",
		"argon2i":       strings.Replace(good, "argon2id", "argon2i", 1),
		"wrong version": strings.Replace(good, "v=19", "v=16", 1),
		"zero memory":   strings.Replace(good, "m=64", "m=0", 1),
		"zero time":     strings.Replace(good, "t=1", "t=0", 1),
		"zero threads":  strings.Replace(good, "p=1", "p=0", 1),
		"bad salt":      strings.Join([]string{"", parts[1], parts[2], parts[3], "!!", parts[5]}, "$"),
		"bad key":       strings.Join([]string{"", parts[1], parts[2], parts[3], parts[4], "!!"}, "$"),
		"empty key":     strings.Join([]string{"", parts[1], parts[2], parts[3], parts[4], ""}, "$"),
		"extra field":   good + "$x",
	} {
		if ok, err := Verify("pw", h); ok || err == nil {
			t.Errorf("%s: got %v, %v; want an error", name, ok, err)
		}
	}
}

func TestTokens(t *testing.T) {
	a, hashA := NewToken()
	b, hashB := NewToken()
	if a == b || len(a) < 43 {
		t.Fatalf("tokens: %q %q", a, b)
	}
	if string(hashA) == string(hashB) || len(hashA) != 32 || string(HashToken(a)) != string(hashA) {
		t.Error("token hashes are wrong")
	}
	if strings.Contains(string(hashA), a) {
		t.Error("hash contains the token")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := NewLimiter(2, time.Minute, func() time.Time { return now })

	if l.Blocked("a") {
		t.Fatal("blocked before any event")
	}
	l.Record("a")
	if l.Blocked("a") {
		t.Fatal("blocked below the limit")
	}
	now = now.Add(30 * time.Second)
	l.Record("a")
	if !l.Blocked("a") {
		t.Fatal("not blocked at the limit")
	}
	if l.Blocked("b") {
		t.Error("keys are not independent")
	}
	// The first event leaves the window; the second is still in it.
	now = now.Add(31 * time.Second)
	if l.Blocked("a") {
		t.Error("still blocked after the oldest event expired")
	}
	l.Record("a")
	if !l.Blocked("a") {
		t.Error("not blocked again")
	}
	now = now.Add(time.Minute)
	if l.Blocked("a") {
		t.Error("blocked after the window passed")
	}
}

func TestLimiterForgetsIdleKeys(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := NewLimiter(3, time.Minute, func() time.Time { return now })
	for i := range 1000 {
		l.Record(uuid.NewString() + string(rune(i)))
	}
	now = now.Add(2 * time.Minute)
	l.Record("x")
	if n := len(l.events); n != 1 {
		t.Errorf("%d keys kept, want 1", n)
	}
	// Events past the limit are not stored either.
	for range 100 {
		l.Record("x")
	}
	if n := len(l.events["x"]); n != 3 {
		t.Errorf("%d events kept for one key, want 3", n)
	}
}

func TestIdentityContext(t *testing.T) {
	if _, ok := FromContext(context.Background()); ok {
		t.Error("identity in an empty context")
	}
	want := Identity{UserID: uuid.New(), OrgID: uuid.New(), Email: "a@example.com", Role: RoleMember}
	got, ok := FromContext(WithIdentity(context.Background(), want))
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v", got, ok)
	}
	if !ValidRole(RoleAdmin) || !ValidRole(RoleMember) || ValidRole("owner") || ValidRole("") {
		t.Error("ValidRole is wrong")
	}
}

func TestAPIToken(t *testing.T) {
	token, hash := NewAPIToken()
	other, _ := NewAPIToken()
	if !IsAPIToken(token) || token == other || len(token) != len(APITokenPrefix)+43 || string(hash) != string(HashToken(token)) {
		t.Errorf("token %q (other %q)", token, other)
	}
	if IsAPIToken("") || IsAPIToken("abc") {
		t.Error("anything passes for an API token")
	}
	for _, s := range Scopes() {
		if !ValidScope(s) {
			t.Errorf("%s is not valid", s)
		}
	}
	if ValidScope("") || ValidScope("admin") {
		t.Error("an unknown scope is valid")
	}

	now := time.Now()
	past, future := now.Add(-time.Second), now.Add(time.Second)
	for _, c := range []struct {
		what string
		t    APIToken
		live bool
	}{
		{"no expiry", APIToken{}, true},
		{"not yet expired", APIToken{ExpiresAt: &future}, true},
		{"expired", APIToken{ExpiresAt: &past}, false},
		{"expires now", APIToken{ExpiresAt: &now}, false},
		{"revoked", APIToken{RevokedAt: &past}, false},
	} {
		if c.t.Live(now) != c.live {
			t.Errorf("%s: live %v", c.what, !c.live)
		}
	}

	id := uuid.New()
	session, bearer := Identity{}, Identity{TokenID: &id, Scopes: []string{ScopeRead}}
	if !session.Can(ScopeWrite) || !bearer.Can(ScopeRead) || bearer.Can(ScopeWrite) {
		t.Error("Can")
	}
}
