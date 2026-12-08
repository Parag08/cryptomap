package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/collector/aws"
	"github.com/Parag08/cryptomap/internal/collector/code"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/secrets"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

const (
	testAccount = "123456789012"
	testRole    = "arn:aws:iam::123456789012:role/cryptomap-readonly"
)

// kindQueue records the kind each scan was queued as.
type kindQueue struct{ kinds []string }

func (q *kindQueue) EnqueueScan(_ context.Context, _, sourceID uuid.UUID, kind string) (model.ScanRun, error) {
	q.kinds = append(q.kinds, kind)
	return model.ScanRun{ID: uuid.New(), SourceID: sourceID, Status: model.ScanQueued}, nil
}

func connected(t *testing.T) (*Sources, *Connectors, *memory.Store, *kindQueue, *bytes.Buffer) {
	t.Helper()
	st := memory.New()
	box, err := secrets.New(bytes.Repeat([]byte{9}, secrets.KeyLen))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := NewConnectors(NewCredentials(st, box), "GitHub.com")
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	queue := &kindQueue{}
	log := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return NewSources(st, queue, &stubDNS{}, log, time.Now).WithConnectors(conn), conn, st, queue, &logs
}

// The param names are written twice, here and in the collectors.
func TestConnectorParamsMatchTheCollectors(t *testing.T) {
	if paramRoleARN != aws.ParamRoleARN || paramExternalID != aws.ParamExternalID || paramToken != code.ParamToken {
		t.Error("the connector target params differ from those the collectors read")
	}
}

func TestSourceKind(t *testing.T) {
	for k, want := range map[collector.TargetKind]string{
		collector.TargetDomain: KindDomain, collector.TargetAWSAccount: KindAWS, collector.TargetRepo: KindRepo,
		collector.TargetHostList: "", TargetAll: "",
	} {
		if got := SourceKind(k); got != want {
			t.Errorf("SourceKind(%s) = %q, want %q", k, got, want)
		}
	}
}

func TestCreateAWS(t *testing.T) {
	ctx := context.Background()
	svc, conn, st, queue, logs := connected(t)
	org := uuid.New()

	for name, tc := range map[string]struct{ account, role, external, want string }{
		"short account":       {"12345", testRole, "ext-id", "12 digits"},
		"account with spaces": {"1234 5678 9012", testRole, "ext-id", "12 digits"},
		"no role":             {testAccount, "", "ext-id", "role ARN"},
		"a user, not a role":  {testAccount, "arn:aws:iam::123456789012:user/bob", "ext-id", "role ARN"},
		"role elsewhere":      {testAccount, "arn:aws:iam::999999999999:role/x", "ext-id", "account 999999999999"},
		"no external id":      {testAccount, testRole, "", "external id"},
		"one-letter id":       {testAccount, testRole, "x", "external id"},
		"id with a space":     {testAccount, testRole, "two words", "external id"},
		"very long id":        {testAccount, testRole, strings.Repeat("a", 1225), "external id"},
	} {
		_, err := svc.CreateAWS(ctx, org, tc.account, tc.role, tc.external, "")
		if !errors.Is(err, store.ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an invalid error naming %q", name, err, tc.want)
		}
	}
	if all, _ := st.Sources(ctx, org); len(all) != 0 {
		t.Fatalf("a refused account was stored: %+v", all)
	}

	src, err := svc.CreateAWS(ctx, org, " "+testAccount+" ", " "+testRole+" ", "s3cret-external-id", "Production")
	if err != nil {
		t.Fatal(err)
	}
	if src.Kind != KindAWS || src.Ref != testAccount || src.DisplayName != "Production" || src.VerifyToken != "" || src.VerifiedAt != nil {
		t.Errorf("new source: %+v", src)
	}
	if _, err := svc.CreateAWS(ctx, org, testAccount, testRole, "another-id", ""); !errors.Is(err, store.ErrConflict) {
		t.Errorf("adding the account twice: %v", err)
	}
	// At rest the credentials are sealed, and nothing logged them.
	sealed, err := st.SourceConfig(ctx, org, src.ID)
	if err != nil || len(sealed) == 0 || bytes.Contains(sealed, []byte("s3cret-external-id")) || bytes.Contains(sealed, []byte("cryptomap-readonly")) {
		t.Errorf("stored credentials: %q, %v", sealed, err)
	}
	if strings.Contains(logs.String(), "s3cret-external-id") || strings.Contains(logs.String(), testRole) {
		t.Errorf("the credentials were logged:\n%s", logs)
	}

	target, err := conn.Target(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if target.Kind != collector.TargetAWSAccount || target.Ref != testAccount || !target.OwnershipProven ||
		target.Params[aws.ParamRoleARN] != testRole || target.Params[aws.ParamExternalID] != "s3cret-external-id" || target.Params[aws.ParamProfile] != "" {
		t.Errorf("target: %+v", target)
	}
	if _, err := svc.StartScan(ctx, org, src.ID); err != nil || len(queue.kinds) != 1 || queue.kinds[0] != KindAWS {
		t.Errorf("start scan: %v, queued %v", err, queue.kinds)
	}
	// Another organization cannot scan it.
	if _, err := svc.StartScan(ctx, uuid.New(), src.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("another organization's scan: %v", err)
	}
}

// An account stored by `scan aws --db` has no role. The server must never
// fall back to its own credentials for it.
func TestAWSSourceWithoutARoleIsNotScanned(t *testing.T) {
	ctx := context.Background()
	svc, conn, st, queue, _ := connected(t)
	org := uuid.New()
	src, err := st.CreateSource(ctx, org, model.Source{Kind: KindAWS, Ref: testAccount, DisplayName: testAccount}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Target(ctx, src); !errors.Is(err, ErrNoCredentials) {
		t.Errorf("target: %v, want ErrNoCredentials", err)
	}
	if _, err := svc.StartScan(ctx, org, src.ID); !errors.Is(err, store.ErrInvalid) || !strings.Contains(err.Error(), "no role to assume") {
		t.Errorf("start scan: %v", err)
	}
	// Credentials that name another account's role are refused too.
	if err := conn.seal(ctx, src, awsAccess{RoleARN: "arn:aws:iam::999999999999:role/x", ExternalID: "ext-id"}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Target(ctx, src); err == nil || !strings.Contains(err.Error(), "999999999999") {
		t.Errorf("target with a foreign role: %v", err)
	}
	if len(queue.kinds) != 0 {
		t.Errorf("a scan was queued: %v", queue.kinds)
	}
}

func TestCreateGitHub(t *testing.T) {
	ctx := context.Background()
	svc, conn, st, queue, logs := connected(t)
	org := uuid.New()

	for _, ref := range []string{
		"", "acme", "/etc", ".", "../../etc/passwd", "gitlab.com/acme", "github.com", "github.com/", "github.com/acme/a/b",
		"github.com/acme/..", "github.com/ac me", "file:///etc", "github.com.evil.example/acme",
	} {
		if _, err := svc.CreateGitHub(ctx, org, ref, "", ""); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("CreateGitHub(%q): %v, want an invalid error", ref, err)
		}
	}
	if _, err := svc.CreateGitHub(ctx, org, "github.com/acme", "ghp a b", ""); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("a token with spaces: %v", err)
	}

	src, err := svc.CreateGitHub(ctx, org, "https://GitHub.com/Acme/", " ghp_s3crettoken ", "")
	if err != nil {
		t.Fatal(err)
	}
	if src.Kind != KindRepo || src.Ref != "github.com/acme" || src.DisplayName != "github.com/acme" {
		t.Errorf("new source: %+v", src)
	}
	if strings.Contains(logs.String(), "ghp_s3crettoken") {
		t.Errorf("the token was logged:\n%s", logs)
	}
	if sealed, _ := st.SourceConfig(ctx, org, src.ID); len(sealed) == 0 || bytes.Contains(sealed, []byte("ghp_s3crettoken")) {
		t.Errorf("stored token: %q", sealed)
	}
	target, err := conn.Target(ctx, src)
	if err != nil || target.Kind != collector.TargetRepo || target.Ref != "github.com/acme" || !target.OwnershipProven || target.Params[code.ParamToken] != "ghp_s3crettoken" {
		t.Errorf("target: %+v, %v", target, err)
	}

	// Without a token nothing is stored and the target carries none.
	public, err := svc.CreateGitHub(ctx, org, "github.com/acme/billing.git", "", "Billing")
	if err != nil {
		t.Fatal(err)
	}
	if sealed, _ := st.SourceConfig(ctx, org, public.ID); sealed != nil {
		t.Errorf("credentials stored without a token: %q", sealed)
	}
	target, err = conn.Target(ctx, public)
	if err != nil || target.Ref != "github.com/acme/billing" || len(target.Params) != 0 {
		t.Errorf("public target: %+v, %v", target, err)
	}
	if _, err := svc.StartScan(ctx, org, public.ID); err != nil || len(queue.kinds) != 1 || queue.kinds[0] != KindRepo {
		t.Errorf("start scan: %v, queued %v", err, queue.kinds)
	}

	// A directory stored by `scan repo --db` is never scanned by the server.
	local, err := st.CreateSource(ctx, org, model.Source{Kind: KindRepo, Ref: "/srv/code", DisplayName: "code"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartScan(ctx, org, local.ID); !errors.Is(err, store.ErrInvalid) || len(queue.kinds) != 1 {
		t.Errorf("scan of a local path: %v, queued %v", err, queue.kinds)
	}
}

func TestConnectorsRefusals(t *testing.T) {
	ctx := context.Background()
	if _, err := NewConnectors(nil, "github.com"); err == nil {
		t.Error("connectors without a credential store")
	}
	_, conn, st, _, _ := connected(t)
	if _, err := NewConnectors(conn.creds, ""); err == nil {
		t.Error("connectors without a GitHub host")
	}
	if _, err := conn.Target(ctx, model.Source{Kind: KindDomain, Ref: "example.com"}); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("target of a domain: %v", err)
	}

	// A server without connectors refuses, and says why.
	plain := NewSources(st, &kindQueue{}, &stubDNS{}, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now)
	org := uuid.New()
	if _, err := plain.CreateAWS(ctx, org, testAccount, testRole, "ext-id", ""); !errors.Is(err, store.ErrInvalid) || !strings.Contains(err.Error(), "not set up") {
		t.Errorf("CreateAWS without connectors: %v", err)
	}
	if _, err := plain.CreateGitHub(ctx, org, "github.com/acme", "", ""); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("CreateGitHub without connectors: %v", err)
	}
	src, err := st.CreateSource(ctx, org, model.Source{Kind: KindRepo, Ref: "github.com/acme", DisplayName: "x"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.StartScan(ctx, org, src.ID); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("StartScan without connectors: %v", err)
	}
	odd, err := st.CreateSource(ctx, org, model.Source{Kind: "ldap", Ref: "x", DisplayName: "x"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.StartScan(ctx, org, odd.ID); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("StartScan of an unknown kind: %v", err)
	}

	// Sealed bytes that are not the expected JSON are an error, not a scan
	// with empty credentials; the error does not quote them.
	aws, err := st.CreateSource(ctx, org, model.Source{Kind: KindAWS, Ref: testAccount, DisplayName: "x"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.creds.Set(ctx, org, aws.ID, secrets.NewValue([]byte("not json s3cret"))); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Target(ctx, aws); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("unreadable credentials: %v", err)
	}
}
