package httpapi

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
)

// The JSON shapes of api/openapi.yaml. Times are UTC.

func sprintf(format string, args ...any) string { return fmt.Sprintf(format, args...) }

type listJSON[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

type verificationJSON struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	// FileURL is where the host can serve Value instead of publishing the record.
	FileURL string `json:"file_url,omitempty"`
}

type sourceJSON struct {
	ID                  uuid.UUID         `json:"id"`
	Kind                string            `json:"kind"`
	Ref                 string            `json:"ref"`
	DisplayName         string            `json:"display_name"`
	Verified            bool              `json:"verified"`
	VerifiedAt          *time.Time        `json:"verified_at,omitempty"`
	VerifiedBy          string            `json:"verified_by,omitempty"`
	DefaultSecrecyYears *int              `json:"default_secrecy_years,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
	Verification        *verificationJSON `json:"verification,omitempty"`
}

func toSourceJSON(s model.Source) sourceJSON {
	out := sourceJSON{
		ID: s.ID, Kind: s.Kind, Ref: s.Ref, DisplayName: s.DisplayName, Verified: s.VerifiedAt != nil,
		VerifiedAt: utc(s.VerifiedAt), VerifiedBy: s.VerifiedBy, DefaultSecrecyYears: s.DefaultSecrecyYears, CreatedAt: s.CreatedAt.UTC(),
	}
	if s.Kind == service.KindDomain && s.VerifyToken != "" {
		out.Verification = &verificationJSON{Type: "TXT", Name: s.Ref, Value: service.VerifyRecord(s), FileURL: service.VerifyFileURL(s)}
	}
	return out
}

type scanJSON struct {
	ID              uuid.UUID       `json:"id"`
	SourceID        uuid.UUID       `json:"source_id"`
	Status          string          `json:"status"`
	CreatedAt       time.Time       `json:"created_at"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
	Error           string          `json:"error,omitempty"`
	RegistryVersion int             `json:"registry_version"`
	RulesVersion    int             `json:"rules_version"`
	Counts          json.RawMessage `json:"counts"`
}

func toScanJSON(r model.ScanRun) scanJSON {
	counts := r.Counts
	if len(counts) == 0 || string(counts) == "null" {
		counts = json.RawMessage("{}")
	}
	return scanJSON{
		ID: r.ID, SourceID: r.SourceID, Status: string(r.Status), CreatedAt: r.CreatedAt.UTC(), StartedAt: utc(r.StartedAt),
		FinishedAt: utc(r.FinishedAt), Error: r.Error, RegistryVersion: r.RegistryVersion, RulesVersion: r.RulesVersion, Counts: counts,
	}
}

type ownerJSON struct {
	ID    uuid.UUID `json:"id"`
	Name  string    `json:"name"`
	Email string    `json:"email,omitempty"`
}

type assetJSON struct {
	ID           uuid.UUID         `json:"id"`
	Type         string            `json:"type"`
	NaturalKey   string            `json:"natural_key"`
	Name         string            `json:"name"`
	Exposure     string            `json:"exposure"`
	Owner        *ownerJSON        `json:"owner,omitempty"`
	SecrecyYears *int              `json:"secrecy_years,omitempty"`
	Labels       map[string]string `json:"labels"`
	FirstSeen    time.Time         `json:"first_seen"`
	LastSeen     time.Time         `json:"last_seen"`
}

func toAssetJSON(a model.Asset, o *model.Owner) assetJSON {
	out := assetJSON{
		ID: a.ID, Type: string(a.Type), NaturalKey: a.Natural, Name: a.Name, Exposure: string(a.Exposure),
		SecrecyYears: a.SecrecyYears, Labels: a.Labels, FirstSeen: a.FirstSeen.UTC(), LastSeen: a.LastSeen.UTC(),
	}
	if out.Exposure == "" {
		out.Exposure = string(model.ExposureUnknown)
	}
	if out.Labels == nil {
		out.Labels = map[string]string{}
	}
	if o != nil {
		out.Owner = &ownerJSON{ID: o.ID, Name: o.Name, Email: o.Email}
	}
	return out
}

type assetSourceJSON struct {
	SourceID    uuid.UUID `json:"source_id"`
	FirstScanID uuid.UUID `json:"first_scan_id"`
	LastScanID  uuid.UUID `json:"last_scan_id"`
}

type evidenceJSON struct {
	Source     string          `json:"source"`
	ObservedAt time.Time       `json:"observed_at"`
	Excerpt    json.RawMessage `json:"excerpt"`
}

type cryptoUseJSON struct {
	ID         uuid.UUID      `json:"id"`
	Algorithm  string         `json:"algorithm"`
	Purpose    string         `json:"purpose"`
	Status     string         `json:"status"`
	Context    string         `json:"context"`
	Confidence float64        `json:"confidence"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
	Evidence   []evidenceJSON `json:"evidence"`
}

type findingJSON struct {
	ID             uuid.UUID         `json:"id"`
	AssetID        uuid.UUID         `json:"asset_id"`
	RuleID         string            `json:"rule_id"`
	Severity       string            `json:"severity"`
	RiskScore      float64           `json:"risk_score"`
	RiskFactors    model.RiskFactors `json:"risk_factors"`
	Wave           string            `json:"wave"`
	Title          string            `json:"title"`
	Recommendation string            `json:"recommendation"`
	Status         string            `json:"status"`
	CryptoUseIDs   []uuid.UUID       `json:"crypto_use_ids"`
	FirstSeen      time.Time         `json:"first_seen"`
	LastSeen       time.Time         `json:"last_seen"`
	ResolvedAt     *time.Time        `json:"resolved_at,omitempty"`
	AcceptedUntil  *time.Time        `json:"accepted_until,omitempty"`
}

func toFindingJSON(f model.Finding) findingJSON {
	ids := f.CryptoUseIDs
	if ids == nil {
		ids = []uuid.UUID{}
	}
	return findingJSON{
		ID: f.ID, AssetID: f.AssetID, RuleID: f.RuleID, Severity: string(f.Severity), RiskScore: f.RiskScore,
		RiskFactors: f.RiskFactors, Wave: string(f.Wave), Title: f.Title, Recommendation: f.Recommendation,
		Status: string(f.Status), CryptoUseIDs: ids, FirstSeen: f.FirstSeen.UTC(), LastSeen: f.LastSeen.UTC(),
		ResolvedAt: utc(f.ResolvedAt), AcceptedUntil: utc(f.AcceptedUntil),
	}
}

type findingWithAssetJSON struct {
	findingJSON
	Asset assetJSON `json:"asset"`
}

func toFindingWithAssetJSON(i service.FindingItem) findingWithAssetJSON {
	return findingWithAssetJSON{findingJSON: toFindingJSON(i.Finding), Asset: toAssetJSON(i.Asset, i.Owner)}
}

type eventJSON struct {
	Kind        string     `json:"kind"`
	Note        string     `json:"note,omitempty"`
	ActorUserID *uuid.UUID `json:"actor_user_id,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type findingDetailJSON struct {
	findingWithAssetJSON
	Events []eventJSON `json:"events"`
}

type assetDetailJSON struct {
	assetJSON
	Sources    []assetSourceJSON `json:"sources"`
	CryptoUses []cryptoUseJSON   `json:"crypto_uses"`
	Findings   []findingJSON     `json:"findings"`
}

func toAssetDetailJSON(d service.AssetDetail) assetDetailJSON {
	out := assetDetailJSON{
		assetJSON: toAssetJSON(d.Asset, d.Owner),
		Sources:   []assetSourceJSON{}, CryptoUses: []cryptoUseJSON{}, Findings: []findingJSON{},
	}
	for _, s := range d.Sources {
		out.Sources = append(out.Sources, assetSourceJSON{SourceID: s.SourceID, FirstScanID: s.FirstScanRunID, LastScanID: s.LastScanRunID})
	}
	for _, u := range d.Uses {
		use := cryptoUseJSON{
			ID: u.Use.ID, Algorithm: u.Use.Algorithm, Purpose: string(u.Use.Purpose), Status: string(u.Use.Status),
			Context: u.Use.Context, Confidence: u.Use.Confidence, FirstSeen: u.Use.FirstSeen.UTC(), LastSeen: u.Use.LastSeen.UTC(),
			Evidence: []evidenceJSON{},
		}
		for _, e := range u.Evidence {
			excerpt := e.Excerpt
			if len(excerpt) == 0 {
				excerpt = json.RawMessage("null")
			}
			use.Evidence = append(use.Evidence, evidenceJSON{Source: e.Source, ObservedAt: e.ObservedAt.UTC(), Excerpt: excerpt})
		}
		out.CryptoUses = append(out.CryptoUses, use)
	}
	for _, f := range d.Findings {
		out.Findings = append(out.Findings, toFindingJSON(f))
	}
	return out
}

// scoreJSON is the pair of readiness scores of one scope.
type scoreJSON struct {
	Readiness  float64 `json:"readiness"`
	Achievable float64 `json:"readiness_achievable"`
	Assets     int     `json:"assets"`
	Blocked    int     `json:"blocked_findings"`
}

func toScoreJSON(s *service.Score) *scoreJSON {
	if s == nil {
		return nil
	}
	return &scoreJSON{Readiness: s.Readiness, Achievable: s.Achievable, Assets: s.Assets, Blocked: s.Blocked}
}

type sourceScoreJSON struct {
	Source sourceJSON `json:"source"`
	Score  *scoreJSON `json:"score"` // null: the source has no asset with cryptography
}

type surfaceScoreJSON struct {
	Surface string    `json:"surface"`
	Score   scoreJSON `json:"score"`
}

type trendPointJSON struct {
	At         time.Time `json:"at"`
	Readiness  float64   `json:"readiness"`
	Achievable float64   `json:"readiness_achievable"`
}

type summaryJSON struct {
	Score        *scoreJSON             `json:"score"` // null: nothing scored yet
	Assets       int                    `json:"assets"`
	OpenFindings int                    `json:"open_findings"`
	Statuses     map[string]int         `json:"statuses"`
	Sources      []sourceScoreJSON      `json:"sources"`
	Surfaces     []surfaceScoreJSON     `json:"surfaces"`
	Priorities   []findingWithAssetJSON `json:"priorities"`
	QuickWins    []findingWithAssetJSON `json:"quick_wins"`
	Trend        []trendPointJSON       `json:"trend"`
}

func toSummaryJSON(s service.Summary) summaryJSON {
	out := summaryJSON{
		Score: toScoreJSON(s.Score), Assets: s.Assets, OpenFindings: s.OpenFindings, Statuses: map[string]int{},
		Sources: []sourceScoreJSON{}, Surfaces: []surfaceScoreJSON{},
		Priorities: []findingWithAssetJSON{}, QuickWins: []findingWithAssetJSON{}, Trend: []trendPointJSON{},
	}
	for status, n := range s.Statuses {
		out.Statuses[string(status)] = n
	}
	for _, src := range s.Sources {
		out.Sources = append(out.Sources, sourceScoreJSON{Source: toSourceJSON(src.Source), Score: toScoreJSON(src.Score)})
	}
	for _, sf := range s.Surfaces {
		out.Surfaces = append(out.Surfaces, surfaceScoreJSON{Surface: sf.Surface, Score: *toScoreJSON(&sf.Score)})
	}
	for _, f := range s.Priorities {
		out.Priorities = append(out.Priorities, toFindingWithAssetJSON(f))
	}
	for _, f := range s.QuickWins {
		out.QuickWins = append(out.QuickWins, toFindingWithAssetJSON(f))
	}
	for _, p := range s.Trend {
		out.Trend = append(out.Trend, trendPointJSON{At: p.At.UTC(), Readiness: p.Readiness, Achievable: p.Achievable})
	}
	return out
}
