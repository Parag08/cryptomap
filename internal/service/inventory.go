package service

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
)

// InventoryStore is the persistence Inventory needs.
type InventoryStore interface {
	Asset(ctx context.Context, orgID, id uuid.UUID) (model.Asset, error)
	Assets(ctx context.Context, orgID uuid.UUID, t model.AssetType) ([]model.Asset, error)
	AssetSources(ctx context.Context, orgID, assetID uuid.UUID) ([]model.AssetSource, error)
	CryptoUses(ctx context.Context, orgID, assetID uuid.UUID) ([]model.CryptoUse, error)
	Evidence(ctx context.Context, orgID, cryptoUseID uuid.UUID) ([]model.Evidence, error)
	Findings(ctx context.Context, orgID uuid.UUID) ([]model.Finding, error)
	FindingEvents(ctx context.Context, orgID, findingID uuid.UUID) ([]model.FindingEvent, error)
	Owners(ctx context.Context, orgID uuid.UUID) ([]model.Owner, error)
	UpsertOwner(ctx context.Context, orgID uuid.UUID, name, email string) (model.Owner, error)
	SetAssetAttributes(ctx context.Context, orgID, id uuid.UUID, a store.AssetAttributes) (model.Asset, error)
	AcceptFinding(ctx context.Context, orgID, findingID uuid.UUID, a store.Acceptance) (model.Finding, error)
}

// Inventory is the use case behind the Assets and Findings pages and API.
// Lists are filtered, sorted and paged here, over the organization's rows.
type Inventory struct {
	store InventoryStore
	cfg   PageConfig
	now   func() time.Time
}

// PageConfig bounds list pages.
type PageConfig struct {
	DefaultSize int // CRYPTOMAP_API_PAGE_SIZE
	MaxSize     int // CRYPTOMAP_API_MAX_PAGE_SIZE
}

// NewInventory returns the use case.
func NewInventory(st InventoryStore, cfg PageConfig, now func() time.Time) (*Inventory, error) {
	if cfg.DefaultSize < 1 || cfg.MaxSize < cfg.DefaultSize {
		return nil, fmt.Errorf("page sizes: default %d must be at least 1 and at most the maximum %d", cfg.DefaultSize, cfg.MaxSize)
	}
	return &Inventory{store: st, cfg: cfg, now: now}, nil
}

// Page asks for one page of a list. A zero Limit is the default size.
type Page struct {
	Limit  int
	Cursor string // NextCursor of the previous page; empty for the first
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{store.ErrInvalid}, args...)...)
}

// sortKey is what a list is ordered by: the number, then the text, then the id.
type sortKey struct {
	Num  float64 `json:"n,omitempty"`
	Text string  `json:"t,omitempty"`
	ID   string  `json:"id"`
}

func (a sortKey) compare(b sortKey) int {
	return cmp.Or(cmp.Compare(a.Num, b.Num), cmp.Compare(a.Text, b.Text), cmp.Compare(a.ID, b.ID))
}

type cursor struct {
	Sort string  `json:"s"`
	Key  sortKey `json:"k"`
}

// page sorts items and returns the page after the cursor, with the cursor of
// the following page ("" on the last). The cursor names a position in the
// order, not a row, so it stays valid when rows change between pages.
func page[T any](items []T, p Page, cfg PageConfig, sort string, desc bool, key func(T) sortKey) ([]T, string, error) {
	limit := p.Limit
	switch {
	case limit == 0:
		limit = cfg.DefaultSize
	case limit < 0 || limit > cfg.MaxSize:
		return nil, "", invalid("limit must be between 1 and %d", cfg.MaxSize)
	}
	order := func(a, b sortKey) int {
		if desc {
			// The id still breaks ties upwards, so the order is total.
			return cmp.Or(cmp.Compare(b.Num, a.Num), cmp.Compare(b.Text, a.Text), cmp.Compare(a.ID, b.ID))
		}
		return a.compare(b)
	}
	slices.SortFunc(items, func(a, b T) int { return order(key(a), key(b)) })
	if p.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(p.Cursor)
		var c cursor
		if err != nil || json.Unmarshal(raw, &c) != nil || c.Key.ID == "" {
			return nil, "", invalid("cursor is not one this API returned")
		}
		if want := signed(sort, desc); c.Sort != want {
			return nil, "", invalid("cursor belongs to a list sorted by %q, not %q", c.Sort, want)
		}
		after, _ := slices.BinarySearchFunc(items, c.Key, func(item T, k sortKey) int {
			if order(key(item), k) <= 0 {
				return -1
			}
			return 1
		})
		items = items[after:]
	}
	if len(items) <= limit {
		return items, "", nil
	}
	items = items[:limit]
	raw, err := json.Marshal(cursor{Sort: signed(sort, desc), Key: key(items[limit-1])})
	if err != nil {
		return nil, "", fmt.Errorf("encode cursor: %w", err)
	}
	return items, base64.RawURLEncoding.EncodeToString(raw), nil
}

func signed(sort string, desc bool) string {
	if desc {
		return "-" + sort
	}
	return sort
}

// parseSort splits "-risk" into ("risk", true).
func parseSort(s, fallback string) (string, bool) {
	if s == "" {
		s = fallback
	}
	if rest, ok := strings.CutPrefix(s, "-"); ok {
		return rest, true
	}
	return s, false
}

func oneOf[T ~string](what string, v T, allowed ...T) error {
	if v == "" || slices.Contains(allowed, v) {
		return nil
	}
	names := make([]string, len(allowed))
	for i, a := range allowed {
		names[i] = string(a)
	}
	return invalid("%s %q is not one of %s", what, string(v), strings.Join(names, ", "))
}

// Filter values shared by the asset and finding lists. A zero value does not
// filter.
type Filter struct {
	Source   uuid.UUID // reported by this source
	Owner    uuid.UUID // the asset's owner
	Exposure model.Exposure
	Purpose  model.Purpose // of one of the crypto uses
	Q        string        // case-insensitive text search
	Sort     string        // field name, "-" in front for descending
}

func (f Filter) check() error {
	return cmp.Or(
		oneOf("exposure", f.Exposure, model.ExposureInternet, model.ExposureInternal, model.ExposureUnknown),
		oneOf("purpose", f.Purpose, model.PurposeKeyExchange, model.PurposeSignature, model.PurposeEncryption,
			model.PurposeHash, model.PurposeKeyWrap, model.PurposeMAC, model.PurposeUnknown),
	)
}

// scope is the organization's rows a list filters on, loaded once per request.
type scope struct {
	assets     map[uuid.UUID]model.Asset
	owners     map[uuid.UUID]model.Owner
	sources    map[uuid.UUID][]uuid.UUID            // asset -> sources
	purposes   map[uuid.UUID]map[model.Purpose]bool // asset -> purposes of its uses
	usePurpose map[uuid.UUID]model.Purpose          // crypto use -> purpose
}

func (i *Inventory) load(ctx context.Context, orgID uuid.UUID, f Filter) (scope, error) {
	sc := scope{assets: map[uuid.UUID]model.Asset{}, owners: map[uuid.UUID]model.Owner{}}
	assets, err := i.store.Assets(ctx, orgID, "")
	if err != nil {
		return sc, fmt.Errorf("list assets: %w", err)
	}
	for _, a := range assets {
		sc.assets[a.ID] = a
	}
	owners, err := i.store.Owners(ctx, orgID)
	if err != nil {
		return sc, fmt.Errorf("list owners: %w", err)
	}
	for _, o := range owners {
		sc.owners[o.ID] = o
	}
	if f.Source != uuid.Nil {
		links, err := i.store.AssetSources(ctx, orgID, uuid.Nil)
		if err != nil {
			return sc, fmt.Errorf("list asset sources: %w", err)
		}
		sc.sources = map[uuid.UUID][]uuid.UUID{}
		for _, l := range links {
			sc.sources[l.AssetID] = append(sc.sources[l.AssetID], l.SourceID)
		}
	}
	if f.Purpose != "" {
		uses, err := i.store.CryptoUses(ctx, orgID, uuid.Nil)
		if err != nil {
			return sc, fmt.Errorf("list crypto uses: %w", err)
		}
		sc.purposes, sc.usePurpose = map[uuid.UUID]map[model.Purpose]bool{}, map[uuid.UUID]model.Purpose{}
		for _, u := range uses {
			if sc.purposes[u.AssetID] == nil {
				sc.purposes[u.AssetID] = map[model.Purpose]bool{}
			}
			sc.purposes[u.AssetID][u.Purpose] = true
			sc.usePurpose[u.ID] = u.Purpose
		}
	}
	return sc, nil
}

// matchAsset applies the filters that are about the asset.
func (sc scope) matchAsset(a model.Asset, f Filter) bool {
	switch {
	case f.Exposure != "" && a.Exposure != f.Exposure:
		return false
	case f.Owner != uuid.Nil && (a.OwnerID == nil || *a.OwnerID != f.Owner):
		return false
	case f.Source != uuid.Nil && !slices.Contains(sc.sources[a.ID], f.Source):
		return false
	}
	return true
}

func (sc scope) owner(a model.Asset) *model.Owner {
	if a.OwnerID == nil {
		return nil
	}
	if o, ok := sc.owners[*a.OwnerID]; ok {
		return &o
	}
	return nil
}

func contains(q string, fields ...string) bool {
	if q == "" {
		return true
	}
	q = strings.ToLower(q)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

func timeKey(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z") }

// AssetItem is one row of the asset list.
type AssetItem struct {
	Asset model.Asset
	Owner *model.Owner
}

// AssetFilter filters the asset list. Q searches the name and natural key.
// Sort is "name" (the default), "first_seen" or "last_seen".
type AssetFilter struct {
	Filter
	Type model.AssetType
}

// Assets lists assets.
func (i *Inventory) Assets(ctx context.Context, orgID uuid.UUID, f AssetFilter, p Page) ([]AssetItem, string, error) {
	sort, desc := parseSort(f.Sort, "name")
	if err := f.check(); err != nil {
		return nil, "", err
	}
	if f.Type != "" && !f.Type.Valid() {
		return nil, "", invalid("type %q is not an asset type", string(f.Type))
	}
	var key func(AssetItem) sortKey
	switch sort {
	case "name":
		key = func(a AssetItem) sortKey {
			return sortKey{Text: strings.ToLower(cmp.Or(a.Asset.Name, a.Asset.Natural))}
		}
	case "first_seen":
		key = func(a AssetItem) sortKey { return sortKey{Text: timeKey(a.Asset.FirstSeen)} }
	case "last_seen":
		key = func(a AssetItem) sortKey { return sortKey{Text: timeKey(a.Asset.LastSeen)} }
	default:
		return nil, "", invalid("assets cannot be sorted by %q; use name, first_seen or last_seen", sort)
	}
	sc, err := i.load(ctx, orgID, f.Filter)
	if err != nil {
		return nil, "", err
	}
	var items []AssetItem
	for _, a := range sc.assets {
		if (f.Type != "" && a.Type != f.Type) || !sc.matchAsset(a, f.Filter) || !contains(f.Q, a.Name, a.Natural) ||
			(f.Purpose != "" && !sc.purposes[a.ID][f.Purpose]) {
			continue
		}
		items = append(items, AssetItem{Asset: a, Owner: sc.owner(a)})
	}
	return page(items, p, i.cfg, sort, desc, func(a AssetItem) sortKey {
		k := key(a)
		k.ID = a.Asset.ID.String()
		return k
	})
}

// FindingItem is one row of the finding list.
type FindingItem struct {
	Finding model.Finding
	Asset   model.Asset
	Owner   *model.Owner
}

// FindingFilter filters the finding list. Q searches the title, the rule id
// and the asset's name and natural key. Sort is "risk" (the default, highest
// first), "severity", "first_seen" or "last_seen".
type FindingFilter struct {
	Filter
	Status   model.FindingStatus
	Severity model.Severity
	Wave     model.Wave
}

var severityRank = map[model.Severity]float64{
	model.SeverityInfo: 1, model.SeverityLow: 2, model.SeverityMedium: 3, model.SeverityHigh: 4, model.SeverityCritical: 5,
}

// Findings lists findings.
func (i *Inventory) Findings(ctx context.Context, orgID uuid.UUID, f FindingFilter, p Page) ([]FindingItem, string, error) {
	sort, desc := parseSort(f.Sort, "-risk")
	if err := cmp.Or(
		f.check(),
		oneOf("status", f.Status, model.FindingOpen, model.FindingAccepted, model.FindingResolved),
		oneOf("severity", f.Severity, model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo),
		oneOf("wave", f.Wave, model.WaveNow, model.WaveNext, model.WaveBlocked),
	); err != nil {
		return nil, "", err
	}
	var key func(FindingItem) sortKey
	switch sort {
	case "risk":
		key = func(x FindingItem) sortKey { return sortKey{Num: x.Finding.RiskScore} }
	case "severity":
		key = func(x FindingItem) sortKey { return sortKey{Num: severityRank[x.Finding.Severity]} }
	case "first_seen":
		key = func(x FindingItem) sortKey { return sortKey{Text: timeKey(x.Finding.FirstSeen)} }
	case "last_seen":
		key = func(x FindingItem) sortKey { return sortKey{Text: timeKey(x.Finding.LastSeen)} }
	default:
		return nil, "", invalid("findings cannot be sorted by %q; use risk, severity, first_seen or last_seen", sort)
	}
	sc, err := i.load(ctx, orgID, f.Filter)
	if err != nil {
		return nil, "", err
	}
	findings, err := i.store.Findings(ctx, orgID)
	if err != nil {
		return nil, "", fmt.Errorf("list findings: %w", err)
	}
	var items []FindingItem
	for _, x := range findings {
		a, ok := sc.assets[x.AssetID]
		if !ok || (f.Status != "" && x.Status != f.Status) || (f.Severity != "" && x.Severity != f.Severity) ||
			(f.Wave != "" && x.Wave != f.Wave) || !sc.matchAsset(a, f.Filter) ||
			!contains(f.Q, x.Title, x.RuleID, a.Name, a.Natural) {
			continue
		}
		if f.Purpose != "" && !slices.ContainsFunc(x.CryptoUseIDs, func(id uuid.UUID) bool { return sc.usePurpose[id] == f.Purpose }) {
			continue
		}
		items = append(items, FindingItem{Finding: x, Asset: a, Owner: sc.owner(a)})
	}
	return page(items, p, i.cfg, sort, desc, func(x FindingItem) sortKey {
		k := key(x)
		k.ID = x.Finding.ID.String()
		return k
	})
}

// UseDetail is a crypto use with its evidence.
type UseDetail struct {
	Use      model.CryptoUse
	Evidence []model.Evidence
}

// AssetDetail is everything the asset page shows.
type AssetDetail struct {
	Asset    model.Asset
	Owner    *model.Owner
	Sources  []model.AssetSource
	Uses     []UseDetail
	Findings []model.Finding // highest risk first
}

// Asset returns one asset with its crypto uses, evidence and findings.
func (i *Inventory) Asset(ctx context.Context, orgID, id uuid.UUID) (AssetDetail, error) {
	a, err := i.store.Asset(ctx, orgID, id)
	if err != nil {
		return AssetDetail{}, err
	}
	d := AssetDetail{Asset: a}
	if a.OwnerID != nil {
		owners, err := i.store.Owners(ctx, orgID)
		if err != nil {
			return AssetDetail{}, fmt.Errorf("list owners: %w", err)
		}
		for _, o := range owners {
			if o.ID == *a.OwnerID {
				d.Owner = &o
			}
		}
	}
	if d.Sources, err = i.store.AssetSources(ctx, orgID, id); err != nil {
		return AssetDetail{}, err
	}
	uses, err := i.store.CryptoUses(ctx, orgID, id)
	if err != nil {
		return AssetDetail{}, err
	}
	for _, u := range uses {
		ev, err := i.store.Evidence(ctx, orgID, u.ID)
		if err != nil {
			return AssetDetail{}, err
		}
		d.Uses = append(d.Uses, UseDetail{Use: u, Evidence: ev})
	}
	findings, err := i.store.Findings(ctx, orgID)
	if err != nil {
		return AssetDetail{}, fmt.Errorf("list findings: %w", err)
	}
	for _, f := range findings {
		if f.AssetID == id {
			d.Findings = append(d.Findings, f)
		}
	}
	slices.SortStableFunc(d.Findings, func(a, b model.Finding) int { return cmp.Compare(b.RiskScore, a.RiskScore) })
	return d, nil
}

// AssetUpdate changes what a user decides about an asset. A nil field is
// left as it is.
type AssetUpdate struct {
	// Owner is the owner's name: a new name creates the owner, "" removes it.
	Owner *string
	// SecrecyYears is how long the asset's data must stay secret; a negative
	// number is invalid.
	SecrecyYears *int
	// ClearSecrecy goes back to the inherited secrecy lifetime.
	ClearSecrecy bool
}

// UpdateAsset sets an asset's owner and secrecy lifetime. The new secrecy
// lifetime changes risk scores from the asset's next scan.
func (i *Inventory) UpdateAsset(ctx context.Context, orgID, id uuid.UUID, u AssetUpdate) (AssetDetail, error) {
	// Only the fields the caller named are written, in one statement.
	var attrs store.AssetAttributes
	switch {
	case u.ClearSecrecy && u.SecrecyYears != nil:
		return AssetDetail{}, invalid("secrecy years cannot be both set and cleared")
	case u.ClearSecrecy:
		attrs.SetSecrecy = true
	case u.SecrecyYears != nil:
		if *u.SecrecyYears < 0 {
			return AssetDetail{}, invalid("secrecy years cannot be negative")
		}
		attrs.SetSecrecy, attrs.SecrecyYears = true, u.SecrecyYears
	}
	if u.Owner != nil {
		attrs.SetOwner = true
		if name := strings.TrimSpace(*u.Owner); name != "" {
			// Checked first so that an unknown asset does not create an owner.
			if _, err := i.store.Asset(ctx, orgID, id); err != nil {
				return AssetDetail{}, err
			}
			owner, err := i.ownerNamed(ctx, orgID, name)
			if err != nil {
				return AssetDetail{}, err
			}
			attrs.OwnerID = &owner.ID
		}
	}
	if _, err := i.store.SetAssetAttributes(ctx, orgID, id, attrs); err != nil {
		return AssetDetail{}, err
	}
	return i.Asset(ctx, orgID, id)
}

// ownerNamed returns the owner with the name, creating it when it is new.
func (i *Inventory) ownerNamed(ctx context.Context, orgID uuid.UUID, name string) (model.Owner, error) {
	owners, err := i.store.Owners(ctx, orgID)
	if err != nil {
		return model.Owner{}, fmt.Errorf("list owners: %w", err)
	}
	for _, o := range owners {
		if o.Name == name {
			return o, nil
		}
	}
	return i.store.UpsertOwner(ctx, orgID, name, "")
}

// Owners lists the organization's owners, oldest first.
func (i *Inventory) Owners(ctx context.Context, orgID uuid.UUID) ([]model.Owner, error) {
	return i.store.Owners(ctx, orgID)
}

// FindingDetail is a finding with its asset and history.
type FindingDetail struct {
	FindingItem
	Events []model.FindingEvent
}

// AcceptFinding accepts the risk of an open finding until expiresAt, with
// the reason. The finding reopens by itself when the acceptance ends. A
// finding that is not open is store.ErrConflict.
func (i *Inventory) AcceptFinding(ctx context.Context, orgID, findingID, actor uuid.UUID, note string, expiresAt time.Time) (FindingDetail, error) {
	f, err := i.store.AcceptFinding(ctx, orgID, findingID, store.Acceptance{
		Actor: &actor, Note: strings.TrimSpace(note), ExpiresAt: expiresAt, At: i.now(),
	})
	if err != nil {
		return FindingDetail{}, err
	}
	return i.findingDetail(ctx, orgID, f)
}

// Finding returns one finding with its asset and history.
func (i *Inventory) Finding(ctx context.Context, orgID, findingID uuid.UUID) (FindingDetail, error) {
	findings, err := i.store.Findings(ctx, orgID)
	if err != nil {
		return FindingDetail{}, fmt.Errorf("list findings: %w", err)
	}
	for _, f := range findings {
		if f.ID == findingID {
			return i.findingDetail(ctx, orgID, f)
		}
	}
	return FindingDetail{}, fmt.Errorf("%w: finding %s", store.ErrNotFound, findingID)
}

func (i *Inventory) findingDetail(ctx context.Context, orgID uuid.UUID, f model.Finding) (FindingDetail, error) {
	var err error
	d := FindingDetail{FindingItem: FindingItem{Finding: f}}
	if d.Asset, err = i.store.Asset(ctx, orgID, f.AssetID); err != nil {
		return FindingDetail{}, err
	}
	if d.Asset.OwnerID != nil {
		owners, err := i.store.Owners(ctx, orgID)
		if err != nil {
			return FindingDetail{}, fmt.Errorf("list owners: %w", err)
		}
		for _, o := range owners {
			if o.ID == *d.Asset.OwnerID {
				d.Owner = &o
			}
		}
	}
	if d.Events, err = i.store.FindingEvents(ctx, orgID, f.ID); err != nil {
		return FindingDetail{}, err
	}
	return d, nil
}

// RoadmapGroup is the open findings of one rule in one wave.
type RoadmapGroup struct {
	RuleID         string
	Title          string
	Recommendation string
	Severity       model.Severity // the highest among the group
	MaxRisk        float64
	Count          int
}

// Roadmap is the open findings grouped by remediation wave and then by rule,
// highest risk first (DESIGN.md, Roadmap).
type Roadmap struct {
	Now, Next, Blocked []RoadmapGroup
}

// Roadmap groups the organization's open findings into waves.
func (i *Inventory) Roadmap(ctx context.Context, orgID uuid.UUID) (Roadmap, error) {
	findings, err := i.store.Findings(ctx, orgID)
	if err != nil {
		return Roadmap{}, fmt.Errorf("list findings: %w", err)
	}
	type key struct {
		wave model.Wave
		rule string
	}
	groups := map[key]*RoadmapGroup{}
	for _, f := range findings {
		if f.Status != model.FindingOpen {
			continue
		}
		k := key{f.Wave, f.RuleID}
		g := groups[k]
		if g == nil {
			g = &RoadmapGroup{RuleID: f.RuleID, Title: f.Title, Recommendation: f.Recommendation, Severity: f.Severity, MaxRisk: f.RiskScore}
			groups[k] = g
		}
		g.Count++
		if f.RiskScore > g.MaxRisk {
			g.MaxRisk, g.Title, g.Recommendation = f.RiskScore, f.Title, f.Recommendation
		}
		if severityRank[f.Severity] > severityRank[g.Severity] {
			g.Severity = f.Severity
		}
	}
	var out Roadmap
	for k, g := range groups {
		switch k.wave {
		case model.WaveNow:
			out.Now = append(out.Now, *g)
		case model.WaveNext:
			out.Next = append(out.Next, *g)
		default:
			out.Blocked = append(out.Blocked, *g)
		}
	}
	for _, list := range [][]RoadmapGroup{out.Now, out.Next, out.Blocked} {
		slices.SortFunc(list, func(a, b RoadmapGroup) int {
			return cmp.Or(cmp.Compare(b.MaxRisk, a.MaxRisk), cmp.Compare(a.RuleID, b.RuleID))
		})
	}
	return out, nil
}
