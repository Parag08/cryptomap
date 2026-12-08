// Package correlate merges what the normalizers produced into one graph: one
// asset per natural key, one crypto use per (asset, algorithm, purpose,
// context), one link per relation (docs/ARCHITECTURE.md §5.4).
package correlate

import (
	"maps"
	"slices"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// Merge combines batches. agree gives the confidence of a use reported by
// several sources from the confidence each one had.
func Merge(batches []inventory.Batch, agree func(confidences ...float64) float64) inventory.Inventory {
	assets := map[inventory.Ref]*inventory.Asset{}
	uses := map[inventory.UseKey]*inventory.Use{}
	links := map[inventory.Link]struct{}{}

	for _, b := range batches {
		for _, a := range b.Assets {
			if old, ok := assets[a.Ref]; ok {
				mergeAsset(old, a)
				continue
			}
			a.Labels = maps.Clone(a.Labels)
			assets[a.Ref] = &a
		}
		for _, u := range b.Uses {
			if old, ok := uses[u.UseKey]; ok {
				old.Evidence = append(old.Evidence, u.Evidence...)
				old.Confidence = max(old.Confidence, u.Confidence)
				continue
			}
			u.Evidence = slices.Clone(u.Evidence)
			uses[u.UseKey] = &u
		}
		for _, l := range b.Links {
			links[l] = struct{}{}
		}
	}

	var inv inventory.Inventory
	for l := range links {
		// A link to something that was never observed (an issuer the server
		// did not send) has nothing to point at.
		if assets[l.From] != nil && assets[l.To] != nil {
			inv.Links = append(inv.Links, l)
		}
	}
	slices.SortFunc(inv.Links, inventory.Link.Compare)
	spreadExposure(assets, inv.Links)

	for _, a := range assets {
		inv.Assets = append(inv.Assets, *a)
	}
	for _, u := range uses {
		u.Evidence = latestPerSource(u.Evidence)
		if len(u.Evidence) > 1 {
			// Each source reported the same confidence scale; agreement
			// between independent sources raises it.
			each := make([]float64, len(u.Evidence))
			for i := range each {
				each[i] = u.Confidence
			}
			u.Confidence = agree(each...)
		}
		inv.Uses = append(inv.Uses, *u)
	}
	inv.Sort()
	return inv
}

// mergeAsset folds a second report of an asset into the first.
func mergeAsset(old *inventory.Asset, a inventory.Asset) {
	if old.Name == "" {
		old.Name = a.Name
	}
	old.Exposure = wider(old.Exposure, a.Exposure)
	if old.SecrecyYears == nil {
		old.SecrecyYears = a.SecrecyYears
	}
	for k, v := range a.Labels {
		if old.Labels == nil {
			old.Labels = map[string]string{}
		}
		// A certificate that is the leaf anywhere is a leaf: leaf rules
		// (self-signed, expiry) must see it.
		if k == inventory.LabelCertPosition && old.Labels[k] == payload.PositionLeaf {
			continue
		}
		if _, set := old.Labels[k]; !set || v != "" {
			old.Labels[k] = v
		}
	}
}

// wider returns the more exposed of two exposures: internet, then internal,
// then unknown.
func wider(a, b model.Exposure) model.Exposure {
	rank := func(e model.Exposure) int {
		switch e {
		case model.ExposureInternet:
			return 2
		case model.ExposureInternal:
			return 1
		}
		return 0
	}
	if rank(b) > rank(a) {
		return b
	}
	if a == "" {
		return model.ExposureUnknown
	}
	return a
}

// spreadExposure gives a certificate the exposure of the endpoint that
// presents it, and passes it on to the certificate's issuers and key.
func spreadExposure(assets map[inventory.Ref]*inventory.Asset, links []inventory.Link) {
	for changed := true; changed; {
		changed = false
		for _, l := range links {
			switch l.Relation {
			case model.RelationPresents, model.RelationIssuedBy, model.RelationUsesKey:
			default:
				continue
			}
			from, to := assets[l.From], assets[l.To]
			if w := wider(to.Exposure, from.Exposure); w != to.Exposure {
				to.Exposure, changed = w, true
			}
		}
	}
}

// latestPerSource keeps one piece of evidence per source, the newest, ordered
// by source.
func latestPerSource(all []inventory.Evidence) []inventory.Evidence {
	latest := map[string]inventory.Evidence{}
	for _, e := range all {
		if old, ok := latest[e.Source]; !ok || e.ObservedAt.After(old.ObservedAt) {
			latest[e.Source] = e
		}
	}
	out := make([]inventory.Evidence, 0, len(latest))
	for _, source := range slices.Sorted(maps.Keys(latest)) {
		out = append(out, latest[source])
	}
	return out
}
