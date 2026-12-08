// Package correlate merges what the normalizers produced into one graph: one
// asset per natural key, one crypto use per (asset, algorithm, purpose,
// context), one link per relation (docs/ARCHITECTURE.md §5.4).
package correlate

import (
	"maps"
	"net"
	"slices"
	"strings"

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
	aliases := map[inventory.Ref]inventory.Ref{}
	var resolutions []inventory.Resolution

	for _, b := range batches {
		for _, a := range b.Aliases {
			aliases[a.From] = a.To
		}
		resolutions = append(resolutions, b.Resolutions...)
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
				for _, rule := range u.FindingRules {
					if !slices.Contains(old.FindingRules, rule) {
						old.FindingRules = append(old.FindingRules, rule)
					}
				}
				continue
			}
			u.Evidence = slices.Clone(u.Evidence)
			u.FindingRules = slices.Clone(u.FindingRules)
			uses[u.UseKey] = &u
		}
		for _, l := range b.Links {
			links[l] = struct{}{}
		}
	}

	for _, l := range fronts(assets, resolutions) {
		links[l] = struct{}{}
	}
	var inv inventory.Inventory
	kept := map[inventory.Link]bool{}
	for l := range links {
		// A resource names its certificate by ARN; the asset is keyed by hash.
		if to, ok := aliases[l.From]; ok {
			l.From = to
		}
		if to, ok := aliases[l.To]; ok {
			l.To = to
		}
		// A link to something that was never observed (an issuer the server
		// did not send) has nothing to point at.
		if assets[l.From] != nil && assets[l.To] != nil && !kept[l] {
			kept[l] = true
			inv.Links = append(inv.Links, l)
		}
	}
	slices.SortFunc(inv.Links, inventory.Link.Compare)
	inheritOwner(assets, inv.Links)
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
		if previous, set := old.Labels[k]; set {
			if merged, ok := inventory.MergeLabel(k, previous, v); ok {
				old.Labels[k] = merged
				continue
			}
		}
		if _, set := old.Labels[k]; !set || v != "" {
			old.Labels[k] = v
		}
	}
}

// fronts links each scanned endpoint to the load balancer or distribution
// its name is a CNAME for (ARCHITECTURE §5.4 rule 3): the resource's DNS name
// is in the CNAME chain of the endpoint's host, and the port is the
// listener's when the resource has one.
func fronts(assets map[inventory.Ref]*inventory.Asset, resolutions []inventory.Resolution) []inventory.Link {
	if len(resolutions) == 0 {
		return nil
	}
	byName := map[string][]*inventory.Asset{} // cloud resources by DNS name
	for _, a := range assets {
		if name := a.Labels[inventory.LabelDNSName]; a.Type == model.AssetCloudResource && name != "" {
			byName[name] = append(byName[name], a)
		}
	}
	behind := map[string][]*inventory.Asset{} // scanned host -> the resources in its CNAME chain
	for _, r := range resolutions {
		for _, cname := range r.CNAMEs {
			behind[r.Name] = append(behind[r.Name], byName[cname]...)
		}
	}
	var out []inventory.Link
	for _, a := range assets {
		if a.Type != model.AssetEndpoint {
			continue
		}
		host, port, err := net.SplitHostPort(a.Natural)
		if err != nil {
			continue
		}
		for _, resource := range behind[strings.ToLower(host)] {
			if listener := resource.Labels[inventory.LabelListenerPort]; listener == "" || listener == port {
				out = append(out, inventory.Link{From: a.Ref, To: resource.Ref, Relation: model.RelationFrontedBy})
			}
		}
	}
	return out
}

// inheritOwner gives an endpoint without an owner tag the tag of the
// resource that fronts it. links are sorted, so with several the first wins.
func inheritOwner(assets map[inventory.Ref]*inventory.Asset, links []inventory.Link) {
	for _, l := range links {
		if l.Relation != model.RelationFrontedBy {
			continue
		}
		from, to := assets[l.From], assets[l.To]
		if owner := to.Labels[inventory.LabelOwnerTag]; owner != "" && from.Labels[inventory.LabelOwnerTag] == "" {
			if from.Labels == nil {
				from.Labels = map[string]string{}
			}
			from.Labels[inventory.LabelOwnerTag] = owner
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
// presents it or the cloud resource that terminates TLS with it, and passes
// it on to the certificate's issuers and key. A load balancer that fronts an
// endpoint the external scanner reached is as exposed as the endpoint
// (ARCHITECTURE §5.4 rule 4).
func spreadExposure(assets map[inventory.Ref]*inventory.Asset, links []inventory.Link) {
	for changed := true; changed; {
		changed = false
		for _, l := range links {
			switch l.Relation {
			case model.RelationPresents, model.RelationIssuedBy, model.RelationUsesKey, model.RelationTerminatesWith, model.RelationFrontedBy:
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
