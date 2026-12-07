// Package readiness computes the organization's readiness scores
// (docs/RISK_MODEL.md §5).
package readiness

import (
	"math"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
)

// Compute returns the two readiness scores over every asset that uses
// cryptography or has a PQ finding. findings are the open and accepted PQ and hygiene findings;
// only PQ findings count. weight is an asset's weight by exposure. It returns
// nil when no asset uses cryptography: such an estate has no score.
//
//	readiness = 100 × (1 − Σ(risk_i × w_i) / Σ(100 × w_i))
//
// where risk_i is the asset's highest PQ finding. readiness_achievable counts
// only findings in the Now and Next waves, the ones the customer can fix.
func Compute(assets []inventory.Asset, uses []inventory.Use, findings []inventory.Finding, weight func(model.Exposure) float64) *inventory.Readiness {
	hasCrypto := map[inventory.Ref]bool{}
	for _, u := range uses {
		hasCrypto[u.Asset] = true
	}
	worst, worstFixable := map[inventory.Ref]float64{}, map[inventory.Ref]float64{}
	out := &inventory.Readiness{}
	for _, f := range findings {
		if f.Kind != inventory.KindPQ {
			continue
		}
		worst[f.Asset] = max(worst[f.Asset], f.RiskScore)
		if f.Wave == model.WaveBlocked {
			out.Blocked++
		} else {
			worstFixable[f.Asset] = max(worstFixable[f.Asset], f.RiskScore)
		}
	}
	var total, risk, riskFixable float64
	for _, a := range assets {
		// A dependency has no crypto use of its own, but one with a PQ
		// finding is part of the work to do.
		if _, found := worst[a.Ref]; !hasCrypto[a.Ref] && !found {
			continue
		}
		w := weight(a.Exposure)
		out.Assets++
		total += 100 * w
		risk += worst[a.Ref] * w
		riskFixable += worstFixable[a.Ref] * w
	}
	if out.Assets == 0 {
		return nil
	}
	if total == 0 { // every asset has weight zero: nothing counts against the score
		out.Readiness, out.Achievable = 100, 100
		return out
	}
	round := func(v float64) float64 { return math.Round(v*10) / 10 }
	out.Readiness, out.Achievable = round(100*(1-risk/total)), round(100*(1-riskFixable/total))
	return out
}
