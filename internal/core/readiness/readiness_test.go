package readiness

import (
	"testing"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
)

func weight(e model.Exposure) float64 {
	return map[model.Exposure]float64{model.ExposureInternet: 1, model.ExposureUnknown: 0.6, model.ExposureInternal: 0.4}[e]
}

func TestCompute(t *testing.T) {
	ref := func(n string) inventory.Ref { return inventory.Ref{Type: model.AssetEndpoint, Natural: n} }
	asset := func(n string, e model.Exposure) inventory.Asset { return inventory.Asset{Ref: ref(n), Exposure: e} }
	use := func(n string) inventory.Use { return inventory.Use{UseKey: inventory.UseKey{Asset: ref(n)}} }
	pq := func(n string, score float64, wave model.Wave) inventory.Finding {
		return inventory.Finding{Asset: ref(n), Kind: inventory.KindPQ, RiskScore: score, Wave: wave}
	}
	for name, tc := range map[string]struct {
		assets   []inventory.Asset
		uses     []inventory.Use
		findings []inventory.Finding
		want     *inventory.Readiness
	}{
		"no assets": {nil, nil, nil, nil},
		"assets without crypto have no score": {
			[]inventory.Asset{asset("a", model.ExposureInternet)}, nil, nil, nil,
		},
		"no findings": {
			[]inventory.Asset{asset("a", model.ExposureInternet)},
			[]inventory.Use{use("a")},
			nil,
			&inventory.Readiness{Readiness: 100, Achievable: 100, Assets: 1},
		},
		"only blocked findings": {
			[]inventory.Asset{asset("a", model.ExposureInternet)},
			[]inventory.Use{use("a")},
			[]inventory.Finding{pq("a", 30, model.WaveBlocked)},
			&inventory.Readiness{Readiness: 70, Achievable: 100, Assets: 1, Blocked: 1},
		},
		"the worst finding of an asset counts, weighted by exposure": {
			[]inventory.Asset{asset("a", model.ExposureInternet), asset("b", model.ExposureInternal), asset("c", model.ExposureUnknown), asset("no crypto", model.ExposureInternet)},
			[]inventory.Use{use("a"), use("a"), use("b"), use("c")},
			[]inventory.Finding{
				pq("a", 65, model.WaveNow), pq("a", 20, model.WaveNext), pq("a", 80, model.WaveBlocked), pq("b", 50, model.WaveNext),
				{Asset: ref("c"), Kind: inventory.KindHygiene, RiskScore: 85, Wave: model.WaveNow},
			},
			// 100 × (1 − (80×1 + 50×0.4) / 200) and 100 × (1 − (65×1 + 50×0.4) / 200).
			&inventory.Readiness{Readiness: 50, Achievable: 57.5, Assets: 3, Blocked: 1},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := Compute(tc.assets, tc.uses, tc.findings, weight)
			if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
	t.Run("all weights zero", func(t *testing.T) {
		got := Compute([]inventory.Asset{asset("a", model.ExposureInternet)}, []inventory.Use{use("a")},
			[]inventory.Finding{pq("a", 65, model.WaveNow)}, func(model.Exposure) float64 { return 0 })
		if got == nil || got.Readiness != 100 || got.Achievable != 100 {
			t.Errorf("got %+v", got)
		}
	})
}
