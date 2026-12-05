package tunstate

import (
	"errors"
	"testing"
)

func TestSelectEgressRejectsUnsafeRoutes(t *testing.T) {
	safe := defaultRouteCandidate{Family: ipv4Family, Interface: 7, Metric: 10, KnownPhysical: true}
	if got, err := selectEgress([]defaultRouteCandidate{safe}); err != nil || got != safe.Interface {
		t.Fatalf("selectEgress() = (%d, %v), want interface %d", got, err, safe.Interface)
	}

	cases := map[string][]defaultRouteCandidate{
		"external VPN default": {
			safe,
			{Family: ipv4Family, Interface: 8, Metric: 1, KnownPhysical: false},
		},
		"equal-cost ambiguity": {
			safe,
			{Family: ipv4Family, Interface: 8, Metric: 10, KnownPhysical: true},
		},
		"cross-family mismatch": {
			safe,
			{Family: ipv6Family, Interface: 8, Metric: 10, KnownPhysical: true},
		},
		"forwarding": {
			{Family: ipv4Family, Interface: 7, Metric: 10, KnownPhysical: true, Forwarding: true},
		},
		"no default route": nil,
	}
	for name, routes := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := selectEgress(routes); !errors.Is(err, errUnsafeEgress) {
				t.Fatalf("selectEgress() error = %v, want %v", err, errUnsafeEgress)
			}
		})
	}
}

func TestSelectEgressUsesLowestMetricWithoutTies(t *testing.T) {
	got, err := selectEgress([]defaultRouteCandidate{
		{Family: ipv4Family, Interface: 7, Metric: 40, KnownPhysical: true},
		{Family: ipv4Family, Interface: 9, Metric: 40, KnownPhysical: true},
		{Family: ipv4Family, Interface: 8, Metric: 10, KnownPhysical: true},
		{Family: ipv6Family, Interface: 8, Metric: 20, KnownPhysical: true},
	})
	if err != nil || got != 8 {
		t.Fatalf("selectEgress() = (%d, %v), want interface 8", got, err)
	}
}

func TestPlanWeakHostRestoreOnlyRevertsXrayChange(t *testing.T) {
	cases := []struct {
		before, current bool
		want            bool
	}{
		{before: true, current: false, want: true},
		{before: true, current: true, want: false},
		{before: false, current: false, want: false},
		{before: false, current: true, want: false},
	}
	for _, tc := range cases {
		if got := planWeakHostRestore(tc.before, tc.current); got != tc.want {
			t.Errorf("planWeakHostRestore(%t, %t) = %t, want %t", tc.before, tc.current, got, tc.want)
		}
	}
}

func TestValidJournalRejectsUntrustedNamesAndAmbiguousSnapshots(t *testing.T) {
	valid := journal{
		Version:   journalVersion,
		RunDir:    "run-0123456789abcdef0123456789abcdef",
		Adapter:   "ZXray-abcdef0123456789abcdef0123456789",
		Interface: "Ethernet",
		EgressGUID: guidValue{
			Data1: 1,
		},
		Families: []familySnapshot{{Family: ipv4Family, WeakHostSend: true}},
	}
	if err := validJournal(valid); err != nil {
		t.Fatalf("validJournal() rejected valid journal: %v", err)
	}

	cases := map[string]func(*journal){
		"path traversal":          func(j *journal) { j.RunDir = "../run-0123456789abcdef0123456789abcdef" },
		"non-random adapter name": func(j *journal) { j.Adapter = "ZXray-current" },
		"noncanonical suffix":      func(j *journal) { j.Adapter = "ZXray-ABCDEF0123456789abcdef0123456789" },
		"duplicate family": func(j *journal) {
			j.Families = append(j.Families, familySnapshot{Family: ipv4Family})
		},
		"unsupported family": func(j *journal) {
			j.Families = []familySnapshot{{Family: 99}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			j := valid
			j.Families = append([]familySnapshot(nil), valid.Families...)
			mutate(&j)
			if err := validJournal(j); err == nil {
				t.Fatal("validJournal() accepted invalid journal")
			}
		})
	}
}
