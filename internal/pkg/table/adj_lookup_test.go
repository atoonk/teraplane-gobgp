package table

import (
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// selectAll is Select as it was before lookups were narrowed: every path of
// the family in one table, then the lookups applied by Table.Select.
func selectAll(adj *AdjRib, family bgp.RouteFamily, option ...TableSelectOption) (*Table, error) {
	built := NewTable(adj.logger, family)
	adj.walk([]bgp.RouteFamily{family}, func(sl slot, p *Path) {
		if sl.m != nil {
			d := built.getOrCreateDest(p.GetNlri(), 0)
			d.knownPathList = append(d.knownPathList, p)
		}
	})
	option = append(option, TableSelectOption{adj: true})
	return built.Select(option...)
}

func listing(t *Table) []string {
	var out []string
	for _, d := range t.GetDestinations() {
		for _, p := range d.knownPathList {
			out = append(out, fmt.Sprintf("%s#%d", p.GetNlri().String(), p.GetNlri().PathIdentifier()))
		}
	}
	sort.Strings(out)
	return out
}

// TestAdjSelectLookupMatchesFullBuild: a lookup answered from the paths that
// can match it gives what it gave when the whole family was built first.
func TestAdjSelectLookupMatchesFullBuild(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	// v4plain has no path identifiers (lookups read covering keys directly);
	// v4 adds two add-path paths (lookups scan).
	v4 := NewAdjRib(logger, []bgp.RouteFamily{bgp.RF_IPv4_UC})
	v4plain := NewAdjRib(logger, []bgp.RouteFamily{bgp.RF_IPv4_UC})
	for _, s := range []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.3/32", "192.0.2.0/24", "198.51.100.0/24"} {
		for _, a := range []*AdjRib{v4, v4plain} {
			n, _ := bgp.NewPrefixFromRouteFamily(bgp.AFI_IP, bgp.SAFI_UNICAST, s)
			a.Update([]*Path{NewPath(pi, n, false, attrs, time.Unix(1, 0), false)})
		}
	}
	for id := uint32(1); id <= 2; id++ { // add-path: two paths for one prefix
		n := bgp.NewIPAddrPrefix(24, "203.0.113.0")
		n.SetPathIdentifier(id)
		v4.Update([]*Path{NewPath(pi, n, false, attrs, time.Unix(1, 0), false)})
	}
	v6 := NewAdjRib(logger, []bgp.RouteFamily{bgp.RF_IPv6_UC})
	for _, s := range []string{"2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::1/128", "2001:db8:ffff::/48"} {
		n, _ := bgp.NewPrefixFromRouteFamily(bgp.AFI_IP6, bgp.SAFI_UNICAST, s)
		v6.Update([]*Path{NewPath(pi, n, false, attrs, time.Unix(1, 0), false)})
	}
	cases := []struct {
		adj *AdjRib
		rf  bgp.RouteFamily
		l   LookupPrefix
	}{
		{v4, bgp.RF_IPv4_UC, LookupPrefix{Prefix: "10.1.2.0/24"}},
		{v4, bgp.RF_IPv4_UC, LookupPrefix{Prefix: "10.9.0.0/16"}},
		{v4, bgp.RF_IPv4_UC, LookupPrefix{Prefix: "10.1.2.7"}},   // host: longest match
		{v4, bgp.RF_IPv4_UC, LookupPrefix{Prefix: "10.1.2.3"}},   // host: exact /32
		{v4, bgp.RF_IPv4_UC, LookupPrefix{Prefix: "172.16.0.1"}}, // host: none
		{v4, bgp.RF_IPv4_UC, LookupPrefix{Prefix: "203.0.113.0/24"}},
		{v4, bgp.RF_IPv4_UC, LookupPrefix{Prefix: "10.0.0.0/8", LookupOption: LOOKUP_LONGER}},
		{v4, bgp.RF_IPv4_UC, LookupPrefix{Prefix: "10.1.2.0/24", LookupOption: LOOKUP_SHORTER}},
		{v6, bgp.RF_IPv6_UC, LookupPrefix{Prefix: "2001:db8:1::/48"}},
		{v6, bgp.RF_IPv6_UC, LookupPrefix{Prefix: "2001:db8:1::5"}},
		{v6, bgp.RF_IPv6_UC, LookupPrefix{Prefix: "2001:db8::/32", LookupOption: LOOKUP_LONGER}},
		{v6, bgp.RF_IPv6_UC, LookupPrefix{Prefix: "2001:db8:1::/64", LookupOption: LOOKUP_SHORTER}},
	}
	for _, c := range cases[:8] {
		if c.adj == v4 {
			cases = append(cases, struct {
				adj *AdjRib
				rf  bgp.RouteFamily
				l   LookupPrefix
			}{v4plain, c.rf, c.l})
		}
	}
	for _, c := range cases {
		l := c.l
		got, err1 := c.adj.Select(c.rf, false, TableSelectOption{LookupPrefixes: []*LookupPrefix{&l}})
		want, err2 := selectAll(c.adj, c.rf, TableSelectOption{LookupPrefixes: []*LookupPrefix{&l}})
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("%v: errors differ: %v vs %v", l, err1, err2)
		}
		if err1 != nil {
			continue
		}
		g, w := listing(got), listing(want)
		if fmt.Sprint(g) != fmt.Sprint(w) {
			t.Errorf("%+v: got %v, want %v", l, g, w)
		}
	}
	// Several lookups in one query, sharing covering prefixes: each path
	// is listed once.
	for _, a := range []*AdjRib{v4, v4plain} {
		batch := []*LookupPrefix{{Prefix: "10.1.2.7"}, {Prefix: "10.1.2.9"}, {Prefix: "10.1.2.0/24"},
			{Prefix: "10.1.2.3/32", LookupOption: LOOKUP_SHORTER}, {Prefix: "192.0.2.1"}}
		got, err1 := a.Select(bgp.RF_IPv4_UC, false, TableSelectOption{LookupPrefixes: batch})
		want, err2 := selectAll(a, bgp.RF_IPv4_UC, TableSelectOption{LookupPrefixes: batch})
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		if g, w := listing(got), listing(want); fmt.Sprint(g) != fmt.Sprint(w) {
			t.Errorf("batched lookups: got %v, want %v", g, w)
		}
	}
	// No lookup: the whole family, as before.
	got, _ := v4.Select(bgp.RF_IPv4_UC, false)
	want, _ := selectAll(v4, bgp.RF_IPv4_UC)
	if fmt.Sprint(listing(got)) != fmt.Sprint(listing(want)) {
		t.Errorf("full select differs")
	}
}

// TestAdjSelectExactLookupIsSmall: looking up one prefix of a large
// Adj-RIB-In must not build the whole family (it allocated about 1 KB per
// path, 260 MB for 250k).
func TestAdjSelectExactLookupIsSmall(t *testing.T) {
	rf := bgp.RF_IPv4_UC
	adj := NewAdjRib(logger, []bgp.RouteFamily{rf})
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	const n = 50000
	for i := 0; i < n; i++ {
		p := bgp.NewIPAddrPrefix(32, fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255))
		adj.Update([]*Path{NewPath(pi, p, false, attrs, time.Unix(1, 0), false)})
	}
	lookup := []*LookupPrefix{{Prefix: "10.0.0.1/32"}}
	allocs := testing.AllocsPerRun(3, func() {
		tbl, err := adj.Select(rf, false, TableSelectOption{LookupPrefixes: lookup})
		if err != nil || len(tbl.GetDestinations()) != 1 {
			t.Fatal(err)
		}
	})
	if allocs > 1000 {
		t.Fatalf("one exact lookup over %d paths made %.0f allocations", n, allocs)
	}
}

// TestAdjWalkKeepsAddPathArrivalOrder: one prefix's add-path paths are walked
// in the order they arrived, a replacement keeps its place and a withdrawn
// then re-sent path goes last, as the per-destination list kept them.
func TestAdjWalkKeepsAddPathArrivalOrder(t *testing.T) {
	rf := bgp.RF_IPv4_UC
	adj := NewAdjRib(logger, []bgp.RouteFamily{rf})
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	path := func(id uint32, withdraw bool) *Path {
		n := bgp.NewIPAddrPrefix(24, "203.0.113.0")
		n.SetPathIdentifier(id)
		return NewPath(pi, n, withdraw, attrs, time.Unix(1, 0), false)
	}
	order := func() []uint32 {
		var ids []uint32
		for _, p := range adj.PathList([]bgp.RouteFamily{rf}, false) {
			ids = append(ids, p.GetNlri().PathIdentifier())
		}
		return ids
	}
	for _, id := range []uint32{7, 3, 9, 1, 5} {
		adj.Update([]*Path{path(id, false)})
	}
	for i := 0; i < 50; i++ { // map order would show within a few walks
		if got := fmt.Sprint(order()); got != "[7 3 9 1 5]" {
			t.Fatalf("walk order %s, want arrival order [7 3 9 1 5]", got)
		}
	}
	adj.Update([]*Path{path(3, false)}) // replaced: keeps its place
	adj.Update([]*Path{path(9, true)})  // withdrawn
	adj.Update([]*Path{path(9, false)}) // and sent again: last
	if got := fmt.Sprint(order()); got != "[7 3 1 5 9]" {
		t.Fatalf("after replace and re-send: %s, want [7 3 1 5 9]", got)
	}
}

// A family whose paths are all withdrawn starts over: a fresh map (the old
// one keeps its size) and no arrival order left to keep. Drop takes every
// path, add-path ones included.
func TestAdjEmptiedFamilyStartsOver(t *testing.T) {
	rf := bgp.RF_IPv4_UC
	adj := NewAdjRib(logger, []bgp.RouteFamily{rf})
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	path := func(id uint32, withdraw bool) *Path {
		n := bgp.NewIPAddrPrefix(24, "203.0.113.0")
		n.SetPathIdentifier(id)
		return NewPath(pi, n, withdraw, attrs, time.Unix(1, 0), false)
	}
	adj.Update([]*Path{path(1, false), path(2, false)})
	before := adj.flat[rf]
	adj.Update([]*Path{path(1, true), path(2, true)})
	if adj.seq[rf] != nil {
		t.Error("an emptied family kept its arrival order")
	}
	if fmt.Sprintf("%p", adj.flat[rf]) == fmt.Sprintf("%p", before) {
		t.Error("an emptied family kept its map")
	}
	if adj.Count([]bgp.RouteFamily{rf}) != 0 {
		t.Errorf("count %d after withdrawing everything", adj.Count([]bgp.RouteFamily{rf}))
	}
	adj.Update([]*Path{path(3, false), path(4, false)})
	if got := len(adj.Drop([]bgp.RouteFamily{rf})); got != 2 {
		t.Errorf("Drop returned %d paths, want 2", got)
	}
	if adj.Count([]bgp.RouteFamily{rf}) != 0 || adj.seq[rf] != nil {
		t.Error("Drop left paths or order behind")
	}
}
