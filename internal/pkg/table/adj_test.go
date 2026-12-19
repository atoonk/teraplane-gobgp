// Copyright (C) 2018 Nippon Telegraph and Telephone Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package table

import (
	"fmt"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"

	"github.com/stretchr/testify/assert"
)

// adjDests is the number of destinations a listing of the family shows.
func adjDests(t *testing.T, adj *AdjRib, family bgp.RouteFamily) int {
	tbl, err := adj.Select(family, false)
	assert.NoError(t, err)
	return len(tbl.destinations)
}

func TestAddPath(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	nlri1 := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	nlri1.SetPathIdentifier(1)
	p1 := NewPath(pi, nlri1, false, attrs, time.Now(), false)
	nlri2 := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	nlri2.SetPathIdentifier(2)
	p2 := NewPath(pi, nlri2, false, attrs, time.Now(), false)
	family := p1.GetRouteFamily()
	families := []bgp.RouteFamily{family}

	adj := NewAdjRib(logger, families)
	adj.Update([]*Path{p1, p2})
	assert.Equal(t, adjDests(t, adj, family), 1)
	assert.Equal(t, adj.Count([]bgp.RouteFamily{family}), 2)

	p3 := NewPath(pi, nlri2, false, attrs, time.Now(), false)
	adj.Update([]*Path{p3})

	var found *Path
	for _, p := range adj.PathList(families, false) {
		if p.GetNlri().PathIdentifier() == nlri2.PathIdentifier() {
			found = p
			break
		}
	}
	assert.Equal(t, found, p3)
	adj.Update([]*Path{p3.Clone(true)})
	assert.Equal(t, adj.Count([]bgp.RouteFamily{family}), 1)
	adj.Update([]*Path{p1.Clone(true)})
	assert.Equal(t, 0, adjDests(t, adj, family))
}

func TestAddPathAdjOut(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	nlri1 := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	nlri1.SetPathIdentifier(1)
	nlri1.SetPathLocalIdentifier(1)
	p1 := NewPath(pi, nlri1, false, attrs, time.Now(), false)
	nlri2 := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	nlri2.SetPathIdentifier(1)
	nlri2.SetPathLocalIdentifier(2)
	p2 := NewPath(pi, nlri2, false, attrs, time.Now(), false)
	nlri3 := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	nlri3.SetPathIdentifier(2)
	nlri3.SetPathLocalIdentifier(3)
	p3 := NewPath(pi, nlri3, false, attrs, time.Now(), false)
	nlri4 := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	nlri4.SetPathIdentifier(3)
	nlri4.SetPathLocalIdentifier(4)
	p4 := NewPath(pi, nlri4, false, attrs, time.Now(), false)
	family := p1.GetRouteFamily()
	families := []bgp.RouteFamily{family}

	adj := NewAdjRib(logger, families)
	adj.UpdateAdjRibOut([]*Path{p1, p2, p3, p4})
	assert.Equal(t, len(adj.table[family].destinations), 1)
	assert.Equal(t, adj.Count([]bgp.RouteFamily{family}), 4)
}

func TestStale(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	nlri1 := bgp.NewIPAddrPrefix(24, "20.20.10.0")
	p1 := NewPath(pi, nlri1, false, attrs, time.Now(), false)
	nlri2 := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	p2 := NewPath(pi, nlri2, false, attrs, time.Now(), false)
	p2.SetRejected(true)

	family := p1.GetRouteFamily()
	families := []bgp.RouteFamily{family}

	adj := NewAdjRib(logger, families)
	adj.Update([]*Path{p1, p2})
	assert.Equal(t, adj.Count([]bgp.RouteFamily{family}), 2)
	assert.Equal(t, adj.Accepted([]bgp.RouteFamily{family}), 1)

	stalePathList := adj.StaleAll(families)
	// As looped path should not be returned
	assert.Equal(t, 1, len(stalePathList))

	for _, p := range adj.PathList([]bgp.RouteFamily{family}, false) {
		assert.True(t, p.IsStale())
	}

	nlri3 := bgp.NewIPAddrPrefix(24, "20.20.30.0")
	p3 := NewPath(pi, nlri3, false, attrs, time.Now(), false)
	adj.Update([]*Path{p1, p3})

	droppedPathList := adj.DropStale(families)
	assert.Equal(t, 2, len(droppedPathList))
	assert.Equal(t, adj.Count([]bgp.RouteFamily{family}), 1)
	assert.Equal(t, 1, adjDests(t, adj, family))
}

func TestLLGRStale(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	nlri1 := bgp.NewIPAddrPrefix(24, "20.20.10.0")
	p1 := NewPath(pi, nlri1, false, attrs, time.Now(), false)

	nlri2 := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	p2 := NewPath(pi, nlri2, false, attrs, time.Now(), false)
	p2.SetRejected(true) // Not accepted

	nlri3 := bgp.NewIPAddrPrefix(24, "20.20.30.0")
	p3 := NewPath(pi, nlri3, false, attrs, time.Now(), false)
	p3.SetRejected(true)
	// Not accepted and then dropped on MarkLLGRStaleOrDrop
	p3.SetCommunities([]uint32{uint32(bgp.COMMUNITY_NO_LLGR)}, false)

	nlri4 := bgp.NewIPAddrPrefix(24, "20.20.40.0")
	p4 := NewPath(pi, nlri4, false, attrs, time.Now(), false)
	// dropped on MarkLLGRStaleOrDrop
	p4.SetCommunities([]uint32{uint32(bgp.COMMUNITY_NO_LLGR)}, false)

	family := p1.GetRouteFamily()
	families := []bgp.RouteFamily{family}

	adj := NewAdjRib(logger, families)
	adj.Update([]*Path{p1, p2, p3, p4})
	assert.Equal(t, adj.Count([]bgp.RouteFamily{family}), 4)
	assert.Equal(t, adj.Accepted([]bgp.RouteFamily{family}), 2)

	pathList := adj.MarkLLGRStaleOrDrop(families)
	assert.Equal(t, 3, len(pathList)) // Does not return aslooped path that is retained in adjrib
	assert.Equal(t, adj.Count([]bgp.RouteFamily{family}), 2)
	assert.Equal(t, adj.Accepted([]bgp.RouteFamily{family}), 1)
	assert.Equal(t, 2, adjDests(t, adj, family))
}

// walkCount is what Count used to compute: every path of every destination.
func walkCount(adj *AdjRib, families []bgp.RouteFamily) int {
	n := 0
	adj.walk(families, func(_ slot, _ *Path) { n++ })
	return n
}

// TestCountIsRunningTotal drives every writer of an AdjRib and checks after
// each step that Count, now a running total, equals a walk of the table.
func TestCountIsRunningTotal(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	mk := func(i int, id uint32, rejected bool) *Path {
		nlri := bgp.NewIPAddrPrefix(24, fmt.Sprintf("20.%d.%d.0", i/256, i%256))
		nlri.SetPathIdentifier(id)
		p := NewPath(pi, nlri, false, attrs, time.Now(), false)
		p.SetRejected(rejected)
		return p
	}
	v6 := bgp.NewIPv6AddrPrefix(64, "2001:db8::")
	p6 := NewPath(pi, v6, false, attrs, time.Now(), false)

	families := []bgp.RouteFamily{bgp.RF_IPv4_UC, bgp.RF_IPv6_UC}
	v4 := []bgp.RouteFamily{bgp.RF_IPv4_UC}
	adj := NewAdjRib(logger, families)
	check := func(step string, want4 int) {
		t.Helper()
		assert.Equal(t, want4, adj.Count(v4), step)
		assert.Equal(t, walkCount(adj, v4), adj.Count(v4), step)
		assert.Equal(t, walkCount(adj, families), adj.Count(families), step)
	}

	const n = 1000
	add := make([]*Path, 0, n)
	for i := 0; i < n; i++ {
		add = append(add, mk(i, 0, i%7 == 0))
	}
	adj.Update(add)
	adj.Update([]*Path{p6})
	check("add", n)

	// The same prefixes again replace, they do not add.
	again := make([]*Path, 0, n)
	for i := 0; i < n; i++ {
		again = append(again, mk(i, 0, i%5 == 0))
	}
	adj.Update(again)
	check("replace", n)

	// A second path identifier on a known prefix is one more path.
	adj.Update([]*Path{mk(1, 9, false), mk(2, 9, true)})
	check("add-path", n+2)

	// Withdraw 100 known paths, one of them twice, and one never announced.
	wd := make([]*Path, 0, 102)
	for i := 100; i < 200; i++ {
		wd = append(wd, mk(i, 0, false).Clone(true))
	}
	wd = append(wd, mk(100, 0, false).Clone(true), mk(5000, 0, false).Clone(true))
	adj.Update(wd)
	check("withdraw", n+2-100)

	// Stale marking rewrites paths in place; refreshing 300 and dropping the
	// rest leaves the 300 refreshed.
	adj.StaleAll(v4)
	check("stale", n+2-100)
	fresh := make([]*Path, 0, 300)
	for i := 300; i < 600; i++ {
		fresh = append(fresh, mk(i, 0, false))
	}
	adj.Update(fresh)
	adj.DropStale(v4)
	check("drop-stale", 300)

	adj.MarkLLGRStaleOrDrop(v4)
	check("llgr", 300)

	assert.Equal(t, 300, len(adj.Drop(v4)))
	check("drop", 0)
	assert.Equal(t, 1, adj.Count(families)) // the IPv6 family was not dropped

	out := NewAdjRib(logger, families)
	out.UpdateAdjRibOut([]*Path{mk(1, 0, false), mk(2, 0, false), nil, p6})
	assert.Equal(t, 2, out.Count(v4))
	assert.Equal(t, walkCount(out, families), out.Count(families))
}

// A family whose table key has no fixed width cannot tell where the prefix
// ends and the path identifier begins unless every key carries one: route
// target 65000:1 with identifier 0x32333435 ("2345") and route target
// 65000:12345 with none must stay two paths.
func TestAddPathVariableKeysDoNotCollide(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	rtc := func(local uint32, id uint32) *Path {
		n := bgp.NewRouteTargetMembershipNLRI(65000, bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, local, true))
		n.SetPathIdentifier(id)
		return NewPath(pi, n, false, attrs, time.Now(), false)
	}
	a, b := rtc(1, 0x32333435), rtc(12345, 0)
	family := a.GetRouteFamily()
	families := []bgp.RouteFamily{family}

	adj := NewAdjRib(logger, families)
	adj.Update([]*Path{a, b})
	assert.Equal(t, 2, adj.Count(families))
	assert.Equal(t, 2, len(adj.PathList(families, false)))

	adj.Update([]*Path{a.Clone(true)})
	assert.Equal(t, 1, adj.Count(families))
	left := adj.PathList(families, false)
	if assert.Equal(t, 1, len(left)) {
		assert.Equal(t, b, left[0])
	}
	adj.Update([]*Path{b.Clone(true)})
	assert.Equal(t, 0, adj.Count(families))

	// The fixed-width keys of the unicast families are unchanged: no
	// identifier, no suffix.
	u := bgp.NewIPAddrPrefix(24, "20.20.20.0")
	assert.Equal(t, (*Table)(nil).tableKey(u), adjKey(u))
}
