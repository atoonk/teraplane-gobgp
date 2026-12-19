// Copyright (C) 2015 Nippon Telegraph and Telephone Corporation.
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
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"unsafe"

	"github.com/osrg/gobgp/v3/pkg/log"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

type AdjRib struct {
	accepted map[bgp.RouteFamily]int
	// paths is the number of paths held per family, kept in step by every
	// writer so Count is a map read. Count used to walk the family's whole
	// table, and the prefix-limit check calls it after every UPDATE: with a
	// limit configured, receiving a table cost the square of its size.
	paths map[bgp.RouteFamily]int
	// flat is the Adj-RIB-In: one map entry per received path, keyed by the
	// prefix and, with add-path, the path identifier. It used to be a Table,
	// which cost a Destination, a bitmap and a one-element slice per path
	// for nothing: an Adj-RIB selects no best path.
	flat map[bgp.RouteFamily]map[string]*Path
	// seq records the arrival order of a family's paths once it holds an
	// add-path identifier, so a walk replays one prefix's paths in the order
	// they came, as the per-destination list did: equal paths from one peer
	// are ordered by arrival in the decision process. A family without path
	// identifiers keeps no order: its prefixes are independent.
	seq  map[bgp.RouteFamily]map[string]uint64
	next uint64
	// table holds only what UpdateAdjRibOut puts there, a throwaway listing
	// built to display an Adj-RIB-Out.
	table  map[bgp.RouteFamily]*Table
	logger log.Logger
}

func NewAdjRib(logger log.Logger, rfList []bgp.RouteFamily) *AdjRib {
	m := make(map[bgp.RouteFamily]*Table)
	f := make(map[bgp.RouteFamily]map[string]*Path)
	for _, rf := range rfList {
		m[rf] = NewTable(logger, rf)
		f[rf] = make(map[string]*Path)
	}
	return &AdjRib{
		table:    m,
		flat:     f,
		accepted: make(map[bgp.RouteFamily]int),
		paths:    make(map[bgp.RouteFamily]int),
		logger:   logger,
	}
}

// adjKey is the table key of the prefix followed by the path identifier. A
// fixed-width key (unicast and VPN prefixes) leaves out an identifier of zero,
// since its length alone says whether one follows. Any other key is the
// prefix's text, of no fixed width, so it always carries the identifier: else
// "…:1" with identifier 0x32333435 (four bytes that read as the text "2345")
// and "…:12345" with none would be one key.
func adjKey(nlri bgp.AddrPrefixInterface) string {
	key := (*Table)(nil).tableKey(nlri)
	if id := nlri.PathIdentifier(); id != 0 || !fixedKey(nlri) {
		b := make([]byte, len(key)+4)
		copy(b, key)
		binary.BigEndian.PutUint32(b[len(key):], id)
		return *(*string)(unsafe.Pointer(&b))
	}
	return key
}

// fixedKey reports whether tableKey gives the prefix a key of fixed width.
func fixedKey(nlri bgp.AddrPrefixInterface) bool {
	switch nlri.(type) {
	case *bgp.IPAddrPrefix, *bgp.IPv6AddrPrefix, *bgp.LabeledVPNIPAddrPrefix, *bgp.LabeledVPNIPv6AddrPrefix:
		return true
	}
	return false
}

func (adj *AdjRib) Update(pathList []*Path) {
	for _, path := range pathList {
		if path == nil || path.IsEOR() {
			continue
		}
		rf := path.GetRouteFamily()
		m := adj.flat[rf]
		if m == nil {
			m = make(map[string]*Path)
			adj.flat[rf] = m
		}
		nlri := path.GetNlri()
		key := adjKey(nlri)
		old, found := m[key]

		if path.IsWithdraw {
			if found {
				delete(m, key)
				if o := adj.seq[rf]; o != nil {
					delete(o, key)
				}
				adj.paths[rf]--
				if !old.IsRejected() {
					adj.accepted[rf]--
				}
				if len(m) == 0 {
					// A map keeps its size after its entries are gone: a
					// peer that sent a full table and withdrew it would
					// hold the buckets until its session ends. And with
					// no path left, no arrival order is left to keep.
					adj.flat[rf] = make(map[string]*Path)
					delete(adj.seq, rf)
				}
			}
			path.SetDropped(true)
		} else {
			if found {
				if old.IsRejected() && !path.IsRejected() {
					adj.accepted[rf]++
				} else if !old.IsRejected() && path.IsRejected() {
					adj.accepted[rf]--
				}
				if old.Equal(path) {
					path.setTimestamp(old.GetTimestamp())
				}
			} else {
				adj.paths[rf]++
				if !path.IsRejected() {
					adj.accepted[rf]++
				}
				// A replacement keeps its place; a new path goes last. Paths
				// from before the first identifier have no entry and sort
				// first, which is where they arrived.
				o := adj.seq[rf]
				if o == nil && nlri.PathIdentifier() != 0 {
					if adj.seq == nil {
						adj.seq = make(map[bgp.RouteFamily]map[string]uint64)
					}
					o = make(map[string]uint64)
					adj.seq[rf] = o
				}
				if o != nil {
					adj.next++
					o[key] = adj.next
				}
			}
			m[key] = path
		}
	}
}

/*
The provided pathList is expected to be the real candidate routes after policy evaluation.

	For routes that are filtered by policy, there could be a mismatch between display
	and actual rib sent to the peer (if softreset out was not run).
	Only used to display adj-out because we do not maintain a separate adj-out table
*/
func (adj *AdjRib) UpdateAdjRibOut(pathList []*Path) {
	for _, path := range pathList {
		if path == nil || path.IsEOR() {
			continue
		}
		rf := path.GetRouteFamily()
		t := adj.table[rf]
		d := t.getOrCreateDest(path.GetNlri(), 0)
		d.knownPathList = append(d.knownPathList, path)
		adj.paths[rf]++
	}
}

// slot is where a walked path is held, so a walk may replace it in place.
// A value, not a closure: a walk over a full table allocates nothing for it.
type slot struct {
	m    map[string]*Path
	k    string
	list []*Path
	i    int
}

func (s slot) set(n *Path) {
	if s.m != nil {
		s.m[s.k] = n
	} else {
		s.list[s.i] = n
	}
}

// walk calls fn for every path of the families, with the slot it is in, so fn
// may replace the path (storing under an existing key is safe while ranging).
// A family with add-path identifiers is walked in arrival order. The display
// table of an Adj-RIB-Out is walked too.
func (adj *AdjRib) walk(families []bgp.RouteFamily, fn func(s slot, p *Path)) {
	for _, f := range families {
		if m := adj.flat[f]; m != nil {
			if o := adj.seq[f]; o != nil {
				keys := make([]string, 0, len(m))
				for k := range m {
					keys = append(keys, k)
				}
				sort.Slice(keys, func(i, j int) bool { return o[keys[i]] < o[keys[j]] })
				for _, k := range keys {
					fn(slot{m: m, k: k}, m[k])
				}
			} else {
				for k, p := range m {
					fn(slot{m: m, k: k}, p)
				}
			}
		}
		if t, ok := adj.table[f]; ok {
			for _, d := range t.destinations {
				for i, p := range d.knownPathList {
					fn(slot{list: d.knownPathList, i: i}, p)
				}
			}
		}
	}
}

func (adj *AdjRib) PathList(rfList []bgp.RouteFamily, accepted bool) []*Path {
	pathList := make([]*Path, 0, adj.Count(rfList))
	adj.walk(rfList, func(_ slot, p *Path) {
		if accepted && p.IsRejected() {
			return
		}
		pathList = append(pathList, p)
	})
	return pathList
}

func (adj *AdjRib) Count(rfList []bgp.RouteFamily) int {
	count := 0
	for _, rf := range rfList {
		count += adj.paths[rf]
	}
	return count
}

func (adj *AdjRib) Accepted(rfList []bgp.RouteFamily) int {
	count := 0
	for _, rf := range rfList {
		if n, ok := adj.accepted[rf]; ok {
			count += n
		}
	}
	return count
}

func (adj *AdjRib) Drop(rfList []bgp.RouteFamily) []*Path {
	l := make([]*Path, 0, adj.Count(rfList))
	// Every path leaves, so the order they leave in cannot matter: no
	// arrival-order sort for a family with path identifiers.
	for _, rf := range rfList {
		for _, p := range adj.flat[rf] {
			w := p.Clone(true)
			w.SetDropped(true)
			l = append(l, w)
		}
		if t, ok := adj.table[rf]; ok {
			for _, d := range t.destinations {
				for _, p := range d.knownPathList {
					w := p.Clone(true)
					w.SetDropped(true)
					l = append(l, w)
				}
			}
		}
	}
	for _, rf := range rfList {
		adj.table[rf] = NewTable(adj.logger, rf)
		adj.flat[rf] = make(map[string]*Path)
		delete(adj.seq, rf)
		adj.accepted[rf] = 0
		adj.paths[rf] = 0
	}
	return l
}

func (adj *AdjRib) DropStale(rfList []bgp.RouteFamily) []*Path {
	pathList := make([]*Path, 0, adj.Count(rfList))
	adj.walk(rfList, func(_ slot, p *Path) {
		if p.IsStale() {
			w := p.Clone(true)
			w.SetDropped(true)
			pathList = append(pathList, w)
		}
	})
	adj.Update(pathList)
	return pathList
}

func (adj *AdjRib) StaleAll(rfList []bgp.RouteFamily) []*Path {
	pathList := make([]*Path, 0, adj.Count(rfList))
	adj.walk(rfList, func(sl slot, p *Path) {
		n := p.Clone(false)
		n.MarkStale(true)
		n.SetRejected(p.IsRejected())
		sl.set(n)
		if !n.IsRejected() {
			pathList = append(pathList, n)
		}
	})
	return pathList
}

func (adj *AdjRib) MarkLLGRStaleOrDrop(rfList []bgp.RouteFamily) []*Path {
	pathList := make([]*Path, 0, adj.Count(rfList))
	adj.walk(rfList, func(sl slot, p *Path) {
		if p.HasNoLLGR() {
			n := p.Clone(true)
			n.SetDropped(true)
			pathList = append(pathList, n)
		} else {
			n := p.Clone(false)
			n.SetRejected(p.IsRejected())
			n.SetCommunities([]uint32{uint32(bgp.COMMUNITY_LLGR_STALE)}, false)
			if p.IsRejected() {
				sl.set(n)
			} else {
				pathList = append(pathList, n)
			}
		}
	})
	adj.Update(pathList)
	return pathList
}

// Select lists the family as a Table. The Adj-RIB-In is not kept as one, so
// the table is built for the call from the flat map.
func (adj *AdjRib) Select(family bgp.RouteFamily, accepted bool, option ...TableSelectOption) (*Table, error) {
	t, ok := adj.table[family]
	if !ok {
		t = NewTable(adj.logger, family)
	}
	if m := adj.flat[family]; len(m) != 0 {
		built := NewTable(adj.logger, family)
		for _, d := range t.destinations {
			built.setDestination(d)
		}
		// A lookup needs only the paths it can match: building the whole
		// family for one prefix was a full table of garbage per query. A
		// query with no lookup (the whole listing) still builds the family:
		// that is the cost of not keeping it as a Table all the time.
		// Without path identifiers, an exact, address or shorter lookup can
		// only match the prefixes covering it: read those keys directly.
		if keys, ok := coveringKeys(family, option); ok && adj.seq[family] == nil {
			for _, k := range keys {
				if p := m[k]; p != nil {
					d := built.getOrCreateDest(p.GetNlri(), 0)
					d.knownPathList = append(d.knownPathList, p)
				}
			}
			option = append(option, TableSelectOption{adj: true})
			return built.Select(option...)
		}
		want, narrowed := lookupFilter(family, option)
		adj.walk([]bgp.RouteFamily{family}, func(sl slot, p *Path) {
			if sl.m == nil || (narrowed && !want(p.GetNlri())) {
				return // Adj-RIB-Out display entries: copied into built above
			}
			d := built.getOrCreateDest(p.GetNlri(), 0)
			d.knownPathList = append(d.knownPathList, p)
		})
		t = built
	}
	option = append(option, TableSelectOption{adj: true})
	return t.Select(option...)
}

// coveringKeys lists the table keys of every prefix that covers a lookup,
// the lookup's own length included: all an exact, address or shorter lookup
// can match. ok is false when there is no lookup at all, for a longer lookup,
// one that cannot be parsed or is of the other family, and for a family other
// than unicast.
func coveringKeys(family bgp.RouteFamily, option []TableSelectOption) (keys []string, ok bool) {
	if family != bgp.RF_IPv4_UC && family != bgp.RF_IPv6_UC {
		return nil, false
	}
	n := 0
	seen := map[string]struct{}{} // lookups share covering prefixes: each key once
	for _, o := range option {
		for _, l := range o.LookupPrefixes {
			if l.LookupOption == LOOKUP_LONGER {
				return nil, false
			}
			p, err := netip.ParsePrefix(l.Prefix)
			if err != nil {
				a, aerr := netip.ParseAddr(l.Prefix)
				if aerr != nil {
					return nil, false
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			if p.Addr().Is4() != (family == bgp.RF_IPv4_UC) {
				return nil, false
			}
			for bits := p.Bits(); bits >= 0; bits-- {
				c, _ := p.Addr().Prefix(bits)
				var nlri bgp.AddrPrefixInterface
				if c.Addr().Is4() {
					nlri = bgp.NewIPAddrPrefix(uint8(bits), c.Addr().String())
				} else {
					nlri = bgp.NewIPv6AddrPrefix(uint8(bits), c.Addr().String())
				}
				k := adjKey(nlri)
				if _, dup := seen[k]; !dup {
					seen[k] = struct{}{}
					keys = append(keys, k)
				}
			}
			n++
		}
	}
	return keys, n > 0
}

// lookupFilter answers whether a unicast prefix can match any of the lookups
// in option: it overlaps a looked-up prefix or address. Table.Select then
// applies the lookups' own rules (exact, longest match, longer, shorter) to
// what passes. narrowed is false when there is no lookup, a lookup cannot be
// parsed, or the family is not unicast: then every path is kept.
func lookupFilter(family bgp.RouteFamily, option []TableSelectOption) (want func(bgp.AddrPrefixInterface) bool, narrowed bool) {
	if family != bgp.RF_IPv4_UC && family != bgp.RF_IPv6_UC {
		return nil, false
	}
	var looks []netip.Prefix
	for _, o := range option {
		for _, l := range o.LookupPrefixes {
			p, err := netip.ParsePrefix(l.Prefix)
			if err != nil {
				a, aerr := netip.ParseAddr(l.Prefix)
				if aerr != nil {
					return nil, false
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			looks = append(looks, p.Masked())
		}
	}
	if len(looks) == 0 {
		return nil, false
	}
	return func(nlri bgp.AddrPrefixInterface) bool {
		var p netip.Prefix
		switch v := nlri.(type) {
		case *bgp.IPAddrPrefix:
			a, ok := netip.AddrFromSlice(v.Prefix.To4())
			if !ok {
				return true
			}
			p = netip.PrefixFrom(a, int(v.Length))
		case *bgp.IPv6AddrPrefix:
			a, ok := netip.AddrFromSlice(v.Prefix.To16())
			if !ok {
				return true
			}
			p = netip.PrefixFrom(a, int(v.Length))
		default:
			return true
		}
		for _, l := range looks {
			if l.Addr().Is4() == p.Addr().Is4() && l.Overlaps(p) {
				return true
			}
		}
		return false
	}, true
}

func (adj *AdjRib) TableInfo(family bgp.RouteFamily) (*TableInfo, error) {
	if _, ok := adj.table[family]; !ok {
		return nil, fmt.Errorf("%s unsupported", family)
	}
	c := adj.Count([]bgp.RouteFamily{family})
	a := adj.Accepted([]bgp.RouteFamily{family})
	return &TableInfo{
		NumDestination: c,
		NumPath:        c,
		NumAccepted:    a,
	}, nil
}
