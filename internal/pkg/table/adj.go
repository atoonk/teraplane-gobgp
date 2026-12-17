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

// adjKey is the table key of the prefix, followed by the path identifier when
// there is one.
func adjKey(nlri bgp.AddrPrefixInterface) string {
	key := (*Table)(nil).tableKey(nlri)
	if id := nlri.PathIdentifier(); id != 0 {
		b := make([]byte, len(key)+4)
		copy(b, key)
		binary.BigEndian.PutUint32(b[len(key):], id)
		return *(*string)(unsafe.Pointer(&b))
	}
	return key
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
		key := adjKey(path.GetNlri())
		old, found := m[key]

		if path.IsWithdraw {
			if found {
				delete(m, key)
				adj.paths[rf]--
				if !old.IsRejected() {
					adj.accepted[rf]--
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

// walk calls fn for every path of the families, with the map it is in and its
// key, so fn may replace the path (storing under an existing key is safe
// while ranging). The display table of an Adj-RIB-Out is walked too.
func (adj *AdjRib) walk(families []bgp.RouteFamily, fn func(set func(*Path), p *Path)) {
	for _, f := range families {
		if m := adj.flat[f]; m != nil {
			for k, p := range m {
				fn(func(n *Path) { m[k] = n }, p)
			}
		}
		if t, ok := adj.table[f]; ok {
			for _, d := range t.destinations {
				for i, p := range d.knownPathList {
					fn(func(n *Path) { d.knownPathList[i] = n }, p)
				}
			}
		}
	}
}

func (adj *AdjRib) PathList(rfList []bgp.RouteFamily, accepted bool) []*Path {
	pathList := make([]*Path, 0, adj.Count(rfList))
	adj.walk(rfList, func(_ func(*Path), p *Path) {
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
	adj.walk(rfList, func(_ func(*Path), p *Path) {
		w := p.Clone(true)
		w.SetDropped(true)
		l = append(l, w)
	})
	for _, rf := range rfList {
		adj.table[rf] = NewTable(adj.logger, rf)
		adj.flat[rf] = make(map[string]*Path)
		adj.accepted[rf] = 0
		adj.paths[rf] = 0
	}
	return l
}

func (adj *AdjRib) DropStale(rfList []bgp.RouteFamily) []*Path {
	pathList := make([]*Path, 0, adj.Count(rfList))
	adj.walk(rfList, func(_ func(*Path), p *Path) {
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
	adj.walk(rfList, func(set func(*Path), p *Path) {
		n := p.Clone(false)
		n.MarkStale(true)
		n.SetRejected(p.IsRejected())
		set(n)
		if !n.IsRejected() {
			pathList = append(pathList, n)
		}
	})
	return pathList
}

func (adj *AdjRib) MarkLLGRStaleOrDrop(rfList []bgp.RouteFamily) []*Path {
	pathList := make([]*Path, 0, adj.Count(rfList))
	adj.walk(rfList, func(set func(*Path), p *Path) {
		if p.HasNoLLGR() {
			n := p.Clone(true)
			n.SetDropped(true)
			pathList = append(pathList, n)
		} else {
			n := p.Clone(false)
			n.SetRejected(p.IsRejected())
			n.SetCommunities([]uint32{uint32(bgp.COMMUNITY_LLGR_STALE)}, false)
			if p.IsRejected() {
				set(n)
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
		for _, p := range m {
			d := built.getOrCreateDest(p.GetNlri(), 0)
			d.knownPathList = append(d.knownPathList, p)
		}
		t = built
	}
	option = append(option, TableSelectOption{adj: true})
	return t.Select(option...)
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
