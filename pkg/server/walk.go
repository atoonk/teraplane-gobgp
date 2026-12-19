package server

import (
	"context"
	"fmt"
	"net"

	"github.com/osrg/gobgp/v3/internal/pkg/table"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// PathView is what an in-process consumer needs of one path to install it as
// a route: where it came from, its next hop, and the attributes the decision
// process compares. It is read off the path without building an API message.
//
// Neighbor, NextHop and ASPath point into the speaker's own path: read them,
// never change them, and copy what is kept past fn.
type PathView struct {
	// Neighbor is the address of the peer that sent the path, nil on a path
	// this speaker originated.
	Neighbor  net.IP
	NextHop   net.IP
	LocalPref uint32 // the default (100) when the attribute is absent
	Origin    uint8
	MED       uint32
	HasMED    bool
	ASPath    *bgp.PathAttributeAsPath // nil when absent
}

// WalkGlobalRib calls fn once for every destination of the global table of one
// family, with its paths in decision order (best first), as ListPath on the
// GLOBAL table hands them over.
//
// It answers the same question as that ListPath at a fraction of the cost:
// ListPath copies the table, then builds a protobuf message per path and per
// attribute, which a consumer in the same process only decodes again. With a
// full table that is gigabytes of garbage per read.
//
// The speaker is held only while the walk notes which paths each destination
// has (pointers, as ListPath's copy of the table does); fn then runs on the
// caller's goroutine with UPDATEs flowing again, and sees the table as it was
// at that moment. A consumer that reads the table often would otherwise stall
// the speaker for the length of its own work. fn must not keep the slice of
// views it is given: it is reused for the next destination.
//
// When ctx ends during the walk, the walk stops and its error is returned: a
// consumer that syncs from the result must not take a partial table for a
// complete one.
func (s *BgpServer) WalkGlobalRib(ctx context.Context, family bgp.RouteFamily, fn func(nlri bgp.AddrPrefixInterface, paths []PathView)) error {
	var (
		nlris []bgp.AddrPrefixInterface
		ends  []uint32 // ends[i]: one past destination i's last path in paths
		paths []*table.Path
	)
	err := s.mgmtOperation(func() error {
		tbl, ok := s.globalRib.Tables[family]
		if !ok {
			return fmt.Errorf("address family: %s not supported", family)
		}
		dsts := tbl.GetDestinations()
		// Sized exactly, so the speaker is not held while the snapshot
		// grows: with several feeds there are a few paths per destination.
		n := 0
		for _, dst := range dsts {
			n += len(dst.GetAllKnownPathList())
		}
		nlris = make([]bgp.AddrPrefixInterface, 0, len(dsts))
		ends = make([]uint32, 0, len(dsts))
		paths = make([]*table.Path, 0, n)
		for _, dst := range dsts {
			known := dst.GetAllKnownPathList()
			if len(known) == 0 {
				continue
			}
			paths = append(paths, known...)
			nlris = append(nlris, dst.GetNlri())
			ends = append(ends, uint32(len(paths)))
		}
		return nil
	}, true)
	if err != nil {
		return err
	}
	var views []PathView
	start := uint32(0)
	for i, nlri := range nlris {
		if i&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		views = views[:0]
		for _, p := range paths[start:ends[i]] {
			views = append(views, pathView(p))
		}
		start = ends[i]
		fn(nlri, views)
	}
	return nil
}

func pathView(p *table.Path) PathView {
	v := PathView{NextHop: p.GetNexthop(), ASPath: p.GetAsPath()}
	if src := p.GetSource(); src != nil {
		v.Neighbor = src.Address
	}
	v.LocalPref, _ = p.GetLocalPref()
	if o, err := p.GetOrigin(); err == nil {
		v.Origin = o
	}
	if med, err := p.GetMed(); err == nil {
		v.MED, v.HasMED = med, true
	}
	return v
}
