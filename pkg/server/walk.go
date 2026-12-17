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
// ASPath points at the speaker's own attribute: read it, never change it.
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
// full table that is tens of gigabytes of garbage per read.
//
// fn runs on the speaker's own goroutine, with the table held still: it must
// not call back into the server and must not keep nlri or the paths slice
// (the slice is reused for the next destination). No UPDATE is processed
// until the walk returns, as none is while ListPath copies the table.
//
// When ctx ends during the walk, the walk stops and its error is returned: a
// consumer that syncs from the result must not take a partial table for a
// complete one.
func (s *BgpServer) WalkGlobalRib(ctx context.Context, family bgp.RouteFamily, fn func(nlri bgp.AddrPrefixInterface, paths []PathView)) error {
	return s.mgmtOperation(func() error {
		tbl, ok := s.globalRib.Tables[family]
		if !ok {
			return fmt.Errorf("address family: %s not supported", family)
		}
		var views []PathView
		n := 0
		for _, dst := range tbl.GetDestinations() {
			if n++; n&0xfff == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			paths := dst.GetAllKnownPathList()
			if len(paths) == 0 {
				continue
			}
			views = views[:0]
			for _, p := range paths {
				views = append(views, pathView(p))
			}
			fn(dst.GetNlri(), views)
		}
		return nil
	}, true)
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
