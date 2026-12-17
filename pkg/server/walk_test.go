package server

import (
	"context"
	"fmt"
	"net"
	"sort"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/internal/pkg/table"
	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// WalkGlobalRib must say what ListPath on the GLOBAL table says: the same
// destinations, the same paths in the same order, and for each path the same
// peer, next hop and compared attributes as a consumer decodes from the API.
func TestWalkGlobalRibMatchesListPath(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	if err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: 65001, RouterId: "1.1.1.1", ListenPort: -1},
	}); err != nil {
		t.Fatal(err)
	}
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	peers := []*table.PeerInfo{
		{AS: 65010, ID: net.ParseIP("10.0.0.1").To4(), Address: net.ParseIP("10.0.0.1").To4(), LocalAS: 65001},
		{AS: 65011, ID: net.ParseIP("10.0.0.2").To4(), Address: net.ParseIP("10.0.0.2"), LocalAS: 65001}, // 16-byte form of an IPv4 address
		{AS: 65012, ID: net.ParseIP("10.0.0.3").To4(), Address: net.ParseIP("2001:db8::3"), LocalAS: 65001},
		nil, // a path this speaker originates
	}
	aspaths := [][]bgp.AsPathParamInterface{
		{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65010, 3356, 15169})},
		{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65011, 174}), bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SET, []uint32{1, 2, 3})},
		{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ, []uint32{64512, 64513}), bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65012})},
		{},
	}
	n := 0
	err := s.mgmtOperation(func() error {
		for i := 0; i < 200; i++ {
			for k, peer := range peers {
				if (i+k)%5 == 0 {
					continue // not every peer has every prefix
				}
				for _, v6 := range []bool{false, true} {
					attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(uint8((i + k) % 3))}
					attrs = append(attrs, bgp.NewPathAttributeAsPath(aspaths[(i+k)%len(aspaths)]))
					var nlri bgp.AddrPrefixInterface
					if v6 {
						nlri = bgp.NewIPv6AddrPrefix(uint8(32+i%17), fmt.Sprintf("2a00:%x::", i))
						attrs = append(attrs, bgp.NewPathAttributeMpReachNLRI(fmt.Sprintf("2001:db8::%x", k+1), []bgp.AddrPrefixInterface{nlri}))
					} else {
						nlri = bgp.NewIPAddrPrefix(uint8(16+i%9), fmt.Sprintf("20.%d.0.0", i))
						attrs = append(attrs, bgp.NewPathAttributeNextHop(fmt.Sprintf("10.0.0.%d", k+1)))
					}
					if (i+k)%3 == 0 {
						attrs = append(attrs, bgp.NewPathAttributeMultiExitDisc(uint32(i)))
					}
					if (i+k)%4 == 0 {
						attrs = append(attrs, bgp.NewPathAttributeLocalPref(uint32(100+i%3)))
					}
					s.globalRib.Update(table.NewPath(peer, nlri, false, attrs, time.Now(), false))
					n++
				}
			}
		}
		return nil
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	type row struct {
		neighbor, nexthop, aspath string
		localPref, med            uint32
		origin                    uint8
		hasMED                    bool
	}
	fromAPI := map[string][]row{}
	fromWalk := map[string][]row{}
	paths := 0
	for _, fam := range []struct {
		api *api.Family
		rf  bgp.RouteFamily
	}{
		{&api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}, bgp.RF_IPv4_UC},
		{&api.Family{Afi: api.Family_AFI_IP6, Safi: api.Family_SAFI_UNICAST}, bgp.RF_IPv6_UC},
	} {
		err := s.ListPath(context.Background(), &api.ListPathRequest{TableType: api.TableType_GLOBAL, Family: fam.api}, func(d *api.Destination) {
			for _, p := range d.Paths {
				r := row{neighbor: p.NeighborIp, localPref: 100}
				attrs, err := apiutil.GetNativePathAttributes(p)
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range attrs {
					switch v := a.(type) {
					case *bgp.PathAttributeNextHop:
						r.nexthop = v.Value.String()
					case *bgp.PathAttributeMpReachNLRI:
						r.nexthop = v.Nexthop.String()
					case *bgp.PathAttributeAsPath:
						r.aspath = v.String()
					case *bgp.PathAttributeLocalPref:
						r.localPref = v.Value
					case *bgp.PathAttributeOrigin:
						r.origin = v.Value
					case *bgp.PathAttributeMultiExitDisc:
						r.med, r.hasMED = v.Value, true
					}
				}
				fromAPI[d.Prefix] = append(fromAPI[d.Prefix], r)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		err = s.WalkGlobalRib(context.Background(), fam.rf, func(nlri bgp.AddrPrefixInterface, views []PathView) {
			for _, v := range views {
				r := row{neighbor: v.Neighbor.String(), nexthop: v.NextHop.String(), localPref: v.LocalPref,
					origin: v.Origin, med: v.MED, hasMED: v.HasMED}
				if v.ASPath != nil {
					r.aspath = v.ASPath.String()
				}
				fromWalk[nlri.String()] = append(fromWalk[nlri.String()], r)
				paths++
			}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if paths != n || len(fromWalk) != 400 {
		t.Fatalf("walk saw %d paths in %d destinations, want %d in 400", paths, len(fromWalk), n)
	}
	if len(fromAPI) != len(fromWalk) {
		t.Fatalf("ListPath has %d destinations, the walk %d", len(fromAPI), len(fromWalk))
	}
	keys := make([]string, 0, len(fromAPI))
	for k := range fromAPI {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a, w := fromAPI[k], fromWalk[k]
		if len(a) != len(w) {
			t.Fatalf("%s: ListPath has %d paths, the walk %d", k, len(a), len(w))
		}
		for i := range a {
			if a[i] != w[i] {
				t.Errorf("%s path %d:\n  ListPath %+v\n  walk     %+v", k, i, a[i], w[i])
			}
		}
	}
}

// A walk whose context ends reports it: a consumer that syncs from the result
// must be able to tell a cut-short walk from a table that shrank.
func TestWalkGlobalRibReportsCancel(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	if err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: 65001, RouterId: "1.1.1.1", ListenPort: -1},
	}); err != nil {
		t.Fatal(err)
	}
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})
	_ = s.mgmtOperation(func() error {
		for i := 0; i < 10000; i++ {
			nlri := bgp.NewIPAddrPrefix(24, fmt.Sprintf("20.%d.%d.0", i>>8, i&255))
			attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeNextHop("10.0.0.1")}
			s.globalRib.Update(table.NewPath(nil, nlri, false, attrs, time.Now(), false))
		}
		return nil
	}, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	seen := 0
	err := s.WalkGlobalRib(ctx, bgp.RF_IPv4_UC, func(bgp.AddrPrefixInterface, []PathView) { seen++ })
	if err == nil {
		t.Fatalf("a cancelled walk returned no error after %d of 10000 destinations", seen)
	}
}
