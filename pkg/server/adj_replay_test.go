package server

import (
	"context"
	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/internal/pkg/table"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"net"
	"testing"
	"time"
)

func TestSoftResetInKeepsAddPathChoice(t *testing.T) {
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	if err := s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: 65001, RouterId: "192.0.2.1", ListenPort: -1}}); err != nil {
		t.Fatal(err)
	}
	defer s.StopBgp(ctx, &api.StopBgpRequest{})
	const addr = "192.0.2.2"
	if err := s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{Conf: &api.PeerConf{NeighborAddress: addr, PeerAsn: 65001}, Transport: &api.Transport{PassiveMode: true}, AfiSafis: []*api.AfiSafi{{Config: &api.AfiSafiConfig{Family: &api.Family{Afi: 1, Safi: 1}, Enabled: true}, AddPaths: &api.AddPaths{Config: &api.AddPathsConfig{Receive: true}}}}}}); err != nil {
		t.Fatal(err)
	}
	rf := bgp.RF_IPv4_UC
	err := s.mgmtOperation(func() error {
		p := s.neighborMap[addr]
		pi := &table.PeerInfo{AS: 65001, LocalAS: 65001, ID: net.ParseIP(addr).To4(), Address: net.ParseIP(addr).To4()}
		var paths []*table.Path
		for i, nh := range []string{"192.0.2.3", "192.0.2.4"} {
			n := bgp.NewIPAddrPrefix(24, "203.0.113.0")
			n.SetPathIdentifier(uint32(i + 1))
			paths = append(paths, table.NewPath(pi, n, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeAsPath(nil), bgp.NewPathAttributeNextHop(nh), bgp.NewPathAttributeLocalPref(100)}, time.Unix(1234, 0), false))
		}
		p.adjRibIn.Update(paths)
		s.propagateUpdate(p, paths)
		counts := map[string]int{}
		for i := 0; i < 100; i++ {
			if err := s.softResetIn(addr, rf); err != nil {
				return err
			}
			best := s.globalRib.GetBestPathList(table.GLOBAL_RIB_NAME, 0, []bgp.RouteFamily{rf})
			if len(best) != 1 {
				t.Errorf("best count %d", len(best))
				return nil
			}
			counts[best[0].GetNexthop().String()]++
		}
		t.Log("best after 100 unchanged soft resets", counts)
		if len(counts) != 1 {
			t.Error("unchanged input changed the next hop")
		}
		return nil
	}, true)
	if err != nil {
		t.Fatal(err)
	}
}
