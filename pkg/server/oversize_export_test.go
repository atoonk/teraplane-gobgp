package server

import (
	"net"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/internal/pkg/table"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// receivedPath is a route as peer AS 2 sends it, padded with n communities.
// It reports the length of the UPDATE that carried it, or one more than a
// message can be when no UPDATE could have.
func receivedPath(t *testing.T, from *table.PeerInfo, n int) (*table.Path, int) {
	t.Helper()
	comms := make([]uint32, n)
	for i := range comms {
		comms[i] = 2<<16 | uint32(i)
	}
	nlri := bgp.NewIPAddrPrefix(24, "10.10.10.0")
	pa := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(2, []uint32{2, 64999})}),
		bgp.NewPathAttributeNextHop("192.168.0.1"),
		bgp.NewPathAttributeCommunities(comms),
	}
	size := bgp.BGP_MAX_MESSAGE_LENGTH + 1
	if b, err := bgp.NewBGPUpdateMessage(nil, pa, []*bgp.IPAddrPrefix{nlri}).Serialize(); err == nil {
		size = len(b)
	}
	return table.NewPath(from, nlri, false, pa, time.Now(), false), size
}

// A peer may fill an UPDATE to the last of its 4096 bytes. Passing the route
// on makes it longer: the local AS goes on the path towards an eBGP peer,
// LOCAL_PREF is added towards an iBGP one. Such a route cannot be sent. It
// used to end the process (IPv4), or be dropped at the socket with the
// neighbor still listed as having it and still holding whatever it was told
// before. It is now filtered like a policy reject: not sent, not listed, and
// withdrawn if an earlier version went out.
func TestExportRouteTooLongForOneMessage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		peerAS uint32 // the neighbor exported to; the local AS is 1
	}{
		{"ebgp: the prepended AS does not fit", 3},
		{"ibgp: LOCAL_PREF does not fit", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rib1 := table.NewTableManager(logger, []bgp.RouteFamily{bgp.RF_IPv4_UC})
			_, pi1 := newPeerandInfo(1, 2, "192.168.0.1", rib1)
			rib2 := table.NewTableManager(logger, []bgp.RouteFamily{bgp.RF_IPv4_UC})
			p2, _ := newPeerandInfo(1, tc.peerAS, "192.168.0.2", rib2)
			p2.fsm.peerInfo.LocalAddress = net.ParseIP("192.168.0.254") // next-hop-self needs one
			s := NewBgpServer()

			// sendable reports whether what filterpath let through can go on
			// the wire, by handing it to the code that puts it there.
			sendable := func(p *table.Path) bool {
				msgs := table.CreateUpdateMsgFromPaths([]*table.Path{p})
				for _, m := range msgs {
					if _, err := m.Serialize(); err != nil {
						return false
					}
				}
				return len(msgs) > 0
			}

			// The longest route that still fits after the rewrite, and the
			// next size up: both legal for the peer to send.
			fits, long := -1, -1
			for n := 990; n <= 1011; n++ {
				path, size := receivedPath(t, pi1, n)
				if size > bgp.BGP_MAX_MESSAGE_LENGTH {
					break
				}
				rib := table.NewTableManager(logger, []bgp.RouteFamily{bgp.RF_IPv4_UC})
				newp, _ := process(rib, []*table.Path{path})
				sent := s.filterpath(p2, newp, nil)
				switch {
				case sent != nil && !sendable(sent):
					t.Fatalf("%d communities (%d bytes received): filterpath passed a route that cannot be encoded", n, size)
				case sent != nil && long >= 0:
					t.Fatalf("%d communities passed after %d was refused", n, long)
				case sent != nil:
					fits = n
				case long < 0:
					long = n
				}
			}
			if fits < 0 || long < 0 {
				t.Fatalf("setup: the sizes tried do not straddle the limit (fits=%d, too long=%d)", fits, long)
			}

			short, _ := receivedPath(t, pi1, 3)
			longPath, size := receivedPath(t, pi1, long)
			t.Logf("too long for this peer: %d communities, %d bytes as received", long, size)

			// Replacing a route the peer holds with one that cannot be sent
			// withdraws the old one: the peer must not keep forwarding on it.
			newp, old := process(rib2, []*table.Path{short})
			if sent := s.filterpath(p2, newp, old); sent == nil || sent.IsWithdraw {
				t.Fatalf("setup: the short route was not advertised")
			}
			newp, old = process(rib2, []*table.Path{longPath})
			if old == nil {
				t.Fatal("setup: no old best path")
			}
			sent := s.filterpath(p2, newp, old)
			if sent == nil || !sent.IsWithdraw {
				t.Fatalf("the peer holds the short route and was sent %v, want a withdrawal", sent)
			}

			// A soft reset out treats it as it treats a policy reject.
			if !s.exportPolicyRejected(p2, newp) {
				t.Error("soft reset out would not withdraw the route that is too long")
			}
			if fitting, _ := receivedPath(t, pi1, fits); s.exportPolicyRejected(p2, fitting) {
				t.Error("soft reset out would withdraw a route that fits")
			}
		})
	}
}
