package table

import (
	"net"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// RFC 4271 section 5: an unrecognized optional transitive attribute is
// passed along with the Partial bit set. The path kept the flags exactly as
// received, so a neighbour could not tell an attribute every hop understood
// from one that crossed this router opaquely.
func TestProcessMessageMarksUnknownTransitiveAttributesPartial(t *testing.T) {
	const (
		opt     = bgp.BGP_ATTR_FLAG_OPTIONAL
		trans   = bgp.BGP_ATTR_FLAG_TRANSITIVE
		partial = bgp.BGP_ATTR_FLAG_PARTIAL
		ext     = bgp.BGP_ATTR_FLAG_EXTENDED_LENGTH
	)
	for _, tc := range []struct {
		name     string
		in, want bgp.BGPAttrFlag
	}{
		{"optional transitive", opt | trans, opt | trans | partial},
		{"optional transitive, extended length", opt | trans | ext, opt | trans | ext | partial},
		{"already partial", opt | trans | partial, opt | trans | partial},
		{"optional non-transitive", opt, opt},
	} {
		unknown := bgp.NewPathAttributeUnknown(tc.in, 99, []byte{0xde, 0xad, 0xbe, 0xef})
		msg := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001})}),
			bgp.NewPathAttributeNextHop("192.0.2.1"),
			unknown,
		}, []*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(24, "198.51.100.0")})
		paths := ProcessMessage(msg, &PeerInfo{AS: 65001, LocalAS: 65000, Address: net.IP{192, 0, 2, 1}}, time.Now())
		if len(paths) != 1 {
			t.Fatalf("%s: %d paths, want 1", tc.name, len(paths))
		}
		var got *bgp.PathAttributeUnknown
		for _, a := range paths[0].GetPathAttrs() {
			if u, ok := a.(*bgp.PathAttributeUnknown); ok {
				got = u
			}
		}
		if got == nil {
			t.Fatalf("%s: the path lost the attribute", tc.name)
		}
		if got.Flags != tc.want {
			t.Errorf("%s: flags on the path %#02x, want %#02x", tc.name, uint8(got.Flags), uint8(tc.want))
		}
		raw, err := got.Serialize()
		if err != nil || bgp.BGPAttrFlag(raw[0]) != tc.want || raw[1] != 99 || string(raw[len(raw)-4:]) != "\xde\xad\xbe\xef" {
			t.Errorf("%s: on the wire % x (%v), want flags %#02x, type 99 and the value unchanged", tc.name, raw, err, uint8(tc.want))
		}
		// What the peer sent is still what a BMP or MRT consumer of the
		// message sees.
		if unknown.Flags != tc.in {
			t.Errorf("%s: the received message was modified: flags %#02x, sent %#02x", tc.name, uint8(unknown.Flags), uint8(tc.in))
		}
	}
}
