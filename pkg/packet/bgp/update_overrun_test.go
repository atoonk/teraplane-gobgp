package bgp

import (
	"encoding/binary"
	"testing"
)

// updateBody builds the body of an UPDATE from raw attribute bytes: no
// withdrawn routes, the given Total Path Attribute Length, then one NLRI,
// 198.51.100.0/24.
func updateBody(attrs []byte, totalLen int) []byte {
	b := []byte{0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(totalLen))
	b = append(b, attrs...)
	return append(b, 24, 198, 51, 100)
}

var (
	rawOrigin  = []byte{0x40, 1, 1, 0}
	rawNextHop = []byte{0x40, 3, 4, 192, 0, 2, 1}
	// COMMUNITIES carrying 65001:1; the third byte is its length.
	rawCommunity = []byte{0xc0, 8, 4, 0xfd, 0xe9, 0, 1}
)

func wantWithdrawOf(t *testing.T, name string, body []byte) {
	t.Helper()
	msg := &BGPUpdate{}
	err := msg.DecodeFromBytes(body)
	me, ok := err.(*MessageError)
	if !ok {
		t.Fatalf("%s: decode returned %v, want a treat-as-withdraw error", name, err)
	}
	if me.ErrorHandling != ERROR_HANDLING_TREAT_AS_WITHDRAW {
		t.Fatalf("%s: error handling %v (%v), want treat-as-withdraw", name, me.ErrorHandling, me)
	}
	if len(msg.NLRI) != 1 || msg.NLRI[0].String() != "198.51.100.0/24" {
		t.Fatalf("%s: NLRI %v, want [198.51.100.0/24]: treat-as-withdraw has nothing to withdraw", name, msg.NLRI)
	}
	w := TreatAsWithdraw(msg)
	if len(w.WithdrawnRoutes) != 1 || w.WithdrawnRoutes[0].String() != "198.51.100.0/24" {
		t.Fatalf("%s: TreatAsWithdraw withdraws %v, want [198.51.100.0/24]", name, w.WithdrawnRoutes)
	}
	if len(w.NLRI) != 0 {
		t.Fatalf("%s: TreatAsWithdraw still announces %v", name, w.NLRI)
	}
}

// RFC 7606 section 4: an attribute whose length runs past the Total Path
// Attribute Length is treat-as-withdraw, and the Total Path Attribute Length
// still says where the NLRI begins. The decoder returned at the overrun
// before reading the NLRI, so the error handler withdrew nothing: the UPDATE
// was dropped and the route the peer had announced earlier stayed in place.
func TestUpdateAttributeOverrunWithdrawsTheNLRI(t *testing.T) {
	attrs := func(communityLen byte) []byte {
		a := append([]byte{}, rawOrigin...)
		a = append(a, rawNextHop...)
		c := append([]byte{}, rawCommunity...)
		c[2] = communityLen
		return append(a, c...)
	}
	n := len(attrs(4))

	// The attribute claims more than the whole message holds.
	wantWithdrawOf(t, "past the end of the message", updateBody(attrs(54), n))
	// The attribute claims exactly the four NLRI bytes as its own value:
	// everything it asks for is in the message, none of it is its own.
	wantWithdrawOf(t, "into the NLRI", updateBody(attrs(8), n))
	// The first attribute overruns: the ones behind it are not found either.
	first := append([]byte{0x40, 1, 200, 0}, rawNextHop...)
	wantWithdrawOf(t, "first attribute", updateBody(first, len(first)))
	// Two stray bytes after the last attribute: too few for a header.
	wantWithdrawOf(t, "trailing fragment", updateBody(append(attrs(4), 0x40, 1), n+2))
}

// The same bytes with honest lengths decode as before.
func TestUpdateAttributeBoundsLeaveLegalMessagesAlone(t *testing.T) {
	a := append(append(append([]byte{}, rawOrigin...), rawNextHop...), rawCommunity...)
	msg := &BGPUpdate{}
	if err := msg.DecodeFromBytes(updateBody(a, len(a))); err != nil {
		t.Fatal(err)
	}
	if len(msg.PathAttributes) != 3 {
		t.Fatalf("%d attributes, want 3: %v", len(msg.PathAttributes), msg.PathAttributes)
	}
	if c, ok := msg.PathAttributes[2].(*PathAttributeCommunities); !ok || len(c.Value) != 1 || c.Value[0] != 65001<<16|1 {
		t.Fatalf("third attribute %v, want COMMUNITIES 65001:1", msg.PathAttributes[2])
	}
	if len(msg.NLRI) != 1 || msg.NLRI[0].String() != "198.51.100.0/24" {
		t.Fatalf("NLRI %v", msg.NLRI)
	}
	// No attributes at all and no NLRI: an End-of-RIB.
	eor := &BGPUpdate{}
	if err := eor.DecodeFromBytes([]byte{0, 0, 0, 0}); err != nil || len(eor.PathAttributes) != 0 || len(eor.NLRI) != 0 {
		t.Fatalf("End-of-RIB: %v %v %v", err, eor.PathAttributes, eor.NLRI)
	}
}
