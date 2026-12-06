package server

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// recvError feeds one message to the receive path of a handler in the given
// state and returns what the path hands the server.
func recvError(t *testing.T, state bgp.FSMState, header, body []byte) *bgp.MessageError {
	t.Helper()
	m := NewMockConnection(t)
	p, h := makePeerAndHandler()
	p.fsm.conn, p.fsm.h, h.conn = m, h, m
	p.fsm.state = state
	m.setData(header)
	if len(body) > 0 {
		m.setData(body)
	}
	fmsg, err := h.recvMessageWithError()
	if err == nil || fmsg == nil {
		t.Fatalf("recvMessageWithError = %v, %v; want a message carrying an error", fmsg, err)
	}
	me, ok := fmsg.MsgData.(*bgp.MessageError)
	if !ok {
		t.Fatalf("the server is handed a %T, want the *bgp.MessageError it turns into a NOTIFICATION", fmsg.MsgData)
	}
	return me
}

// A header with a message type nobody defined has no body to decode, so the
// parser returns no message at all; the error handler dereferenced it.
func TestRecvUnknownMessageTypeResetsTheSession(t *testing.T) {
	raw, _ := hex.DecodeString("ffffffffffffffffffffffffffffffff001309")
	for _, state := range []bgp.FSMState{bgp.BGP_FSM_OPENSENT, bgp.BGP_FSM_OPENCONFIRM, bgp.BGP_FSM_ESTABLISHED} {
		me := recvError(t, state, raw, nil)
		if me.TypeCode != bgp.BGP_ERROR_MESSAGE_HEADER_ERROR || me.SubTypeCode != bgp.BGP_ERROR_SUB_BAD_MESSAGE_TYPE {
			t.Errorf("%v: error %d/%d, want Message Header Error / Bad Message Type", state, me.TypeCode, me.SubTypeCode)
		}
	}
}

// An OPEN on an Established session went to the server as an ordinary
// message, where the UPDATE handler asserted it was an UPDATE.
func TestRecvOpenInEstablishedIsAnFSMError(t *testing.T) {
	msg := open()
	header, _ := msg.Header.Serialize()
	body, _ := msg.Body.Serialize()
	full, _ := msg.Serialize()
	me := recvError(t, bgp.BGP_FSM_ESTABLISHED, full[:len(header)], body)
	if me.TypeCode != bgp.BGP_ERROR_FSM_ERROR || me.SubTypeCode != bgp.BGP_ERROR_SUB_RECEIVE_UNEXPECTED_MESSAGE_IN_ESTABLISHED_STATE {
		t.Errorf("error %d/%d, want Finite State Machine Error / unexpected message in Established", me.TypeCode, me.SubTypeCode)
	}
}

// header returns a 19-byte BGP header with the given length and type.
func header(length uint16, typ uint8) []byte {
	h := bytes.Repeat([]byte{0xff}, bgp.BGP_HEADER_LENGTH)
	binary.BigEndian.PutUint16(h[16:], length)
	h[18] = typ
	return h
}

// RFC 4271 4.1: no message is longer than 4096 octets. The length was checked
// after the body had been read and decoded, and the result of the check was
// assigned and never looked at, so an UPDATE of any length up to 65535 was
// accepted. The header is now refused before a byte of the body is read:
// the mock connection holds no body here, so a pass also shows nothing
// waited for one.
func TestRecvMessageLongerThan4096ResetsTheSession(t *testing.T) {
	for _, length := range []uint16{bgp.BGP_MAX_MESSAGE_LENGTH + 1, 8192, 65535} {
		for _, typ := range []uint8{bgp.BGP_MSG_UPDATE, bgp.BGP_MSG_OPEN, bgp.BGP_MSG_ROUTE_REFRESH} {
			for _, state := range []bgp.FSMState{bgp.BGP_FSM_OPENSENT, bgp.BGP_FSM_OPENCONFIRM, bgp.BGP_FSM_ESTABLISHED} {
				me := recvError(t, state, header(length, typ), nil)
				if me.TypeCode != bgp.BGP_ERROR_MESSAGE_HEADER_ERROR || me.SubTypeCode != bgp.BGP_ERROR_SUB_BAD_MESSAGE_LENGTH {
					t.Errorf("length %d type %d in %v: error %d/%d, want Message Header Error / Bad Message Length", length, typ, state, me.TypeCode, me.SubTypeCode)
				}
				if len(me.Data) != 2 || binary.BigEndian.Uint16(me.Data) != length {
					t.Errorf("length %d type %d in %v: NOTIFICATION data % x, want the bad length field", length, typ, state, me.Data)
				}
			}
		}
	}
}

// The limit is 4096 inclusive: an UPDATE of exactly that size is legal and
// is still handed to the server.
func TestRecvMessageOfExactly4096IsAccepted(t *testing.T) {
	build := func(pad int) []byte {
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001})}),
			bgp.NewPathAttributeNextHop("192.0.2.1"),
			bgp.NewPathAttributeUnknown(bgp.BGP_ATTR_FLAG_OPTIONAL|bgp.BGP_ATTR_FLAG_TRANSITIVE|bgp.BGP_ATTR_FLAG_EXTENDED_LENGTH, 99, make([]byte, pad)),
		}
		raw, err := bgp.NewBGPUpdateMessage(nil, attrs, []*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(24, "198.51.100.0")}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := build(bgp.BGP_MAX_MESSAGE_LENGTH - len(build(0)))
	if len(raw) != bgp.BGP_MAX_MESSAGE_LENGTH {
		t.Fatalf("built a %d-byte UPDATE, want %d", len(raw), bgp.BGP_MAX_MESSAGE_LENGTH)
	}
	m := NewMockConnection(t)
	p, h := makePeerAndHandler()
	p.fsm.conn, p.fsm.h, h.conn = m, h, m
	p.fsm.state = bgp.BGP_FSM_ESTABLISHED
	p.fsm.rfMap = map[bgp.RouteFamily]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_NONE}
	m.setData(raw[:bgp.BGP_HEADER_LENGTH])
	m.setData(raw[bgp.BGP_HEADER_LENGTH:])
	fmsg, err := h.recvMessageWithError()
	if err != nil {
		t.Fatalf("a 4096-byte UPDATE: %v", err)
	}
	if msg, ok := fmsg.MsgData.(*bgp.BGPMessage); !ok || msg.Header.Type != bgp.BGP_MSG_UPDATE {
		t.Fatalf("a 4096-byte UPDATE reached the server as %T %v", fmsg.MsgData, fmsg.MsgData)
	}
}

// RFC 4271 6.1: a marker that is not all ones means the two ends disagree on
// where messages start, and a KEEPALIVE is exactly the header.
func TestRecvBadMarkerAndLongKeepaliveResetTheSession(t *testing.T) {
	marker := header(bgp.BGP_HEADER_LENGTH, bgp.BGP_MSG_KEEPALIVE)
	marker[7] = 0xfe
	for _, state := range []bgp.FSMState{bgp.BGP_FSM_OPENSENT, bgp.BGP_FSM_OPENCONFIRM, bgp.BGP_FSM_ESTABLISHED} {
		me := recvError(t, state, marker, nil)
		if me.TypeCode != bgp.BGP_ERROR_MESSAGE_HEADER_ERROR || me.SubTypeCode != bgp.BGP_ERROR_SUB_CONNECTION_NOT_SYNCHRONIZED {
			t.Errorf("bad marker in %v: error %d/%d, want Message Header Error / Connection Not Synchronized", state, me.TypeCode, me.SubTypeCode)
		}
		me = recvError(t, state, header(bgp.BGP_HEADER_LENGTH+1, bgp.BGP_MSG_KEEPALIVE), []byte{0})
		if me.TypeCode != bgp.BGP_ERROR_MESSAGE_HEADER_ERROR || me.SubTypeCode != bgp.BGP_ERROR_SUB_BAD_MESSAGE_LENGTH {
			t.Errorf("20-byte KEEPALIVE in %v: error %d/%d, want Message Header Error / Bad Message Length", state, me.TypeCode, me.SubTypeCode)
		}
	}
}
