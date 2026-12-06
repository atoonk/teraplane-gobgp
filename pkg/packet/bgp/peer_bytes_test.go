package bgp

import (
	"encoding/hex"
	"testing"
)

// Messages a configured neighbor (or a BMP station) sent the router, each of
// which ended the process: the decoders indexed past the bytes they were
// given. A malformed message is the peer's problem. It must come back as a
// MessageError (which the FSM answers with a NOTIFICATION, or handles as RFC
// 7606 says) or decode into something inert; it may never panic.
func TestMalformedPeerBytesAreAnErrorNotAPanic(t *testing.T) {
	for _, tc := range []struct {
		name, hex     string
		wantErr       bool
		code, subcode uint8
	}{
		// MP_REACH_NLRI whose attribute length is 3: AFI and SAFI, and no
		// next-hop length octet behind them.
		{name: "mp-reach length 3", hex: "ffffffffffffffffffffffffffffffff001d0200000006800e03000101",
			wantErr: true, code: BGP_ERROR_UPDATE_MESSAGE_ERROR, subcode: BGP_ERROR_SUB_ATTRIBUTE_LENGTH_ERROR},
		// FlowSpec (AFI 1, SAFI 133) component whose operator octet says the
		// value is 8 bytes long and which carries 1. The NLRI decoder keeps a
		// component it cannot decode as opaque bytes, so this is not an error.
		{name: "flowspec operator overruns", hex: "ffffffffffffffffffffffffffffffff0023020000000c800e09000185000003033006"},
		// A message type nobody defined.
		{name: "message type 9", hex: "ffffffffffffffffffffffffffffffff001309",
			wantErr: true, code: BGP_ERROR_MESSAGE_HEADER_ERROR, subcode: BGP_ERROR_SUB_BAD_MESSAGE_TYPE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := hex.DecodeString(tc.hex)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseBGPMessage(raw)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("ParseBGPMessage: %v, want the component kept as opaque bytes", err)
				}
				return
			}
			me, ok := err.(*MessageError)
			if !ok {
				t.Fatalf("ParseBGPMessage returned %T (%v), want a *MessageError", err, err)
			}
			if me.TypeCode != tc.code || me.SubTypeCode != tc.subcode {
				t.Errorf("error %d/%d (%s), want %d/%d", me.TypeCode, me.SubTypeCode, me.Message, tc.code, tc.subcode)
			}
		})
	}
}

type panickyBody struct{ BGPKeepAlive }

func (*panickyBody) DecodeFromBytes(data []byte, _ ...*MarshallingOption) error {
	_ = data[len(data)] // the next unchecked length in a decoder
	return nil
}

// The decoders index into peer bytes in hundreds of places. One that misses a
// length check costs the peer its session; it does not take the process down.
func TestDecoderPanicIsAMalformedMessage(t *testing.T) {
	for typ, sub := range map[uint8]uint8{
		BGP_MSG_UPDATE: BGP_ERROR_SUB_MALFORMED_ATTRIBUTE_LIST,
		BGP_MSG_OPEN:   BGP_ERROR_SUB_BAD_MESSAGE_LENGTH,
	} {
		msg := &BGPMessage{Header: BGPHeader{Type: typ}, Body: &panickyBody{}}
		err := decodeBody(msg, []byte{1, 2, 3})
		me, ok := err.(*MessageError)
		if !ok {
			t.Fatalf("type %d: decodeBody returned %T (%v), want a *MessageError", typ, err, err)
		}
		if me.SubTypeCode != sub || me.ErrorHandling != ERROR_HANDLING_SESSION_RESET {
			t.Errorf("type %d: error %d/%d handling %v, want subcode %d and a session reset", typ, me.TypeCode, me.SubTypeCode, me.ErrorHandling, sub)
		}
	}
}
