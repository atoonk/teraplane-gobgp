package server

// Teraplane fork. Two routers running this code peered with each other; one
// was restarted and the session stayed in Idle on both for more than five
// minutes. Each closed the other's connection for the length of its idle
// hold, then dialled into the other's hold in turn.

import (
	"context"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/config/oc"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// idleWithConn runs the Idle state with one connection waiting, as the
// listener leaves it, and reports the state Idle moved to (-1 if it stayed
// until the deadline) and whether the connection was closed.
func idleWithConn(t *testing.T, prepare func(f *fsm)) (bgp.FSMState, bool) {
	t.Helper()
	p, h := makePeerAndHandler()
	p.fsm.h = h
	p.fsm.idleHoldTime = 3600
	if prepare != nil {
		prepare(p.fsm)
	}
	conn := NewMockConnection(t)
	p.fsm.connCh <- conn

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	state, _ := h.idle(ctx)

	conn.mtx.Lock()
	closed := conn.isClosed
	conn.mtx.Unlock()
	if state == bgp.BGP_FSM_ACTIVE {
		select {
		case got := <-p.fsm.connCh:
			if got != conn {
				t.Fatal("Idle handed on a different connection")
			}
		default:
			t.Fatal("Idle moved to Active without the connection that ended the hold")
		}
	}
	return state, closed
}

func TestIdleHoldYieldsToAConnectingPeer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(f *fsm)
	}{
		{"first start", nil},
		{"the connection dropped", func(f *fsm) { f.reason = newfsmStateReason(fsmReadFailed, nil, nil) }},
		{"the peer sent a NOTIFICATION", func(f *fsm) { f.reason = newfsmStateReason(fsmNotificationRecv, nil, nil) }},
		{"the hold timer expired", func(f *fsm) { f.reason = newfsmStateReason(fsmHoldTimerExpired, nil, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, closed := idleWithConn(t, tc.prepare)
			if state != bgp.BGP_FSM_ACTIVE {
				t.Fatalf("Idle stayed (state %d): the peer's connection did not end the hold", state)
			}
			if closed {
				t.Fatal("the peer's connection was closed")
			}
		})
	}
}

func TestIdleHoldStaysWhereItDoesAJob(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(f *fsm)
	}{
		{"this side sent a NOTIFICATION", func(f *fsm) { f.reason = newfsmStateReason(fsmNotificationSent, nil, nil) }},
		{"the peer sent an invalid message", func(f *fsm) { f.reason = newfsmStateReason(fsmInvalidMsg, nil, nil) }},
		{"administratively down", func(f *fsm) { f.adminState = adminStateDown }},
		{"shut by the prefix limit", func(f *fsm) { f.adminState = adminStatePfxCt }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, closed := idleWithConn(t, tc.prepare)
			if state == bgp.BGP_FSM_ACTIVE {
				t.Fatal("the hold ended on the peer's connection")
			}
			if !closed {
				t.Fatal("the peer's connection was left open in Idle")
			}
		})
	}
}

// TestRestartedPeerIsBackInsideTheIdleHold is the failure itself, with two
// servers on loopback: A goes away and comes back, and dials B one or two
// seconds later, well inside B's five-second hold. Before the change the
// session could not be up in under six seconds, and half the time took
// minutes.
func TestRestartedPeerIsBackInsideTheIdleHold(t *testing.T) {
	const portA, portB = 10381, 10382
	ctx := context.Background()

	addPeer := func(s *BgpServer, peerAS uint32, peerPort uint16) {
		t.Helper()
		n := &oc.Neighbor{
			Config:    oc.NeighborConfig{NeighborAddress: "127.0.0.1", PeerAs: peerAS},
			Transport: oc.Transport{Config: oc.TransportConfig{RemotePort: peerPort}},
		}
		if err := s.AddPeer(ctx, &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(n)}); err != nil {
			t.Fatal(err)
		}
	}
	state := func(s *BgpServer) api.PeerState_SessionState {
		st := api.PeerState_UNKNOWN
		_ = s.ListPeer(ctx, &api.ListPeerRequest{}, func(p *api.Peer) { st = p.State.SessionState })
		return st
	}
	waitFor := func(what string, d time.Duration, ok func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for !ok() {
			if time.Since(start) > d {
				t.Fatalf("%s: not within %s", what, d)
			}
			time.Sleep(20 * time.Millisecond)
		}
		return time.Since(start)
	}
	established := func(s *BgpServer) func() bool {
		return func() bool { return state(s) == api.PeerState_ESTABLISHED }
	}

	b := runNewServer(t, 65002, "2.2.2.2", portB)
	defer b.StopBgp(ctx, &api.StopBgpRequest{})
	a := runNewServer(t, 65001, "1.1.1.1", portA)
	addPeer(b, 65001, portA)
	addPeer(a, 65002, portB)
	waitFor("first session on A", 60*time.Second, established(a))
	waitFor("first session on B", 60*time.Second, established(b))

	if err := a.StopBgp(ctx, &api.StopBgpRequest{}); err != nil {
		t.Fatal(err)
	}
	waitFor("B sees the session go down", 10*time.Second, func() bool { return state(b) != api.PeerState_ESTABLISHED })

	a = runNewServer(t, 65001, "1.1.1.1", portA)
	defer a.StopBgp(ctx, &api.StopBgpRequest{})
	addPeer(a, 65002, portB)
	took := waitFor("session after A restarted", 4*time.Second, func() bool {
		return established(a)() && established(b)()
	})
	t.Logf("session back %s after the restart", took.Round(10*time.Millisecond))
}
