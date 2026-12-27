package server

// Teraplane fork. A neighbor deleted just as its FSM moves on from one state to
// the next: the handler has returned, so it does not close the connection, and
// the next state, which would, never starts.

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/config/oc"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

const retiredPeer = "127.0.0.1"

// retiredConf is the neighbor: passive, so that it has the connections the test
// gives it and no other.
func retiredConf() *oc.Neighbor {
	return &oc.Neighbor{
		Config:    oc.NeighborConfig{NeighborAddress: retiredPeer, PeerAs: 65002},
		Transport: oc.Transport{Config: oc.TransportConfig{PassiveMode: true}},
	}
}

// retiredPair is one TCP connection: the server's end and the peer's.
func retiredPair(t *testing.T) (server, remote net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	remote, err = net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err = l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close(); remote.Close() })
	remote.SetReadDeadline(time.Now().Add(20 * time.Second))
	return server, remote
}

func retiredSend(t *testing.T, c net.Conn, m *bgp.BGPMessage) {
	t.Helper()
	b, err := m.Serialize()
	if err != nil {
		t.Error(err)
	}
	if _, err := c.Write(b); err != nil {
		t.Error(err)
	}
}

func retiredOpen() *bgp.BGPMessage {
	return bgp.NewBGPOpenMessage(65002, 90, "2.2.2.2", []bgp.OptionParameterInterface{
		bgp.NewOptionParameterCapability([]bgp.ParameterCapabilityInterface{bgp.NewCapMultiProtocol(bgp.RF_IPv4_UC)})})
}

// retiredRead reads up to the next message of type want.
func retiredRead(t *testing.T, c net.Conn, want uint8) {
	t.Helper()
	for {
		h := make([]byte, bgp.BGP_HEADER_LENGTH)
		if _, err := io.ReadFull(c, h); err != nil {
			t.Fatalf("waiting for a message of type %d: %v", want, err)
		}
		if _, err := io.CopyN(io.Discard, c, int64(h[16])<<8+int64(h[17])-int64(len(h))); err != nil {
			t.Fatal(err)
		}
		if h[18] == want {
			return
		}
	}
}

// TestRetiredFSMClosesItsConnections holds the server's goroutine while the
// handler finishes its state, deletes the neighbor and adds it again, all before
// the server sees that the state changed: the instant a delete meets by chance,
// every time. Every connection of the deleted neighbor has to end, and the one
// of the new neighbor has to work.
func TestRetiredFSMClosesItsConnections(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state bgp.FSMState // the state the neighbor is deleted in
		next  bgp.FSMState // the state its handler has returned
	}{
		{"IDLE to ACTIVE", bgp.BGP_FSM_IDLE, bgp.BGP_FSM_ACTIVE},
		{"ACTIVE to OPENSENT", bgp.BGP_FSM_ACTIVE, bgp.BGP_FSM_OPENSENT},
		{"OPENSENT to OPENCONFIRM", bgp.BGP_FSM_OPENSENT, bgp.BGP_FSM_OPENCONFIRM},
		{"OPENCONFIRM to ESTABLISHED", bgp.BGP_FSM_OPENCONFIRM, bgp.BGP_FSM_ESTABLISHED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := runNewServer(t, 65001, "1.1.1.1", -1)
			t.Cleanup(func() { s.StopBgp(ctx, &api.StopBgpRequest{}) })
			// on runs fn on the server's goroutine.
			on := func(fn func()) {
				t.Helper()
				if err := s.mgmtOperation(func() error { fn(); return nil }, true); err != nil {
					t.Fatal(err)
				}
			}
			waitState := func(want bgp.FSMState) {
				t.Helper()
				for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
					var got bgp.FSMState
					on(func() { got = s.neighborMap[retiredPeer].fsm.state })
					if got == want {
						return
					}
					if time.Now().After(end) {
						t.Fatalf("the neighbor is in %s, want %s", got, want)
					}
				}
			}
			add := func() {
				if err := s.addNeighbor(retiredConf()); err != nil {
					t.Error(err)
				}
			}

			used, usedRemote := retiredPair(t)
			pending, pendingRemote := retiredPair(t)
			if tc.state != bgp.BGP_FSM_IDLE {
				on(add)
				waitState(bgp.BGP_FSM_ACTIVE)
			}
			if tc.state >= bgp.BGP_FSM_OPENSENT {
				on(func() { s.neighborMap[retiredPeer].PassConn(used) })
				waitState(bgp.BGP_FSM_OPENSENT)
			}
			if tc.state >= bgp.BGP_FSM_OPENCONFIRM {
				retiredSend(t, usedRemote, retiredOpen())
				waitState(bgp.BGP_FSM_OPENCONFIRM)
			}

			on(func() {
				switch tc.state {
				case bgp.BGP_FSM_IDLE:
					add() // no idle hold: IDLE ends by itself
				case bgp.BGP_FSM_ACTIVE:
					s.neighborMap[retiredPeer].PassConn(used)
				case bgp.BGP_FSM_OPENSENT:
					retiredSend(t, usedRemote, retiredOpen())
				case bgp.BGP_FSM_OPENCONFIRM:
					retiredSend(t, usedRemote, bgp.NewBGPKeepAliveMessage())
				}
				old := s.neighborMap[retiredPeer]
				old.fsm.h.wg.Wait() // the handler has returned
				if old.fsm.state != tc.state {
					t.Errorf("the server has the neighbor in %s, want %s", old.fsm.state, tc.state)
				}
				if got := (<-old.fsm.incomingCh.Out()).(*fsmMsg); got.MsgData != tc.next {
					t.Errorf("the handler returned %v, want %v", got.MsgData, tc.next)
				} else {
					old.fsm.incomingCh.In() <- got
				}
				old.PassConn(pending)
				if err := s.deleteNeighbor(retiredConf(), bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_PEER_DECONFIGURED); err != nil {
					t.Error(err)
				}
				add()
			})

			// The new neighbor's session comes up on its own connection.
			waitState(bgp.BGP_FSM_ACTIVE)
			fresh, freshRemote := retiredPair(t)
			on(func() { s.neighborMap[retiredPeer].PassConn(fresh) })
			retiredRead(t, freshRemote, bgp.BGP_MSG_OPEN)
			retiredSend(t, freshRemote, retiredOpen())
			retiredRead(t, freshRemote, bgp.BGP_MSG_KEEPALIVE)
			retiredSend(t, freshRemote, bgp.NewBGPKeepAliveMessage())
			waitState(bgp.BGP_FSM_ESTABLISHED)

			if tc.state != bgp.BGP_FSM_IDLE {
				retiredWantClosed(t, usedRemote)
			}
			retiredWantClosed(t, pendingRemote)
			waitState(bgp.BGP_FSM_ESTABLISHED) // still, with the old ones closed
		})
	}
}

// retiredWantClosed wants the server to have closed the connection remote is
// the peer's end of.
func retiredWantClosed(t *testing.T, remote net.Conn) {
	t.Helper()
	remote.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.Copy(io.Discard, remote)
	if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
		t.Error("the connection is still open")
	}
}

// TestRetiredFSMClosesTheConnectionItDialed: the dial succeeds, and the neighbor
// is deleted before the FSM has taken the connection.
func TestRetiredFSMClosesTheConnectionItDialed(t *testing.T) {
	conn, remote := retiredPair(t)
	dialing := make(chan struct{})
	dial := HostDial
	HostDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(dialing) // once: the neighbor is deleted during this attempt
		<-ctx.Done()
		return conn, nil
	}
	defer func() { HostDial = dial }()

	ctx := context.Background()
	s := runNewServer(t, 65001, "1.1.1.1", -1)
	defer s.StopBgp(ctx, &api.StopBgpRequest{})
	if err := s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf: &api.PeerConf{NeighborAddress: retiredPeer, PeerAsn: 65002}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dialing:
	case <-time.After(20 * time.Second):
		t.Fatal("the server did not connect")
	}
	if err := s.DeletePeer(ctx, &api.DeletePeerRequest{Address: retiredPeer}); err != nil {
		t.Fatal(err)
	}
	retiredWantClosed(t, remote)
}

// tellingListener tells of every connection it has accepted.
type tellingListener struct {
	net.Listener
	accepted chan struct{}
}

func (l tellingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted <- struct{}{}
	}
	return c, err
}

// TestClosedListenerClosesTheConnectionItHolds: the listener has accepted a
// connection that the server has no room for yet, and is closed.
func TestClosedListenerClosesTheConnectionItHolds(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 1)
	listen := HostListen
	HostListen = func(string, uint32) (net.Listener, error) { return tellingListener{inner, accepted}, nil }
	defer func() { HostListen = listen }()

	l, err := newTCPListener(nil, "127.0.0.1", 179, "", make(chan net.Conn)) // nobody receives
	if err != nil {
		t.Fatal(err)
	}
	remote, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	<-accepted
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	retiredWantClosed(t, remote)
}
