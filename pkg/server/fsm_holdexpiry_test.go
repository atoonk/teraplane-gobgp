package server

// Teraplane fork. The hold timer of an established session expires: the peer is
// told, and a neighbor deleted at that moment does not leave the server waiting
// for a connection that nobody closes.

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// keepaliveGate is a connection that holds the sender, once shut, in its next
// KEEPALIVE.
type keepaliveGate struct {
	net.Conn
	shut atomic.Bool
	held chan struct{} // the sender is held
	open chan struct{}
}

func (c *keepaliveGate) Write(b []byte) (int, error) {
	if b[18] == bgp.BGP_MSG_KEEPALIVE && c.shut.CompareAndSwap(true, false) {
		close(c.held)
		<-c.open
	}
	return c.Conn.Write(b)
}

// holdExpiryUp is a server with an established neighbor whose hold time is 3 s.
// The peer sends nothing more.
func holdExpiryUp(t *testing.T) (s *BgpServer, p *peer, conn *keepaliveGate, remote net.Conn) {
	t.Helper()
	ctx := context.Background()
	s = runNewServer(t, 65001, "1.1.1.1", -1)
	t.Cleanup(func() { s.StopBgp(ctx, &api.StopBgpRequest{}) })
	server, remote := retiredPair(t)
	conn = &keepaliveGate{Conn: server, held: make(chan struct{}), open: make(chan struct{})}
	if err := s.mgmtOperation(func() error {
		if err := s.addNeighbor(retiredConf()); err != nil {
			return err
		}
		p = s.neighborMap[retiredPeer]
		p.PassConn(conn)
		return nil
	}, true); err != nil {
		t.Fatal(err)
	}
	retiredRead(t, remote, bgp.BGP_MSG_OPEN)
	open := retiredOpen()
	open.Body.(*bgp.BGPOpen).HoldTime = 3
	retiredSend(t, remote, open)
	retiredRead(t, remote, bgp.BGP_MSG_KEEPALIVE)
	retiredSend(t, remote, bgp.NewBGPKeepAliveMessage())
	retiredRead(t, remote, bgp.BGP_MSG_KEEPALIVE) // the sender's: established
	return s, p, conn, remote
}

func TestHoldExpirySendsItsNotification(t *testing.T) {
	_, _, _, remote := holdExpiryUp(t)
	for {
		h := make([]byte, bgp.BGP_HEADER_LENGTH)
		if _, err := io.ReadFull(remote, h); err != nil {
			t.Fatalf("no notification: %v", err)
		}
		body := make([]byte, int(h[16])<<8+int(h[17])-len(h))
		if _, err := io.ReadFull(remote, body); err != nil {
			t.Fatal(err)
		}
		if h[18] != bgp.BGP_MSG_NOTIFICATION {
			continue
		}
		if body[0] != bgp.BGP_ERROR_HOLD_TIMER_EXPIRED {
			t.Fatalf("notification %d/%d, want hold timer expired", body[0], body[1])
		}
		break
	}
	retiredWantClosed(t, remote)
}

// TestHoldExpiryThenDelete: the timer expires, and the neighbor is deleted
// before the sender has taken the notification. The sender is held meanwhile,
// and the test takes the notification in its place, so that the sender finds
// the cancel and nothing else.
func TestHoldExpiryThenDelete(t *testing.T) {
	s, p, conn, remote := holdExpiryUp(t)
	conn.shut.Store(true)
	<-conn.held
	timeout := time.After(20 * time.Second)
	for taken := false; !taken; {
		select {
		case m := <-p.fsm.outgoingCh.Out():
			taken = m.(*fsmOutgoingMsg).Notification != nil
		case <-timeout:
			t.Fatal("the hold timer did not expire")
		}
	}
	if err := s.DeletePeer(context.Background(), &api.DeletePeerRequest{Address: retiredPeer}); err != nil {
		t.Fatal(err)
	}
	close(conn.open)
	retiredWantClosed(t, remote)
}
