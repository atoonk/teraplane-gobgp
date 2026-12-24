package server

// Teraplane fork. A connection from HostListen has no remote address once it
// is closed, and it can be closed before the server takes it off the accept
// channel.

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/osrg/gobgp/v3/pkg/config/oc"
	"github.com/osrg/gobgp/v3/pkg/log"
)

// acceptedConn is a connection as the listener hands it over. remote is what
// RemoteAddr returns, the first time only: every later read returns nil, as
// the connection may have been closed in between.
type acceptedConn struct {
	net.Conn
	remote net.Addr
	reads  atomic.Int32
	closed atomic.Int32
}

func (c *acceptedConn) RemoteAddr() net.Addr {
	if c.reads.Add(1) > 1 {
		return nil
	}
	return c.remote
}

func (c *acceptedConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 179}
}

func (c *acceptedConn) Close() error {
	c.closed.Add(1)
	return nil
}

// serverWithNeighbor returns a server that is not running, holding one
// neighbor in the state it waits for a connection in. The neighbor's message
// channels each run a goroutine; they are closed when the test ends.
func serverWithNeighbor(t *testing.T, addr string) (*BgpServer, *peer) {
	t.Helper()
	s := NewBgpServer()
	n := &oc.Neighbor{}
	n.Transport.Config.LocalAddress = "0.0.0.0"
	p := &peer{fsm: newFSM(&oc.Global{}, n, log.NewDefaultLogger())}
	t.Cleanup(func() {
		cleanInfiniteChannel(p.fsm.outgoingCh)
		cleanInfiniteChannel(p.fsm.incomingCh)
	})
	s.neighborMap[addr] = p
	return s, p
}

// handed returns the connection waiting for the neighbor, or nil.
func handed(p *peer) net.Conn {
	select {
	case c := <-p.fsm.connCh:
		return c
	default:
		return nil
	}
}

func TestAcceptedConnAlreadyClosedIsDropped(t *testing.T) {
	s, p := serverWithNeighbor(t, "192.0.2.2")
	conn := &acceptedConn{}

	s.passConnToPeer(conn)

	if n := conn.closed.Load(); n != 1 {
		t.Errorf("the connection was closed %d times, want once", n)
	}
	if got := handed(p); got != nil {
		t.Error("a connection without a remote address was handed to a neighbor")
	}
}

// The address is read once. A check followed by a second read would look at
// two different answers when the connection is closed between them.
func TestAcceptedConnRemoteAddrIsReadOnce(t *testing.T) {
	s, p := serverWithNeighbor(t, "192.0.2.2")
	conn := &acceptedConn{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 40000}}

	s.passConnToPeer(conn)

	if n := conn.reads.Load(); n != 1 {
		t.Errorf("RemoteAddr was read %d times, want once", n)
	}
	if got := handed(p); got != net.Conn(conn) {
		t.Errorf("the neighbor was handed %v, want the accepted connection", got)
	}
	if n := conn.closed.Load(); n != 0 {
		t.Errorf("an open connection from a configured neighbor was closed %d times", n)
	}
}
