package relay

import (
	"crypto/tls"
	"sync/atomic"
)

// tunnelConn is the connection of a connector as its HTTP/2 transport sees it.
//
// When a connector is lost, every stream on its connection ends, and for each
// the transport still wants to write a reset. If that write fails, it closes
// the connection again, which walks over all streams under the connection's
// lock: with ten thousand flows the work grows to their square, the relay is
// busy with it for seconds, and the users learn late that their flow is gone.
// So a write to a connection that is lost is dropped without an error. The
// loss is reported once, by the read that ends with it, and that ends every
// stream in one pass.
type tunnelConn struct {
	*tls.Conn
	lost atomic.Bool
}

func (c *tunnelConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.lost.Store(true)
	}
	return n, err
}

func (c *tunnelConn) Write(p []byte) (int, error) {
	if c.lost.Load() {
		return len(p), nil
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		// The pending read has to end as well, or nobody would be told.
		c.Close()
		return len(p), nil
	}
	return n, nil
}

func (c *tunnelConn) Close() error {
	c.lost.Store(true)
	return c.Conn.Close()
}
