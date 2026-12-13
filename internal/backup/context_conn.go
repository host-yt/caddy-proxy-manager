package backup

import (
	"context"
	"net"
)

// bindConnContext takes ownership of a newly dialed socket. Use it below
// TLS/SSH so cancellation interrupts protocol I/O, including graceful close.
func bindConnContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return &contextConn{Conn: conn, stop: stop}, nil
}

type contextConn struct {
	net.Conn
	stop func() bool
}

func (c *contextConn) Close() error {
	c.stop()
	return c.Conn.Close()
}
