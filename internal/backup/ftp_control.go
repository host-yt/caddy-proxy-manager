package backup

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/textproto"

	"github.com/jlaffaye/ftp"
)

// Count wire bytes, including line endings. These limits leave room for
// banners and feature lists while bounding the parser's allocations.
const (
	ftpMaxLineBytes  = 8 * 1024
	ftpMaxReplyBytes = 64 * 1024
)

var errFTPReplyTooLarge = errors.New("ftp: control reply exceeds size limit")

// ftpControlConn checks each complete line before handing it to textproto.
// Its reply boundaries follow textproto.ReadResponse: only the opening code
// followed by a space ends a multiline reply.
type ftpControlConn struct {
	net.Conn
	reader     *bufio.Reader
	pending    []byte
	replyBytes int
	multiCode  [3]byte
	oversized  bool
}

func boundedFTPControl(conn net.Conn) *ftpControlConn {
	return &ftpControlConn{Conn: conn, reader: bufio.NewReaderSize(conn, ftpMaxLineBytes)}
}

func (c *ftpControlConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.oversized {
		return 0, errFTPReplyTooLarge
	}
	if len(c.pending) == 0 {
		line, err := c.reader.ReadSlice('\n')
		if err == bufio.ErrBufferFull || c.replyBytes+len(line) > ftpMaxReplyBytes {
			c.oversized = true
			// Abort immediately without a TLS close_notify exchange.
			conn := c.Conn
			if secure, ok := conn.(*tls.Conn); ok {
				conn = secure.NetConn()
			}
			_ = conn.Close()
			return 0, errFTPReplyTooLarge
		}
		if err != nil {
			return 0, err
		}

		if c.replyBytes == 0 && len(line) >= 4 && line[3] == '-' &&
			line[0] >= '1' && line[0] <= '9' &&
			line[1] >= '0' && line[1] <= '9' &&
			line[2] >= '0' && line[2] <= '9' {
			c.multiCode = [3]byte(line[:3])
			c.replyBytes = len(line)
		} else if c.replyBytes != 0 {
			if len(line) >= 4 && line[3] == ' ' && [3]byte(line[:3]) == c.multiCode {
				c.replyBytes = 0
			} else {
				c.replyBytes += len(line)
			}
		}
		c.pending = line
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func newFTPControlConn(conn net.Conn, mode string, cfg *tls.Config) (net.Conn, error) {
	if mode == "implicit" {
		return boundedFTPControl(tls.Client(conn, cfg)), nil
	}
	control := boundedFTPControl(conn)
	if mode != "explicit" {
		return control, nil
	}

	// The library's explicit TLS mode inserts TLS on top of the dial hook,
	// leaving no hook for the decrypted replies. Perform the same greeting
	// and AUTH TLS exchange here, then hand it a bounded TLS connection.
	if err := ftpAuthTLS(control); err != nil {
		_ = conn.Close()
		return nil, err
	}
	control = boundedFTPControl(tls.Client(conn, cfg))
	// Dial still expects a greeting. The server's 220 has already been
	// checked, and the library discards its message.
	control.pending = []byte("220 Ready\r\n")
	return control, nil
}

func ftpAuthTLS(control *ftpControlConn) error {
	protocol := textproto.NewConn(control)
	if _, _, err := protocol.ReadResponse(ftp.StatusReady); err != nil {
		return fmt.Errorf("read greeting: %w", err)
	}
	if err := protocol.PrintfLine("AUTH TLS"); err != nil {
		return err
	}
	if _, _, err := protocol.ReadResponse(ftp.StatusAuthOK); err != nil {
		return fmt.Errorf("AUTH TLS: %w", err)
	}
	// The server must wait for ClientHello at the upgrade boundary.
	if control.reader.Buffered() != 0 {
		return errors.New("ftp: unexpected data after AUTH TLS")
	}
	return nil
}
