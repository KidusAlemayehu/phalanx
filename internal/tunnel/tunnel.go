package tunnel

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type writeCloser interface {
	CloseWrite() error
}

// idleConn refreshes the read deadline on each Read to reap silent connections.
type idleConn struct {
	net.Conn
	timeout time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Read(p)
}

// Splice copies bytes bidirectionally between client and backend, propagating half-close
// (CloseWrite) and waiting for both directions to finish before returning.
func Splice(clientConn, backendConn net.Conn, idleTimeout time.Duration) (clientErr, backendErr error) {
	cReader := &idleConn{Conn: clientConn, timeout: idleTimeout}
	bReader := &idleConn{Conn: backendConn, timeout: idleTimeout}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, err := io.Copy(backendConn, cReader)
		if cw, ok := backendConn.(writeCloser); ok {
			_ = cw.CloseWrite()
		}
		if err != nil && !IsExpectedCloseError(err) {
			backendErr = err
		}
	}()

	go func() {
		defer wg.Done()
		_, err := io.Copy(clientConn, bReader)
		if cw, ok := clientConn.(writeCloser); ok {
			_ = cw.CloseWrite()
		}
		if err != nil && !IsExpectedCloseError(err) {
			clientErr = err
		}
	}()

	wg.Wait()
	return clientErr, backendErr
}

// IsExpectedCloseError reports whether err represents normal socket teardown or idle timeout.
func IsExpectedCloseError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return strings.Contains(err.Error(), "use of closed network connection")
}
