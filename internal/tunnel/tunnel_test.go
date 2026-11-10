package tunnel

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestSpliceHalfClose(t *testing.T) {
	// Use real TCP loopback sockets so CloseWrite() is supported on both sides.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()

	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer clientLn.Close()

	// Backend reads until EOF, then writes response.
	backendDone := make(chan struct{})
	go func() {
		defer close(backendDone)
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("echo:"), req...))
	}()

	proxyClientAccepted := make(chan net.Conn, 1)
	go func() {
		c, err := clientLn.Accept()
		if err == nil {
			proxyClientAccepted <- c
		}
	}()

	clientConn, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatalf("dial client: %v", err)
	}
	defer clientConn.Close()

	proxyClientConn := <-proxyClientAccepted
	defer proxyClientConn.Close()

	proxyBackendConn, err := net.Dial("tcp", backendLn.Addr().String())
	if err != nil {
		t.Fatalf("dial backend: %v", err)
	}
	defer proxyBackendConn.Close()

	spliceDone := make(chan struct{})
	go func() {
		defer close(spliceDone)
		cErr, bErr := Splice(proxyClientConn, proxyBackendConn, 2*time.Second)
		if cErr != nil || bErr != nil {
			t.Errorf("unexpected splice errors: client=%v backend=%v", cErr, bErr)
		}
	}()

	if _, err := clientConn.Write([]byte("hello")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := clientConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	resp, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(resp) != "echo:hello" {
		t.Fatalf("expected 'echo:hello', got %q", string(resp))
	}

	<-backendDone
	<-spliceDone
}

func TestSpliceIdleTimeout(t *testing.T) {
	c1, c2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	defer b1.Close()
	defer b2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		cErr, bErr := Splice(c2, b1, 50*time.Millisecond)
		if cErr != nil || bErr != nil {
			t.Errorf("expected idle timeout to be filtered, got client=%v backend=%v", cErr, bErr)
		}
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Splice did not reap idle connection within expected timeout")
	}
}
