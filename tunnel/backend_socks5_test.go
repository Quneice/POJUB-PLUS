package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// fakeAuthSocks5 is a minimal RFC1928/1929 SOCKS5 server (username/password
// auth + CONNECT) used to validate Socks5Backend without external binaries.
type fakeAuthSocks5 struct {
	ln       net.Listener
	user     string
	pass     string
	mu       sync.Mutex
	authFail int
	conns    int
}

func startFakeAuthSocks5(t *testing.T, user, pass string) *fakeAuthSocks5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAuthSocks5{ln: ln, user: user, pass: pass}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeAuthSocks5) Addr() string { return f.ln.Addr().String() }

func (f *fakeAuthSocks5) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeAuthSocks5) handle(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	hasUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			hasUserPass = true
		}
	}
	if !hasUserPass {
		_, _ = c.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
		return
	}
	ver := make([]byte, 1)
	if _, err := io.ReadFull(c, ver); err != nil || ver[0] != 0x01 {
		return
	}
	ulen := make([]byte, 1)
	if _, err := io.ReadFull(c, ulen); err != nil {
		return
	}
	u := make([]byte, int(ulen[0]))
	if _, err := io.ReadFull(c, u); err != nil {
		return
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(c, plen); err != nil {
		return
	}
	p := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(c, p); err != nil {
		return
	}
	if string(u) != f.user || string(p) != f.pass {
		f.mu.Lock()
		f.authFail++
		f.mu.Unlock()
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}
	if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	f.mu.Lock()
	f.conns++
	f.mu.Unlock()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, target); done <- struct{}{} }()
	<-done
}

func startBackendEcho(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	host, pstr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(pstr)
	return host, port
}

func TestSocks5BackendAuthConnectReadWrite(t *testing.T) {
	up := startFakeAuthSocks5(t, "ctfuser", "ctfpass")
	echoHost, echoPort := startBackendEcho(t)
	backend := NewSocks5Backend(up.Addr(), "ctfuser", "ctfpass")
	defer backend.Close()
	ctx := context.Background()
	if err := backend.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if err := backend.Connect(ctx, "mark123456", echoHost, echoPort); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := backend.Write(ctx, "mark123456", []byte("hello-socks5")); err != nil {
		t.Fatalf("write: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var got []byte
	for time.Now().Before(deadline) && len(got) < len("hello-socks5") {
		data, closed, err := backend.Read(ctx, "mark123456")
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		got = append(got, data...)
		if closed {
			break
		}
	}
	if string(got) != "hello-socks5" {
		t.Fatalf("echo = %q", got)
	}
	if err := backend.Disconnect(ctx, "mark123456"); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	if err := backend.Write(ctx, "mark123456", []byte("x")); !errors.Is(err, ErrBackendClosed) {
		t.Fatalf("write after disconnect err = %v, want ErrBackendClosed", err)
	}
}

func TestSocks5BackendRejectsWrongCredentials(t *testing.T) {
	up := startFakeAuthSocks5(t, "ctfuser", "ctfpass")
	backend := NewSocks5Backend(up.Addr(), "ctfuser", "wrong")
	defer backend.Close()
	if err := backend.Ping(context.Background()); err == nil {
		t.Fatal("ping with wrong credentials should fail")
	}
}
