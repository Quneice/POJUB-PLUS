package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Socks5Backend implements Backend by dialing an upstream local SOCKS5 proxy
// (for example the local listener started by the SUO5 CLI). The platform's
// ForwardProxy front-end enforces per-target task scope and exposes the same
// unified SOCKS5+HTTP loopback address regardless of the tunnel engine.
type Socks5Backend struct {
	addr        string
	user        string
	pass        string
	dialTimeout time.Duration

	mu     sync.Mutex
	conns  map[string]net.Conn
	closed atomic.Bool
}

// NewSocks5Backend creates a Backend that connects through addr (host:port).
// user/pass are optional RFC1929 credentials.
func NewSocks5Backend(addr, user, pass string) *Socks5Backend {
	return &Socks5Backend{
		addr:        addr,
		user:        user,
		pass:        pass,
		dialTimeout: 10 * time.Second,
		conns:       map[string]net.Conn{},
	}
}

func (b *Socks5Backend) dialUpstream(ctx context.Context) (net.Conn, error) {
	if b == nil {
		return nil, errors.New("SOCKS5 上游后端未初始化")
	}
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := b.dialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", b.addr)
	if err != nil {
		return nil, fmt.Errorf("连接本地 SOCKS5 代理 %s 失败: %w", b.addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := socks5ClientHandshake(conn, b.user, b.pass); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5ClientHandshake(conn net.Conn, user, pass string) error {
	methods := []byte{0x00}
	if user != "" || pass != "" {
		methods = []byte{0x02, 0x00}
	}
	greet := make([]byte, 0, 2+len(methods))
	greet = append(greet, 0x05, byte(len(methods)))
	greet = append(greet, methods...)
	if _, err := conn.Write(greet); err != nil {
		return fmt.Errorf("SOCKS5 握手发送失败: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("SOCKS5 握手读取失败: %w", err)
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("SOCKS5 握手版本异常: 0x%02x", reply[0])
	}
	switch reply[1] {
	case 0x00:
		return nil
	case 0x02:
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("SOCKS5 认证用户名或密码过长")
		}
		auth := make([]byte, 0, 3+len(user)+len(pass))
		auth = append(auth, 0x01, byte(len(user)))
		auth = append(auth, []byte(user)...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, []byte(pass)...)
		if _, err := conn.Write(auth); err != nil {
			return fmt.Errorf("SOCKS5 认证发送失败: %w", err)
		}
		aresp := make([]byte, 2)
		if _, err := io.ReadFull(conn, aresp); err != nil {
			return fmt.Errorf("SOCKS5 认证读取失败: %w", err)
		}
		if aresp[1] != 0x00 {
			return errors.New("SOCKS5 用户名密码认证失败")
		}
		return nil
	case 0xff:
		return errors.New("SOCKS5 上游不接受认证方式")
	default:
		return fmt.Errorf("SOCKS5 上游选择了不支持的认证方式: 0x%02x", reply[1])
	}
}

func socks5ConnectRequest(host string, port int) ([]byte, error) {
	if host == "" {
		return nil, errors.New("目标主机为空")
	}
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("目标端口无效: %d", port)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip4 := net.ParseIP(host).To4(); ip4 != nil {
		req = append(req, 0x01)
		req = append(req, ip4...)
	} else if ip6 := net.ParseIP(host).To16(); ip6 != nil {
		req = append(req, 0x04)
		req = append(req, ip6...)
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("目标域名过长: %s", host)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	return req, nil
}

func (b *Socks5Backend) Ping(ctx context.Context) error {
	conn, err := b.dialUpstream(ctx)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (b *Socks5Backend) Connect(ctx context.Context, mark, host string, port int) error {
	if b.closed.Load() {
		return ErrBackendClosed
	}
	req, err := socks5ConnectRequest(host, port)
	if err != nil {
		return err
	}
	conn, err := b.dialUpstream(ctx)
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return fmt.Errorf("SOCKS5 CONNECT 发送失败: %w", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		_ = conn.Close()
		return fmt.Errorf("SOCKS5 CONNECT 响应读取失败: %w", err)
	}
	if head[0] != 0x05 {
		_ = conn.Close()
		return fmt.Errorf("SOCKS5 CONNECT 响应版本异常: 0x%02x", head[0])
	}
	if head[1] != 0x00 {
		_ = conn.Close()
		return fmt.Errorf("SOCKS5 CONNECT 被上游拒绝: reply=0x%02x", head[1])
	}
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			_ = conn.Close()
			return fmt.Errorf("SOCKS5 CONNECT 响应读取失败: %w", err)
		}
		addrLen = int(l[0])
	default:
		_ = conn.Close()
		return fmt.Errorf("SOCKS5 CONNECT 响应地址类型异常: 0x%02x", head[3])
	}
	tail := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, tail); err != nil {
		_ = conn.Close()
		return fmt.Errorf("SOCKS5 CONNECT 响应读取失败: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	b.mu.Lock()
	if b.closed.Load() {
		b.mu.Unlock()
		_ = conn.Close()
		return ErrBackendClosed
	}
	if old := b.conns[mark]; old != nil {
		_ = old.Close()
	}
	b.conns[mark] = conn
	b.mu.Unlock()
	return nil
}

func (b *Socks5Backend) getConn(mark string) net.Conn {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.conns[mark]
}

func (b *Socks5Backend) dropConn(mark string) {
	b.mu.Lock()
	conn := b.conns[mark]
	delete(b.conns, mark)
	b.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (b *Socks5Backend) Read(ctx context.Context, mark string) ([]byte, bool, error) {
	conn := b.getConn(mark)
	if conn == nil {
		return nil, true, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	// Short poll-style wait: ForwardProxy's backendStream calls Read in a loop.
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	buf := make([]byte, 32*1024)
	n, err := conn.Read(buf)
	if n > 0 {
		return append([]byte(nil), buf[:n]...), false, nil
	}
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			if ctx != nil && ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			return nil, false, nil
		}
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			b.dropConn(mark)
			return nil, true, nil
		}
		b.dropConn(mark)
		return nil, true, nil
	}
	return nil, false, nil
}

func (b *Socks5Backend) Write(ctx context.Context, mark string, data []byte) error {
	conn := b.getConn(mark)
	if conn == nil {
		return ErrBackendClosed
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(data); err != nil {
		b.dropConn(mark)
		return ErrBackendClosed
	}
	return nil
}

func (b *Socks5Backend) Disconnect(_ context.Context, mark string) error {
	b.dropConn(mark)
	return nil
}

func (b *Socks5Backend) Close() error {
	if b == nil {
		return nil
	}
	b.closed.Store(true)
	b.mu.Lock()
	conns := b.conns
	b.conns = map[string]net.Conn{}
	b.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	return nil
}
