// file_server_ftp.go —— 文件下载服务器的只读 FTP 实现。
//
// 支持匿名/可选账号登录与目标机常见客户端所需的最小命令集：
// USER/PASS、SYST、FEAT、OPTS UTF8、PWD/CWD/CDUP、TYPE、SIZE、MDTM、
// PASV/EPSV、LIST/NLST、REST、RETR、QUIT。读取范围严格限制在共享目录。
package server

import (
	"bufio"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const fileServerFTPIdleTimeout = 5 * time.Minute

type ftpSession struct {
	svc     *fileServerService
	cfg     fileServerConfig
	conn    net.Conn
	br      *bufio.Reader
	user    string
	authed  bool
	passive net.Listener
	rest    int64
}

func (svc *fileServerService) serveFTP(ln net.Listener, cfg fileServerConfig) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		svc.connMu.Lock()
		if svc.ftpConns == nil {
			svc.ftpConns = map[net.Conn]struct{}{}
		}
		svc.ftpConns[conn] = struct{}{}
		svc.connMu.Unlock()
		go func(c net.Conn) {
			defer func() {
				svc.connMu.Lock()
				delete(svc.ftpConns, c)
				svc.connMu.Unlock()
				_ = c.Close()
			}()
			svc.handleFTPConn(c, cfg)
		}(conn)
	}
}

func (svc *fileServerService) handleFTPConn(conn net.Conn, cfg fileServerConfig) {
	sess := &ftpSession{svc: svc, cfg: cfg, conn: conn, br: bufio.NewReader(conn)}
	defer sess.closePassive()
	sess.reply(220, "Pojun Simple FTP Server ready")
	for {
		_ = conn.SetReadDeadline(time.Now().Add(fileServerFTPIdleTimeout))
		line, err := sess.br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		cmd, arg := line, ""
		if i := strings.IndexByte(line, ' '); i >= 0 {
			cmd, arg = line[:i], strings.TrimLeft(line[i+1:], " ")
		}
		if !sess.handle(strings.ToUpper(strings.TrimSpace(cmd)), arg) {
			return
		}
	}
}

func (s *ftpSession) reply(code int, msg string) {
	_, _ = fmt.Fprintf(s.conn, "%d %s\r\n", code, msg)
}

func (s *ftpSession) closePassive() {
	if s.passive != nil {
		_ = s.passive.Close()
		s.passive = nil
	}
}

func (s *ftpSession) handle(cmd, arg string) bool {
	switch cmd {
	case "USER":
		s.user = strings.TrimSpace(arg)
		s.authed = false
		s.reply(331, "Password required")
		return true
	case "PASS":
		if s.authRequired() {
			userOK := subtle.ConstantTimeCompare([]byte(s.user), []byte(strings.TrimSpace(s.cfg.Username))) == 1
			passOK := s.cfg.verifyPassword(arg)
			if !userOK || !passOK {
				s.authed = false
				s.reply(530, "Login incorrect")
				return true
			}
		}
		s.authed = true
		s.reply(230, "Login successful")
		return true
	case "QUIT":
		s.reply(221, "Goodbye")
		return false
	case "SYST":
		s.reply(215, "UNIX Type: L8")
		return true
	case "FEAT":
		_, _ = io.WriteString(s.conn, "211-Features:\r\n EPSV\r\n PASV\r\n SIZE\r\n MDTM\r\n REST STREAM\r\n UTF8\r\n211 End\r\n")
		return true
	case "NOOP", "CLNT":
		s.reply(200, "OK")
		return true
	case "OPTS":
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(arg)), "UTF8") {
			s.reply(200, "UTF8 set to on")
		} else {
			s.reply(501, "Option not understood")
		}
		return true
	}
	if !s.authed {
		s.reply(530, "Please login with USER and PASS")
		return true
	}
	switch cmd {
	case "PWD", "XPWD":
		s.reply(257, `"/" is current directory`)
	case "CWD", "XCWD", "CDUP":
		dir := strings.TrimSpace(strings.ReplaceAll(arg, "\\", "/"))
		if cmd == "CDUP" || dir == "" || dir == "/" || dir == "." || dir == "./" || dir == ".." {
			s.reply(250, "Directory changed to /")
		} else {
			s.reply(550, "No such directory")
		}
	case "TYPE":
		t := strings.ToUpper(strings.TrimSpace(arg))
		switch {
		case strings.HasPrefix(t, "I"):
			s.reply(200, "Type set to I")
		case strings.HasPrefix(t, "A"):
			s.reply(200, "Type set to A")
		default:
			s.reply(504, "Type not supported")
		}
	case "MODE", "STRU":
		s.reply(200, "OK")
	case "SIZE":
		abs, ok := s.svc.resolveFile(s.fileName(arg))
		if !ok {
			s.reply(550, "Failed to open file")
			return true
		}
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() {
			s.reply(550, "Failed to open file")
			return true
		}
		s.reply(213, strconv.FormatInt(info.Size(), 10))
	case "MDTM":
		abs, ok := s.svc.resolveFile(s.fileName(arg))
		if !ok {
			s.reply(550, "Failed to open file")
			return true
		}
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() {
			s.reply(550, "Failed to open file")
			return true
		}
		s.reply(213, info.ModTime().UTC().Format("20060102150405"))
	case "REST":
		n, err := strconv.ParseInt(strings.TrimSpace(arg), 10, 64)
		if err != nil || n < 0 {
			s.reply(501, "Invalid restart position")
			return true
		}
		s.rest = n
		s.reply(350, fmt.Sprintf("Restarting at %d", n))
	case "PASV":
		s.enterPassive(false)
	case "EPSV":
		s.enterPassive(true)
	case "RETR":
		s.handleRETR(arg)
	case "LIST":
		s.handleList(false)
	case "NLST":
		s.handleList(true)
	default:
		s.reply(502, "Command not implemented")
	}
	return true
}

func (s *ftpSession) authRequired() bool {
	return strings.TrimSpace(s.cfg.Username) != ""
}

func (s *ftpSession) fileName(arg string) string {
	name := strings.TrimSpace(arg)
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimPrefix(name, "/")
	for strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	return name
}

func (s *ftpSession) enterPassive(extended bool) {
	s.closePassive()
	local, _ := s.conn.LocalAddr().(*net.TCPAddr)
	if local == nil {
		s.reply(425, "Can't open passive connection")
		return
	}
	ip := local.IP
	if ip == nil || ip.IsUnspecified() {
		ip = net.IPv4(127, 0, 0, 1)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		s.reply(425, "Can't open passive connection")
		return
	}
	s.passive = ln
	port := ln.Addr().(*net.TCPAddr).Port
	if extended {
		s.reply(229, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", port))
		return
	}
	ip4 := ip.To4()
	if ip4 == nil {
		s.closePassive()
		s.reply(522, "Network protocol not supported, use EPSV")
		return
	}
	s.reply(227, fmt.Sprintf("Entering Passive Mode (%d,%d,%d,%d,%d,%d)",
		ip4[0], ip4[1], ip4[2], ip4[3], port/256, port%256))
}

// openData sends the 1xx preliminary reply first so clients that wait for it
// before connecting (curl/wget/Python ftplib) do not deadlock.
func (s *ftpSession) openData(initial string) (net.Conn, bool) {
	if s.passive == nil {
		s.reply(425, "Use PASV or EPSV first")
		return nil, false
	}
	ln := s.passive
	s.passive = nil
	s.reply(150, initial)
	if tl, ok := ln.(*net.TCPListener); ok {
		_ = tl.SetDeadline(time.Now().Add(15 * time.Second))
	}
	dc, err := ln.Accept()
	_ = ln.Close()
	if err != nil {
		s.reply(425, "Can't open data connection")
		return nil, false
	}
	return dc, true
}

func (s *ftpSession) handleRETR(arg string) {
	abs, ok := s.svc.resolveFile(s.fileName(arg))
	if !ok {
		s.reply(550, "Failed to open file")
		return
	}
	f, err := os.Open(abs)
	if err != nil {
		s.reply(550, "Failed to open file")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		s.reply(550, "Failed to open file")
		return
	}
	offset := s.rest
	s.rest = 0
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			s.reply(550, "Failed to seek file")
			return
		}
	}
	dc, ok := s.openData("Opening BINARY mode data connection")
	if !ok {
		return
	}
	_, copyErr := io.Copy(dc, f)
	closeErr := dc.Close()
	if copyErr != nil || closeErr != nil {
		s.reply(426, "Connection closed; transfer aborted")
		return
	}
	s.reply(226, "Transfer complete")
}

func (s *ftpSession) handleList(nlst bool) {
	entries, err := os.ReadDir(s.svc.root)
	if err != nil {
		s.reply(550, "Failed to list directory")
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	var sb strings.Builder
	for _, name := range names {
		if nlst {
			sb.WriteString(name + "\r\n")
			continue
		}
		info, err := os.Stat(s.svc.root + string(os.PathSeparator) + name)
		size := int64(0)
		mtime := time.Now()
		if err == nil {
			size = info.Size()
			mtime = info.ModTime()
		}
		fmt.Fprintf(&sb, "-rw-r--r-- 1 ftp ftp %d %s %s\r\n", size, mtime.Format("Jan _2 15:04"), name)
	}
	dc, ok := s.openData("Here comes the directory listing")
	if !ok {
		return
	}
	_, _ = io.WriteString(dc, sb.String())
	_ = dc.Close()
	s.reply(226, "Directory send OK")
}
