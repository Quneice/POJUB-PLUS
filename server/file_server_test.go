package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newFileServerTestServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key LIKE 'fileserver_%'`)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key LIKE 'fileserver_%'`) })
	t.Setenv("POJUN_FILESERVER_ROOT", filepath.Join(t.TempDir(), "share"))
	t.Setenv("POJUN_FSCAN_PATH", "")
	s := newTestServer(t, context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	return s
}

func fileServerWSReq(t *testing.T, h http.HandlerFunc, method, target, body string, pathValues map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	for k, v := range pathValues {
		r.SetPathValue(k, v)
	}
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec
}

func freeFileServerPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func fileServerDecodeStatus(t *testing.T, rec *httptest.ResponseRecorder) fileServerStatus {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var st fileServerStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v (%s)", err, rec.Body.String())
	}
	return st
}

func fileServerUpload(t *testing.T, s *Server, filename string, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/fileserver/files", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.fileServerUploadHandler(rec, req)
	return rec
}

func ftpReadReply(t *testing.T, br *bufio.Reader) (int, string) {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("ftp read reply: %v", err)
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 3 {
		t.Fatalf("bad ftp reply: %q", line)
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		t.Fatalf("bad ftp code: %q", line)
	}
	full := line
	if len(line) >= 4 && line[3] == '-' {
		for {
			next, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("ftp read multiline: %v", err)
			}
			next = strings.TrimRight(next, "\r\n")
			full += "\n" + next
			if strings.HasPrefix(next, fmt.Sprintf("%03d ", code)) {
				break
			}
		}
	}
	return code, full
}

func ftpCmd(t *testing.T, conn net.Conn, br *bufio.Reader, cmd string) (int, string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, cmd+"\r\n"); err != nil {
		t.Fatalf("ftp write %q: %v", cmd, err)
	}
	return ftpReadReply(t, br)
}

var ftpEPSVRe = regexp.MustCompile(`\(\|\|\|(\d+)\|\)`)
var ftpPASVRe = regexp.MustCompile(`\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)`)

func TestFileServerRootOutsideWorkspace(t *testing.T) {
	t.Setenv("POJUN_FILESERVER_ROOT", "")
	ws := filepath.Join(t.TempDir(), "data")
	root := fileServerRootDir(ws)
	if root == ws || strings.HasPrefix(root, ws+string(filepath.Separator)) {
		t.Fatalf("share root %q must be outside workspace root %q", root, ws)
	}
}

func TestFileServerStatusSettingsAndPersistence(t *testing.T) {
	s := newFileServerTestServer(t)

	rec := fileServerWSReq(t, s.fileServerStatusHandler, http.MethodGet, "/api/fileserver/status", "", nil)
	st := fileServerDecodeStatus(t, rec)
	if st.Running {
		t.Fatal("file server must be stopped by default")
	}
	if st.Config.BindHost != "0.0.0.0" || !st.Config.HTTPEnabled || st.Config.HTTPPort != defaultFileServerHTTPPort ||
		!st.Config.FTPEnabled || st.Config.FTPPort != defaultFileServerFTPPort || st.Config.PasswordSet {
		t.Fatalf("default config = %+v", st.Config)
	}
	if st.Root == "" || !filepath.IsAbs(st.Root) {
		t.Fatalf("root = %q", st.Root)
	}
	if strings.HasPrefix(st.Root, filepath.Clean(s.dataDir)+string(filepath.Separator)) {
		t.Fatalf("share root %q must not be inside workspace root %q", st.Root, s.dataDir)
	}

	body := `{"bind_host":"127.0.0.1","advertise_host":"files.example.com","http_port":18081,"ftp_port":2122,"username":"u1","password":"p1"}`
	rec = fileServerWSReq(t, s.fileServerSettingsHandler, http.MethodPut, "/api/fileserver/settings", body, nil)
	st = fileServerDecodeStatus(t, rec)
	if st.Config.BindHost != "127.0.0.1" || st.Config.AdvertiseHost != "files.example.com" ||
		st.Config.HTTPPort != 18081 || st.Config.FTPPort != 2122 || st.Config.Username != "u1" || !st.Config.PasswordSet {
		t.Fatalf("updated config = %+v", st.Config)
	}
	if strings.Contains(rec.Body.String(), `"p1"`) {
		t.Fatalf("password leaked in status response: %s", rec.Body.String())
	}
	// Password is stored only as a salted hash, never plaintext.
	rows, err := s.m.pg.Query(`SELECT key, value FROM settings WHERE key LIKE 'fileserver_password%'`)
	if err != nil {
		t.Fatalf("query password settings: %v", err)
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(v, "p1") {
			t.Fatalf("plaintext password stored in setting %s", k)
		}
	}
	_ = rows.Close()

	// Password is not echoed; clearing it works.
	rec = fileServerWSReq(t, s.fileServerSettingsHandler, http.MethodPut, "/api/fileserver/settings", `{"clear_password":true}`, nil)
	st = fileServerDecodeStatus(t, rec)
	if st.Config.PasswordSet || st.Config.Username != "u1" {
		t.Fatalf("clear password config = %+v", st.Config)
	}

	// Validation.
	bad := fileServerWSReq(t, s.fileServerSettingsHandler, http.MethodPut, "/api/fileserver/settings", `{"http_port":70000}`, nil)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid port status = %d", bad.Code)
	}
	bad = fileServerWSReq(t, s.fileServerSettingsHandler, http.MethodPut, "/api/fileserver/settings", `{"bind_host":"bad host/x"}`, nil)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid bind host status = %d", bad.Code)
	}
}

func TestFileServerHTTPAndFTPDownload(t *testing.T) {
	s := newFileServerTestServer(t)
	httpPort := freeFileServerPort(t)
	ftpPort := freeFileServerPort(t)
	settings := fmt.Sprintf(`{"bind_host":"127.0.0.1","http_enabled":true,"http_port":%d,"ftp_enabled":true,"ftp_port":%d}`, httpPort, ftpPort)
	rec := fileServerWSReq(t, s.fileServerSettingsHandler, http.MethodPut, "/api/fileserver/settings", settings, nil)
	fileServerDecodeStatus(t, rec)

	payload := []byte("hello-file-server-\x00\x01\x02-FTP-OK")
	if rec := fileServerUpload(t, s, "payload.bin", payload); rec.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = fileServerWSReq(t, s.fileServerFilesHandler, http.MethodGet, "/api/fileserver/files", "", nil)
	var filesResp fileServerFilesResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &filesResp) != nil {
		t.Fatalf("files status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(filesResp.Files) != 1 || filesResp.Files[0].Name != "payload.bin" || filesResp.Files[0].Size != int64(len(payload)) {
		t.Fatalf("files = %+v", filesResp.Files)
	}

	rec = fileServerWSReq(t, s.fileServerStartHandler, http.MethodPost, "/api/fileserver/start", "", nil)
	st := fileServerDecodeStatus(t, rec)
	if !st.Running || !st.HTTP.Running || !st.FTP.Running {
		t.Fatalf("start status = %+v", st)
	}
	if st.HTTP.ListenAddr != fmt.Sprintf("127.0.0.1:%d", httpPort) || st.FTP.ListenAddr != fmt.Sprintf("127.0.0.1:%d", ftpPort) {
		t.Fatalf("listen addrs = http:%q ftp:%q", st.HTTP.ListenAddr, st.FTP.ListenAddr)
	}
	if len(st.HTTP.URLs) != 1 || st.HTTP.URLs[0] != fmt.Sprintf("http://127.0.0.1:%d/", httpPort) {
		t.Fatalf("http urls = %+v", st.HTTP.URLs)
	}
	if len(st.FTP.URLs) != 1 || st.FTP.URLs[0] != fmt.Sprintf("ftp://127.0.0.1:%d/", ftpPort) {
		t.Fatalf("ftp urls = %+v", st.FTP.URLs)
	}

	// Files API now carries per-file download URLs.
	rec = fileServerWSReq(t, s.fileServerFilesHandler, http.MethodGet, "/api/fileserver/files", "", nil)
	if json.Unmarshal(rec.Body.Bytes(), &filesResp) != nil || len(filesResp.Files) != 1 {
		t.Fatalf("files response = %s", rec.Body.String())
	}
	wantHTTP := fmt.Sprintf("http://127.0.0.1:%d/payload.bin", httpPort)
	wantFTP := fmt.Sprintf("ftp://127.0.0.1:%d/payload.bin", ftpPort)
	if len(filesResp.Files[0].HTTPURLs) != 1 || filesResp.Files[0].HTTPURLs[0] != wantHTTP {
		t.Fatalf("http urls = %+v", filesResp.Files[0].HTTPURLs)
	}
	if len(filesResp.Files[0].FTPURLs) != 1 || filesResp.Files[0].FTPURLs[0] != wantFTP {
		t.Fatalf("ftp urls = %+v", filesResp.Files[0].FTPURLs)
	}

	// HTTP download + HEAD + directory listing.
	resp, err := http.Get(wantHTTP)
	if err != nil {
		t.Fatalf("http get: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("http download status=%d body=%q", resp.StatusCode, got)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "payload.bin") {
		t.Fatalf("content-disposition = %q", cd)
	}
	resp, err = http.Head(wantHTTP)
	if err != nil || resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(payload)) {
		t.Fatalf("http head resp=%+v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	resp, err = http.Get(fmt.Sprintf("http://127.0.0.1:%d/", httpPort))
	if err != nil {
		t.Fatalf("http listing: %v", err)
	}
	listBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(listBody), "payload.bin") {
		t.Fatalf("listing status=%d body=%s", resp.StatusCode, listBody)
	}
	resp, err = http.Get(fmt.Sprintf("http://127.0.0.1:%d/..%%2fgo.mod", httpPort))
	if err != nil {
		t.Fatalf("traversal request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("path traversal must not succeed: status=%d", resp.StatusCode)
	}

	// FTP EPSV download.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ftpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("ftp dial: %v", err)
	}
	br := bufio.NewReader(conn)
	if code, _ := ftpReadReply(t, br); code != 220 {
		t.Fatalf("ftp greeting code=%d", code)
	}
	if code, _ := ftpCmd(t, conn, br, "USER anonymous"); code != 331 {
		t.Fatalf("ftp USER code=%d", code)
	}
	if code, _ := ftpCmd(t, conn, br, "PASS anon@example.com"); code != 230 {
		t.Fatalf("ftp PASS code=%d", code)
	}
	if code, _ := ftpCmd(t, conn, br, "TYPE I"); code != 200 {
		t.Fatalf("ftp TYPE code=%d", code)
	}
	if code, line := ftpCmd(t, conn, br, "SIZE payload.bin"); code != 213 || !strings.Contains(line, strconv.Itoa(len(payload))) {
		t.Fatalf("ftp SIZE code=%d line=%q", code, line)
	}
	code, line := ftpCmd(t, conn, br, "EPSV")
	m := ftpEPSVRe.FindStringSubmatch(line)
	if code != 229 || m == nil {
		t.Fatalf("ftp EPSV code=%d line=%q", code, line)
	}
	dataPort, _ := strconv.Atoi(m[1])
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "RETR payload.bin\r\n"); err != nil {
		t.Fatalf("ftp RETR write: %v", err)
	}
	if code, _ := ftpReadReply(t, br); code != 150 {
		t.Fatalf("ftp RETR initial code=%d", code)
	}
	dataConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", dataPort), 2*time.Second)
	if err != nil {
		t.Fatalf("ftp data dial: %v", err)
	}
	ftpData, _ := io.ReadAll(dataConn)
	_ = dataConn.Close()
	if !bytes.Equal(ftpData, payload) {
		t.Fatalf("ftp EPSV data = %q, want %q", ftpData, payload)
	}
	if code, _ := ftpReadReply(t, br); code != 226 {
		t.Fatalf("ftp RETR completion code=%d", code)
	}
	if code, _ := ftpCmd(t, conn, br, "QUIT"); code != 221 {
		t.Fatalf("ftp QUIT code=%d", code)
	}
	_ = conn.Close()

	// FTP PASV download.
	conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ftpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("ftp pasv dial: %v", err)
	}
	br = bufio.NewReader(conn)
	_, _ = ftpReadReply(t, br)
	_, _ = ftpCmd(t, conn, br, "USER anonymous")
	_, _ = ftpCmd(t, conn, br, "PASS anon@example.com")
	code, line = ftpCmd(t, conn, br, "PASV")
	pm := ftpPASVRe.FindStringSubmatch(line)
	if code != 227 || pm == nil {
		t.Fatalf("ftp PASV code=%d line=%q", code, line)
	}
	p1, _ := strconv.Atoi(pm[5])
	p2, _ := strconv.Atoi(pm[6])
	dataPort = p1*256 + p2
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "RETR payload.bin\r\n")
	if code, _ := ftpReadReply(t, br); code != 150 {
		t.Fatalf("ftp pasv RETR initial code=%d", code)
	}
	dataConn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", dataPort), 2*time.Second)
	if err != nil {
		t.Fatalf("ftp pasv data dial: %v", err)
	}
	ftpData, _ = io.ReadAll(dataConn)
	_ = dataConn.Close()
	if !bytes.Equal(ftpData, payload) {
		t.Fatalf("ftp PASV data = %q, want %q", ftpData, payload)
	}
	if code, _ := ftpReadReply(t, br); code != 226 {
		t.Fatalf("ftp pasv completion code=%d", code)
	}
	_ = conn.Close()

	// Stop closes both listeners.
	rec = fileServerWSReq(t, s.fileServerStopHandler, http.MethodPost, "/api/fileserver/stop", "", nil)
	st = fileServerDecodeStatus(t, rec)
	if st.Running || st.HTTP.Running || st.FTP.Running {
		t.Fatalf("stop status = %+v", st)
	}
	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort), 300*time.Millisecond); err == nil {
		t.Fatal("http listener still open after stop")
	}
}

func TestFileServerOptionalAuthHTTPAndFTP(t *testing.T) {
	s := newFileServerTestServer(t)
	httpPort := freeFileServerPort(t)
	ftpPort := freeFileServerPort(t)
	settings := fmt.Sprintf(`{"bind_host":"127.0.0.1","http_port":%d,"ftp_port":%d,"username":"u1","password":"p1"}`, httpPort, ftpPort)
	rec := fileServerWSReq(t, s.fileServerSettingsHandler, http.MethodPut, "/api/fileserver/settings", settings, nil)
	fileServerDecodeStatus(t, rec)
	if rec := fileServerUpload(t, s, "secret.txt", []byte("auth-ok")); rec.Code != http.StatusOK {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body.String())
	}
	rec = fileServerWSReq(t, s.fileServerStartHandler, http.MethodPost, "/api/fileserver/start", "", nil)
	st := fileServerDecodeStatus(t, rec)
	if !st.Running || st.Config.Username != "u1" || !st.Config.PasswordSet {
		t.Fatalf("start = %+v", st)
	}

	url := fmt.Sprintf("http://127.0.0.1:%d/secret.txt", httpPort)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("http get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("unauth status=%d header=%q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.SetBasicAuth("u1", "p1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("auth http get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "auth-ok" {
		t.Fatalf("auth http status=%d body=%q", resp.StatusCode, body)
	}

	// FTP wrong password rejected.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ftpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("ftp dial: %v", err)
	}
	br := bufio.NewReader(conn)
	_, _ = ftpReadReply(t, br)
	if code, _ := ftpCmd(t, conn, br, "USER u1"); code != 331 {
		t.Fatalf("ftp USER code=%d", code)
	}
	if code, _ := ftpCmd(t, conn, br, "PASS wrong"); code != 530 {
		t.Fatalf("ftp wrong PASS code=%d", code)
	}
	if code, _ := ftpCmd(t, conn, br, "SIZE secret.txt"); code != 530 {
		t.Fatalf("ftp pre-auth SIZE code=%d", code)
	}
	_ = conn.Close()

	conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ftpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("ftp dial 2: %v", err)
	}
	br = bufio.NewReader(conn)
	_, _ = ftpReadReply(t, br)
	_, _ = ftpCmd(t, conn, br, "USER u1")
	if code, _ := ftpCmd(t, conn, br, "PASS p1"); code != 230 {
		t.Fatalf("ftp good PASS code=%d", code)
	}
	if code, _ := ftpCmd(t, conn, br, "SIZE secret.txt"); code != 213 {
		t.Fatalf("ftp SIZE code=%d", code)
	}
	_ = conn.Close()
}

func TestFileServerFileManagementAndBuiltinImport(t *testing.T) {
	s := newFileServerTestServer(t)

	if rec := fileServerUpload(t, s, "../escape.bin", []byte("sanitized")); rec.Code != http.StatusOK {
		t.Fatalf("upload sanitized status=%d body=%s", rec.Code, rec.Body.String())
	}
	root := s.fileServerRoot()
	if _, err := os.Stat(filepath.Join(root, "escape.bin")); err != nil {
		t.Fatalf("sanitized upload missing in root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape.bin")); err == nil {
		t.Fatal("upload escaped share root")
	}
	if rec := fileServerUpload(t, s, "second.txt", []byte("second")); rec.Code != http.StatusOK {
		t.Fatalf("upload second = %d", rec.Code)
	}

	// Delete by path value; traversal rejected.
	rec := fileServerWSReq(t, s.fileServerDeleteHandler, http.MethodDelete, "/api/fileserver/files/second.txt", "", map[string]string{"name": "second.txt"})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "second.txt")); !os.IsNotExist(err) {
		t.Fatalf("deleted file still exists: %v", err)
	}
	rec = fileServerWSReq(t, s.fileServerDeleteHandler, http.MethodDelete, "/api/fileserver/files/..", "", map[string]string{"name": "../keep"})
	if rec.Code == http.StatusOK {
		t.Fatalf("traversal delete accepted: %s", rec.Body.String())
	}

	// Builtin sources: cached frp binary under dataDir/frp + local fscan via env.
	frpDir := filepath.Join(s.dataDir, "frp", "v0.61.0", "windows_amd64")
	if err := os.MkdirAll(frpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(frpDir, "frpc.exe"), []byte("FRP-BIN-DATA"), 0o755); err != nil {
		t.Fatal(err)
	}
	fscanPath := filepath.Join(t.TempDir(), "fscan.exe")
	if err := os.WriteFile(fscanPath, []byte("FSCAN"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POJUN_FSCAN_PATH", fscanPath)

	rec = fileServerWSReq(t, s.fileServerBuiltinHandler, http.MethodGet, "/api/fileserver/builtin", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("builtin list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp fileServerBuiltinResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Items) != 2 {
		t.Fatalf("builtin list = %+v", listResp.Items)
	}
	for _, it := range listResp.Items {
		if !it.Available || it.Imported {
			t.Fatalf("builtin item = %+v", it)
		}
	}

	rec = fileServerWSReq(t, s.fileServerBuiltinImportHandler, http.MethodPost, "/api/fileserver/builtin/import", `{"name":"frpc.exe"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", rec.Code, rec.Body.String())
	}
	data, err := os.ReadFile(filepath.Join(root, "frpc.exe"))
	if err != nil || string(data) != "FRP-BIN-DATA" {
		t.Fatalf("imported frp = %q err=%v", data, err)
	}
	rec = fileServerWSReq(t, s.fileServerBuiltinImportHandler, http.MethodPost, "/api/fileserver/builtin/import", `{"name":"fscan.exe"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("import fscan status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = fileServerWSReq(t, s.fileServerBuiltinHandler, http.MethodGet, "/api/fileserver/builtin", "", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	for _, it := range listResp.Items {
		if !it.Imported {
			t.Fatalf("builtin item not marked imported: %+v", it)
		}
	}
	rec = fileServerWSReq(t, s.fileServerBuiltinImportHandler, http.MethodPost, "/api/fileserver/builtin/import", `{"name":"evil/../../x"}`, nil)
	if rec.Code == http.StatusOK {
		t.Fatalf("invalid builtin import accepted: %s", rec.Body.String())
	}
	rec = fileServerWSReq(t, s.fileServerBuiltinImportHandler, http.MethodPost, "/api/fileserver/builtin/import", `{"name":"not-in-list.bin"}`, nil)
	if rec.Code == http.StatusOK {
		t.Fatalf("unknown builtin import accepted: %s", rec.Body.String())
	}
}
