package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/agent"
)

func newStowawayUploadRequest(t *testing.T, nodeID int, filename, remotePath string, data []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := mw.WriteField("remote_path", remotePath); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/stowaway/nodes/"+strconv.Itoa(nodeID)+"/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.SetPathValue("id", strconv.Itoa(nodeID))
	return req
}

// TestStowawayRealE2E 使用内嵌的真实 Stowaway admin/agent 二进制跑通托管与节点管理。
// 默认跳过（需要真实伪终端与本地端口），设置 POJUN_STOWAWAY_E2E=1 运行。
func TestStowawayRealE2E(t *testing.T) {
	if os.Getenv("POJUN_STOWAWAY_E2E") != "1" {
		t.Skip("set POJUN_STOWAWAY_E2E=1 to run real Stowaway admin/agent e2e test")
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("real e2e test only supports windows/linux")
	}
	s := newFileServerTestServer(t)
	mgr := s.stowaway()
	port := freeFileServerPort(t)
	cfg := defaultStowawayConfig()
	cfg.ListenHost = "127.0.0.1"
	cfg.ListenPort = port
	cfg.Secret = "testkey"
	cfg.AdvertiseHost = "127.0.0.1"
	if _, err := mgr.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if err := mgr.Start(); err != nil {
		t.Fatalf("Start: %v\nconsole=%v", err, mgr.Status(false).Console)
	}
	defer func() { _ = mgr.Stop() }()

	agentName := "linux_x64_agent"
	if runtime.GOOS == "windows" {
		agentName = "windows_x64_agent.exe"
	}
	_, agentData, err := stowawayAssetByName(agentName)
	if err != nil {
		t.Fatalf("asset: %v", err)
	}
	agentPath := filepath.Join(t.TempDir(), agentName)
	if err := os.WriteFile(agentPath, agentData, 0o755); err != nil {
		t.Fatalf("write agent: %v", err)
	}
	startAgent := func(args ...string) *exec.Cmd {
		cmd := exec.Command(agentPath, args...)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start agent: %v", err)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		})
		return cmd
	}
	waitFor := func(desc string, timeout time.Duration, cond func(stowawayStatus) bool) stowawayStatus {
		deadline := time.Now().Add(timeout)
		var last stowawayStatus
		for time.Now().Before(deadline) {
			last = mgr.Status(false)
			if cond(last) {
				return last
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for %s; status=%+v", desc, last)
		return last
	}

	// 第一层内网 Agent 主动连接 Admin。
	startAgent("-c", "127.0.0.1:"+strconv.Itoa(port), "-s", "testkey")
	st := waitFor("node 0", 10*time.Second, func(st stowawayStatus) bool {
		return st.Ready && len(st.Nodes) == 1
	})
	if st.Nodes[0].ID != 0 || st.Nodes[0].Layer != 1 || st.Nodes[0].ParentID != -1 {
		t.Fatalf("unexpected node 0: %+v", st.Nodes[0])
	}
	t.Logf("node0=%+v consoleTail=%v", st.Nodes[0], st.Console[max(0, len(st.Console)-5):])

	// AI 工具调用：status / exec / hint 返回节点层级与命令提示。
	toolCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1})
	if res, err := s.toolStowawayStatus().Call(toolCtx, json.RawMessage(`{}`), nil); err != nil || res.IsError || !strings.Contains(res.Flatten(), `"layer":1`) {
		t.Fatalf("tool stowaway_status: err=%v res=%s", err, res.Flatten())
	}
	if res, err := s.toolStowawayNode().Call(toolCtx, json.RawMessage(`{"action":"exec","node_id":0,"command":"echo TOOL_OK"}`), nil); err != nil || res.IsError || !strings.Contains(res.Flatten(), "TOOL_OK") {
		t.Fatalf("tool stowaway_node exec: err=%v res=%s", err, res.Flatten())
	}
	if res, err := s.toolStowawayHint().Call(toolCtx, json.RawMessage(`{"node_id":0,"listen_port":20001,"node_host":"10.0.0.5","asset":"linux_x64_agent"}`), nil); err != nil || res.IsError || !strings.Contains(res.Flatten(), "-c 10.0.0.5:20001") || !strings.Contains(res.Flatten(), `"layer":2`) || !strings.Contains(res.Flatten(), `"background_command":"nohup ./linux_x64_agent`) {
		t.Fatalf("tool stowaway_hint: err=%v res=%s", err, res.Flatten())
	}
	toolUpDir := t.TempDir()
	toolRemote := strings.ReplaceAll(filepath.Join(toolUpDir, "agent.bin"), "\\", "/")
	if res, err := s.toolStowawayNode().Call(toolCtx, json.RawMessage(fmt.Sprintf(`{"action":"upload","node_id":0,"asset":"linux_x64_agent","remote_path":%q}`, toolRemote)), nil); err != nil || res.IsError {
		t.Fatalf("tool stowaway_node upload asset: err=%v res=%s", err, res.Flatten())
	}
	if info, err := os.Stat(filepath.FromSlash(toolRemote)); err != nil || info.Size() <= 0 {
		t.Fatalf("tool uploaded agent missing: %v", err)
	}

	// 命令执行。
	out, err := mgr.NodeExec(0, "echo CTFP_STOW_OK")
	if err != nil {
		t.Fatalf("NodeExec: %v out=%q", err, out)
	}
	t.Logf("exec output=%q", out)
	if !strings.Contains(out, "CTFP_STOW_OK") {
		t.Fatalf("exec output = %q, want marker", out)
	}

	// 备注 + 拓扑刷新。
	if _, err := mgr.NodeMemo(0, "edge-node"); err != nil {
		t.Fatalf("NodeMemo: %v", err)
	}
	st = waitFor("memo refresh", 6*time.Second, func(st stowawayStatus) bool {
		return len(st.Nodes) == 1 && st.Nodes[0].Memo == "edge-node"
	})
	_ = st

	// 在第一层节点开启被动监听，再让第二层 Agent 加入形成子节点。
	listenPort := freeFileServerPort(t)
	if res, err := s.toolStowawayNode().Call(toolCtx, json.RawMessage(fmt.Sprintf(`{"action":"listen","node_id":0,"listen_port":%d,"node_host":"127.0.0.1","asset":"linux_x64_agent"}`, listenPort)), nil); err != nil || res.IsError || !strings.Contains(res.Flatten(), fmt.Sprintf("-c 127.0.0.1:%d", listenPort)) || !strings.Contains(res.Flatten(), `"layer":2`) {
		t.Fatalf("tool stowaway_node listen: err=%v res=%s", err, res.Flatten())
	}
	startAgent("-c", "127.0.0.1:"+strconv.Itoa(listenPort), "-s", "testkey")
	st = waitFor("node 1 layer 2", 10*time.Second, func(st stowawayStatus) bool {
		return len(st.Nodes) == 2
	})
	var n1 *stowawayNode
	for i := range st.Nodes {
		if st.Nodes[i].ID == 1 {
			n1 = &st.Nodes[i]
		}
	}
	if n1 == nil || n1.ParentID != 0 || n1.Layer != 2 {
		t.Fatalf("node1 should be child of 0 at layer 2: %+v", st.Nodes)
	}

	// 层级命令提示。
	hint, err := mgr.Hint(stowawayHintRequest{Asset: agentName, NodeID: func() *int { v := 0; return &v }(), ListenPort: 20001})
	if err != nil {
		t.Fatalf("Hint node0: %v", err)
	}
	if hint.Layer != 2 || len(hint.AdminSteps) != 4 || !strings.Contains(hint.AgentCommand, "-c 127.0.0.1:20001") {
		t.Fatalf("unexpected hint: %+v", hint)
	}

	// SOCKS / forward / backward 与状态解析。
	if sout, err := mgr.NodeSocks(0, "127.0.0.1:"+strconv.Itoa(freeFileServerPort(t)), "u1", "p1"); err != nil {
		t.Fatalf("NodeSocks: %v out=%s", err, sout)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen forward target: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if out, err := mgr.NodeForward(0, freeFileServerPort(t), ln.Addr().String()); err != nil {
		t.Fatalf("NodeForward: %v out=%s", err, out)
	}
	if _, err := mgr.NodeBackward(0, 19001, 22); err != nil {
		t.Fatalf("NodeBackward: %v", err)
	}
	nst, raw, err := mgr.NodeStatus(0)
	if err != nil {
		t.Fatalf("NodeStatus: %v raw=%s", err, raw)
	}
	if !nst.Socks.Running || len(nst.Backwards) != 1 || len(nst.Forwards) != 1 {
		t.Fatalf("unexpected node status: %+v raw=%s", nst, raw)
	}
	if out, err := mgr.NodeStopSocks(0); err != nil {
		t.Fatalf("NodeStopSocks: %v out=%s", err, out)
	}
	if out, err := mgr.NodeStopForward(0); err != nil {
		t.Fatalf("NodeStopForward: %v out=%s", err, out)
	}
	if out, err := mgr.NodeStopBackward(0); err != nil {
		t.Fatalf("NodeStopBackward: %v out=%s", err, out)
	}
	toolSocksPort := freeFileServerPort(t)
	if res, err := s.toolStowawayNode().Call(toolCtx, json.RawMessage(fmt.Sprintf(`{"action":"socks_start","node_id":0,"listen_addr":"127.0.0.1:%d"}`, toolSocksPort)), nil); err != nil || res.IsError || !strings.Contains(res.Flatten(), "socks5://127.0.0.1:") {
		t.Fatalf("tool stowaway_node socks_start: err=%v res=%s", err, res.Flatten())
	}
	if res, err := s.toolStowawayNode().Call(toolCtx, json.RawMessage(`{"action":"socks_stop","node_id":0}`), nil); err != nil || res.IsError {
		t.Fatalf("tool stowaway_node socks_stop: err=%v res=%s", err, res.Flatten())
	}

	// upload / download。
	dir := t.TempDir()
	src := filepath.Join(dir, "upload.txt")
	if err := os.WriteFile(src, []byte("hello-stowaway-transfer\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	remote := strings.ReplaceAll(filepath.Join(dir, "remote.txt"), "\\", "/")
	if _, err := mgr.NodeUpload(0, src, remote); err != nil {
		t.Fatalf("NodeUpload: %v", err)
	}
	got, err := os.ReadFile(filepath.FromSlash(remote))
	if err != nil || string(got) != "hello-stowaway-transfer\n" {
		t.Fatalf("uploaded file mismatch: %q err=%v", got, err)
	}
	local := filepath.Join(dir, "downloaded.txt")
	if out, err := mgr.NodeDownload(0, remote, local); err != nil {
		t.Fatalf("NodeDownload: %v out=%s", err, out)
	}
	gotDown, err := os.ReadFile(local)
	if err != nil || string(gotDown) != "hello-stowaway-transfer\n" {
		t.Fatalf("downloaded file mismatch: %q err=%v", gotDown, err)
	}

	// 第二层节点上传到目录路径：以 / 结尾或以已存在目录（无结尾斜杠）作为远程路径时，
	// 应自动拼接上传文件名，而不是让 Stowaway 直接把目录当文件创建而失败。
	uploadDir := filepath.Join(dir, "layer2")
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		t.Fatal(err)
	}
	uploadDirSlash := strings.TrimSuffix(strings.ReplaceAll(uploadDir, "\\", "/"), "/") + "/"
	payload := []byte("layer2-upload-content\n")
	for _, tc := range []struct {
		name       string
		remotePath string
	}{
		{name: "trailing-slash-dir", remotePath: uploadDirSlash},
		{name: "existing-dir-without-slash", remotePath: strings.TrimSuffix(uploadDirSlash, "/")},
	} {
		fileName := "Fscan-" + tc.name + ".bin"
		req := newStowawayUploadRequest(t, 1, fileName, tc.remotePath, payload)
		rec := httptest.NewRecorder()
		s.stowawayNodeUploadHandler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: upload code=%d body=%s", tc.name, rec.Code, rec.Body.String())
		}
		res := stowawayDecode[stowawayUploadResult](t, rec)
		wantRemote := uploadDirSlash + fileName
		if !res.OK || res.RemotePath != wantRemote {
			t.Fatalf("%s: result=%+v want remote=%s", tc.name, res, wantRemote)
		}
		got, err := os.ReadFile(filepath.FromSlash(wantRemote))
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("%s: uploaded content mismatch got=%q err=%v", tc.name, got, err)
		}
	}

	// 让第二层节点下线，拓扑应只剩 node 0。
	if out, err := mgr.NodeShutdown(1); err != nil {
		t.Fatalf("NodeShutdown: %v out=%s", err, out)
	}
	st = waitFor("node1 offline", 10*time.Second, func(st stowawayStatus) bool {
		return len(st.Nodes) == 1 && st.Nodes[0].ID == 0
	})
	_ = st
}
