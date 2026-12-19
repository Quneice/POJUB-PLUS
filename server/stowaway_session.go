package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	errStowawayNotRunning   = errors.New("Stowaway Admin 未运行")
	errStowawayNotConnected = errors.New("Stowaway Admin 尚未收到 Agent 连接")
)

type stowawayPromptKind int

const (
	stowawayPromptNone stowawayPromptKind = iota
	stowawayPromptAdmin
	stowawayPromptNode
)

func parseStowawayPromptLine(line string) (stowawayPromptKind, int) {
	t := strings.TrimSpace(line)
	if t == "(admin) >>" {
		return stowawayPromptAdmin, -1
	}
	if strings.HasPrefix(t, "(node ") && strings.HasSuffix(t, ") >>") {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(t, "(node "), ") >>"))
		if id, err := strconv.Atoi(inner); err == nil {
			return stowawayPromptNode, id
		}
	}
	return stowawayPromptNone, -1
}

func stowawayPromptCond(kind stowawayPromptKind, nodeID int) func(cur string) bool {
	prefix := ""
	switch kind {
	case stowawayPromptAdmin:
		prefix = "(admin) >> "
	case stowawayPromptNode:
		if nodeID >= 0 {
			prefix = fmt.Sprintf("(node %d) >> ", nodeID)
		} else {
			prefix = "(node "
		}
	}
	return func(cur string) bool {
		if k, id := parseStowawayPromptLine(cur); k == kind {
			if kind != stowawayPromptNode || nodeID < 0 || id == nodeID {
				return true
			}
		}
		// 进度条收尾/异步日志可能粘连在提示符后，允许前缀匹配。
		if prefix != "" && strings.HasPrefix(cur, prefix) {
			return true
		}
		return false
	}
}

// condMached 检查当前行或新提交的“纯提示符行”是否满足 cond。
// 异步事件（如 Node X is offline!）会把刚渲染的提示符行顶成已提交行，
// 只检查当前行会错过它。
func (s *stowawaySession) condMatched(start int, cond func(string) bool) bool {
	if cond(strings.TrimSpace(s.term.CurrentLine())) {
		return true
	}
	for _, raw := range s.term.LinesFrom(start) {
		t := strings.TrimSpace(raw)
		if k, _ := parseStowawayPromptLine(t); k != stowawayPromptNone && cond(t) {
			return true
		}
	}
	return false
}

func stowawayRandomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// stowawaySession 驱动一个已启动的 Stowaway admin 伪终端进程，串行化控制台命令，
// 解析节点拓扑与命令输出。所有控制台交互都在 opMu 保护下执行。
type stowawaySession struct {
	proc      stowawayProcess
	term      *stowawayTerminal
	cfg       stowawayConfig
	startedAt time.Time
	readDone  chan struct{}
	closeOnce sync.Once

	opMu sync.Mutex
	// panelKind / panelNode / shellActive 记录控制台当前所处面板，避免异步事件
	// （如 New node online!）覆盖提示符行后无法识别当前状态。受 opMu 保护。
	panelKind   stowawayPromptKind
	panelNode   int
	shellActive bool
	// shellPending 标记上一条 shell 命令超时后仍在目标主机运行（可能仍在输出或等待输入）。
	// 此时控制台仍停留在 shell 子会话中，禁止再向其中写 exit/back 等清理命令。
	shellPending       bool
	shellPendingNode   int
	shellPendingMarker string
	shellPendingHist   int

	stateMu       sync.RWMutex
	nodes         []stowawayNode
	topologyDirty bool
	eventCursor   int
}

func newStowawaySession(proc stowawayProcess, cfg stowawayConfig) *stowawaySession {
	s := &stowawaySession{
		proc:      proc,
		term:      newStowawayTerminal(stowawayConsoleCols),
		cfg:       normalizeStowawayConfig(cfg),
		startedAt: time.Now(),
		readDone:  make(chan struct{}),
	}
	go func() {
		defer close(s.readDone)
		buf := make([]byte, 4096)
		for {
			n, err := proc.Read(buf)
			if n > 0 {
				s.term.Feed(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *stowawaySession) PID() int {
	if s == nil || s.proc == nil {
		return 0
	}
	return s.proc.PID()
}

func (s *stowawaySession) StartedAt() time.Time { return s.startedAt }

func (s *stowawaySession) Config() stowawayConfig { return s.cfg }

func (s *stowawaySession) Exited() bool {
	select {
	case <-s.proc.Exited():
		return true
	default:
		return false
	}
}

func (s *stowawaySession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.proc.Close()
	})
	return err
}

func (s *stowawaySession) ConsoleLines(limit int) []string {
	lines := s.term.ScreenLines(limit)
	if lines == nil {
		return []string{}
	}
	return lines
}

func (s *stowawaySession) AllScreenText() string { return s.term.AllText() }

func (s *stowawaySession) ConsoleReady() bool {
	if k, _ := parseStowawayPromptLine(s.term.CurrentLine()); k != stowawayPromptNone {
		return true
	}
	for _, l := range s.term.LinesFrom(0) {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "(admin) >>") {
			return true
		}
		if k, _ := parseStowawayPromptLine(t); k != stowawayPromptNone {
			return true
		}
	}
	return false
}

func (s *stowawaySession) consoleWaitingFirstNode() bool {
	waiting := false
	for _, l := range s.term.LinesFrom(0) {
		t := strings.TrimSpace(l)
		if strings.Contains(t, "Waiting for new connection") {
			waiting = true
		}
		if strings.Contains(t, "Connection from node") || strings.Contains(t, "Node id is") {
			return false
		}
		if k, _ := parseStowawayPromptLine(t); k != stowawayPromptNone {
			return false
		}
	}
	return waiting
}

func (s *stowawaySession) tailText(n int) string {
	lines := s.term.ScreenLines(n)
	var kept []string
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		kept = append(kept, l)
	}
	return strings.Join(kept, " | ")
}

func (s *stowawaySession) waitUntil(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return true
		}
		select {
		case <-s.proc.Exited():
			return cond()
		default:
		}
		if time.Now().After(deadline) {
			return cond()
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *stowawaySession) writeRaw(text string) error {
	if _, err := s.proc.Write([]byte(text)); err != nil {
		return fmt.Errorf("写入 Stowaway 控制台失败: %w", err)
	}
	return nil
}

func (s *stowawaySession) echoSeen(start int, line string) bool {
	cmd := strings.TrimSpace(line)
	if cmd == "" {
		return true
	}
	for _, raw := range s.term.LinesFrom(start) {
		t := strings.TrimSpace(raw)
		if t == cmd || strings.HasSuffix(t, ">> "+cmd) {
			return true
		}
	}
	return false
}

// sendCommandExpect 写入一行 go-prompt / shell 命令，等待回显行已被提交且当前行满足 cond。
func (s *stowawaySession) sendCommandExpect(line string, timeout time.Duration, cond func(cur string) bool) ([]string, error) {
	start := s.term.HistoryLen()
	if err := s.writeRaw(line + "\r"); err != nil {
		return nil, err
	}
	ok := s.waitUntil(timeout, func() bool {
		if !s.echoSeen(start, line) {
			return false
		}
		return s.condMatched(start, cond)
	})
	lines := s.term.LinesFrom(start)
	if !ok {
		if s.Exited() {
			return lines, fmt.Errorf("Stowaway Admin 进程已退出: %s", s.tailText(4))
		}
		return lines, fmt.Errorf("等待控制台响应超时（%s）: %s", line, s.tailText(3))
	}
	return lines, nil
}

// sendInteractive 写入需要应答的交互提示（如 y/n、端口），并要求已产生新的提交行。
func (s *stowawaySession) sendInteractive(input string, timeout time.Duration, cond func(cur string) bool) error {
	start := s.term.HistoryLen()
	if err := s.writeRaw(input + "\r"); err != nil {
		return err
	}
	ok := s.waitUntil(timeout, func() bool {
		if s.term.HistoryLen() <= start {
			return false
		}
		return s.condMatched(start, cond)
	})
	if !ok {
		if s.Exited() {
			return fmt.Errorf("Stowaway Admin 进程已退出: %s", s.tailText(4))
		}
		return fmt.Errorf("等待交互提示超时（输入 %s）: %s", input, s.tailText(3))
	}
	return nil
}

// stowawayStripEcho 去掉命令回显行，返回之后的输出行。
func stowawayStripEcho(lines []string, command string) []string {
	cmd := strings.TrimSpace(command)
	for i, raw := range lines {
		t := strings.TrimSpace(raw)
		if t == cmd || strings.HasSuffix(t, ">> "+cmd) {
			if i+1 < len(lines) {
				return lines[i+1:]
			}
			return nil
		}
	}
	return lines
}

func stowawayOutputError(lines []string) string {
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(t, "[*] Error:"):
			return strings.TrimSpace(strings.TrimPrefix(t, "[*] Error:"))
		case t == "[*] Format error!":
			return "命令格式错误"
		case t == "[*] Unknown Command!":
			return "未知命令"
		}
	}
	return ""
}

func stowawayLinesContain(lines []string, substr string) bool {
	if substr == "" {
		return true
	}
	for _, l := range lines {
		if strings.Contains(l, substr) {
			return true
		}
	}
	return false
}

func (s *stowawaySession) MarkTopologyDirty() {
	s.stateMu.Lock()
	s.topologyDirty = true
	s.stateMu.Unlock()
}

func (s *stowawaySession) scanEventsLocked() {
	lines := s.term.LinesFrom(s.eventCursor)
	if len(lines) == 0 {
		return
	}
	s.eventCursor += len(lines)
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(t, "[*] Connection from node ") && strings.Contains(t, "Node id is"):
			s.topologyDirty = true
		case strings.HasPrefix(t, "[*] New node online! Node id is"):
			s.topologyDirty = true
		case strings.HasPrefix(t, "[*] Node ") && strings.HasSuffix(t, " is offline!"):
			s.topologyDirty = true
		}
	}
}

func (s *stowawaySession) ScanEvents() {
	s.stateMu.Lock()
	s.scanEventsLocked()
	s.stateMu.Unlock()
}

func (s *stowawaySession) TopologyDirty() bool {
	s.ScanEvents()
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.topologyDirty
}

func (s *stowawaySession) Nodes() []stowawayNode {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	out := make([]stowawayNode, len(s.nodes))
	for i, n := range s.nodes {
		cp := n
		cp.Children = append([]int(nil), n.Children...)
		if cp.Children == nil {
			cp.Children = []int{}
		}
		out[i] = cp
	}
	return out
}

func (s *stowawaySession) setNodes(nodes []stowawayNode) {
	s.stateMu.Lock()
	s.nodes = nodes
	s.topologyDirty = false
	s.stateMu.Unlock()
}

// RefreshTopology 读取 detail/topo 刷新节点图。blocking=false 时若控制台正忙则跳过。
func (s *stowawaySession) RefreshTopology(blocking bool) error {
	if blocking {
		s.opMu.Lock()
	} else if !s.opMu.TryLock() {
		return nil
	}
	defer s.opMu.Unlock()
	return s.refreshTopologyLocked()
}

func (s *stowawaySession) refreshTopologyLocked() error {
	if err := s.ensureAdminLocked(2 * time.Second); err != nil {
		if errors.Is(err, errStowawayNotConnected) {
			s.setNodes(nil)
			return nil
		}
		return err
	}
	detailLines, err := s.sendCommandExpect("detail", 8*time.Second, stowawayPromptCond(stowawayPromptAdmin, -1))
	if err != nil {
		return err
	}
	topoLines, err := s.sendCommandExpect("topo", 8*time.Second, stowawayPromptCond(stowawayPromptAdmin, -1))
	if err != nil {
		return err
	}
	details := parseStowawayDetail(stowawayStripEcho(detailLines, "detail"))
	children := parseStowawayTopo(stowawayStripEcho(topoLines, "topo"))
	s.setNodes(buildStowawayNodes(details, children))
	return nil
}

// sendBackRawExpectAdminLocked 在节点面板（或提示符被异步输出覆盖时）发送 back 并等待 Admin 提示符。
func (s *stowawaySession) sendBackRawExpectAdminLocked(timeout time.Duration) bool {
	start := s.term.HistoryLen()
	_ = s.writeRaw("back\r")
	ok := s.waitUntil(timeout, func() bool {
		return s.condMatched(start, stowawayPromptCond(stowawayPromptAdmin, -1))
	})
	if ok {
		s.panelKind = stowawayPromptAdmin
		s.panelNode = -1
		s.shellActive = false
	}
	return ok
}

// shellPromptFromOutput 在当前行或 shell 命令之后新提交的最近行里寻找 shell 提示符。
// 部分 Linux 子节点（多级跳转 / 自带 pty 的 agent）会把提示符作为已提交行输出，
// 只检查 CurrentLine 会一直等到超时，进而把后续 back 命令误发进 shell。
func (s *stowawaySession) shellPromptFromOutput(sinceHist int) string {
	if cur := strings.TrimSpace(s.term.CurrentLine()); shellPromptLikely(cur) {
		return cur
	}
	lines := s.term.LinesFrom(sinceHist)
	checked := 0
	for i := len(lines) - 1; i >= 0 && checked < 6; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		checked++
		if shellPromptLikely(t) {
			return t
		}
	}
	return ""
}

// lastShellCandidateLine 返回 shell 启动后最近一条像交互式提示符/输出的非噪声行，
// 用于提示符格式特殊（如后接空格/被换行吞掉）时的静默兜底。
func (s *stowawaySession) lastShellCandidateLine(sinceHist int) string {
	isNoise := func(t string) bool {
		if t == "" {
			return true
		}
		if strings.HasPrefix(t, "[*]") || strings.HasPrefix(t, "(node ") || strings.HasPrefix(t, "(admin) >>") || t == "(admin) >>" {
			return true
		}
		if strings.HasPrefix(t, "bash:") || strings.HasPrefix(t, "sh:") || strings.HasPrefix(t, "zsh:") {
			return true
		}
		if strings.Contains(t, "Waiting for response") {
			return true
		}
		return false
	}
	if cur := strings.TrimSpace(s.term.CurrentLine()); !isNoise(cur) {
		return cur
	}
	lines := s.term.LinesFrom(sinceHist)
	for i := len(lines) - 1; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if isNoise(t) {
			continue
		}
		return t
	}
	return ""
}

func (s *stowawaySession) ensureAdminLocked(timeout time.Duration) error {
	if s.shellPending {
		if err := s.recoverPendingShellLocked(); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		curTrim := strings.TrimSpace(s.term.CurrentLine())
		kind, _ := parseStowawayPromptLine(curTrim)
		if kind == stowawayPromptAdmin {
			s.panelKind = stowawayPromptAdmin
			s.panelNode = -1
			s.shellActive = false
			return nil
		}
		if kind == stowawayPromptNode {
			if s.sendBackRawExpectAdminLocked(4 * time.Second) {
				return nil
			}
			if s.Exited() {
				return errStowawayNotRunning
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("等待 Stowaway 控制台就绪超时: %s", s.tailText(3))
			}
			time.Sleep(15 * time.Millisecond)
			continue
		}
		// 处于 shell 会话（包括提示符被换行/已提交行吞掉的 Linux 节点）：先退出 shell。
		if s.shellActive || shellPromptLikely(curTrim) {
			_ = s.writeRaw("exit\r")
			time.Sleep(250 * time.Millisecond)
			s.term.ResetCurrentLine()
			s.shellActive = false
			s.panelKind = stowawayPromptNode
			if time.Now().After(deadline) {
				return fmt.Errorf("Stowaway 仍处于 shell 会话中: %s", s.tailText(3))
			}
			time.Sleep(15 * time.Millisecond)
			continue
		}
		// 异步输出（例如新节点上线）可能覆盖当前提示符行；go-prompt 仍停留在
		// 上次确认的面板，直接下一条命令即可重新绘制提示符。
		if s.panelKind == stowawayPromptAdmin {
			return nil
		}
		if s.panelKind == stowawayPromptNode {
			if s.sendBackRawExpectAdminLocked(4 * time.Second) {
				return nil
			}
			if s.Exited() {
				return errStowawayNotRunning
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("等待 Stowaway 控制台就绪超时: %s", s.tailText(3))
			}
			time.Sleep(15 * time.Millisecond)
			continue
		}
		if s.Exited() {
			return errStowawayNotRunning
		}
		if s.consoleWaitingFirstNode() {
			return errStowawayNotConnected
		}
		// 控制台已经收到过 Agent 连接，但当前行没有可识别的提示符：常见原因为
		// 异步事件（如 "[*] New node online! Node id is 1"、"Node X is reonline!"、
		// "Peer node seems offline!"）覆盖/清空了 go-prompt 的提示符行，且 go-prompt
		// 在下次输入前不会重绘。此时控制台仍停留在 admin 主面板，发送下一条命令会
		// 触发 prompt 重绘并正常执行；把面板标记为 admin 后继续，避免刷新拓扑永久超时。
		s.panelKind = stowawayPromptAdmin
		s.panelNode = -1
		s.shellActive = false
		return nil
	}
}

func (s *stowawaySession) enterNodeLocked(id int) error {
	if err := s.ensureAdminLocked(3 * time.Second); err != nil {
		return err
	}
	_, err := s.sendCommandExpect(fmt.Sprintf("use %d", id), 6*time.Second, stowawayPromptCond(stowawayPromptNode, id))
	if err != nil {
		return fmt.Errorf("进入节点 %d 失败: %w", id, err)
	}
	s.panelKind = stowawayPromptNode
	s.panelNode = id
	return nil
}

// leaveNodeToAdminLocked 从节点面板或 shell 恢复到 Admin 主面板。
// 关键：确认 shell 时先退出 shell（清空旧的 shell 提示符残留），再发送 back；
// 若 back 被 shell 当命令执行则中断并 exit 后重试，避免反复向 shell 注入 back。
func (s *stowawaySession) leaveNodeToAdminLocked() error {
	exitedOnce := false
	for attempt := 0; attempt < 4; attempt++ {
		curTrim := strings.TrimSpace(s.term.CurrentLine())
		kind, _ := parseStowawayPromptLine(curTrim)
		if kind == stowawayPromptAdmin {
			s.panelKind = stowawayPromptAdmin
			s.panelNode = -1
			s.shellActive = false
			return nil
		}
		if kind == stowawayPromptNode {
			if s.sendBackRawExpectAdminLocked(4 * time.Second) {
				return nil
			}
			// back 未生效：若像是 shell 仍在运行（输出 command not found 或当前行是 shell 提示符），退出 shell 后重试。
			if s.shellActive || shellPromptLikely(curTrim) || strings.Contains(s.term.AllText(), "command not found") || strings.Contains(s.term.AllText(), "not recognized") {
				_ = s.writeRaw("\x03")
				time.Sleep(120 * time.Millisecond)
				_ = s.writeRaw("exit\r")
				time.Sleep(200 * time.Millisecond)
				s.term.ResetCurrentLine()
				s.shellActive = false
				s.panelKind = stowawayPromptNode
				exitedOnce = true
				continue
			}
			return fmt.Errorf("无法返回 Stowaway Admin 控制台: %s", s.tailText(3))
		}
		if (s.shellActive || shellPromptLikely(curTrim)) && !exitedOnce {
			_ = s.writeRaw("exit\r")
			time.Sleep(250 * time.Millisecond)
			s.term.ResetCurrentLine()
			s.shellActive = false
			s.panelKind = stowawayPromptNode
			exitedOnce = true
			continue
		}
		// 未知面板（例如 shell 退出后提示符尚未重绘）：直接 back；失败则中断/退出 shell 后重试。
		start := s.term.HistoryLen()
		if s.sendBackRawExpectAdminLocked(3 * time.Second) {
			return nil
		}
		lines := s.term.LinesFrom(start)
		if stowawayLinesContain(lines, "command not found") || stowawayLinesContain(lines, "not recognized") ||
			stowawayLinesContain(lines, "不是内部或外部命令") || s.shellActive || shellPromptLikely(curTrim) {
			_ = s.writeRaw("\x03")
			time.Sleep(120 * time.Millisecond)
			_ = s.writeRaw("exit\r")
			time.Sleep(200 * time.Millisecond)
			s.term.ResetCurrentLine()
			s.shellActive = false
			s.panelKind = stowawayPromptNode
			exitedOnce = true
			continue
		}
		// 可能只是提示符被异步事件覆盖且 go-prompt 已回退到 admin；再观察一次。
		if attempt >= 2 {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	curTrim := strings.TrimSpace(s.term.CurrentLine())
	if k, _ := parseStowawayPromptLine(curTrim); k == stowawayPromptAdmin {
		s.panelKind = stowawayPromptAdmin
		s.panelNode = -1
		s.shellActive = false
		return nil
	}
	return fmt.Errorf("无法返回 Stowaway Admin 控制台: %s", s.tailText(3))
}

func (s *stowawaySession) withNodeLocked(id int, fn func() (string, error)) (string, error) {
	if err := s.enterNodeLocked(id); err != nil {
		return "", err
	}
	out, opErr := fn()
	leaveErr := s.leaveNodeToAdminLocked()
	if opErr != nil {
		return out, opErr
	}
	return out, leaveErr
}

// runAtNodeLocked 在节点面板执行一条 go-prompt 命令并等待返回节点提示符。
func (s *stowawaySession) runAtNodeLocked(id int, line string, timeout time.Duration) ([]string, error) {
	lines, err := s.sendCommandExpect(line, timeout, stowawayPromptCond(stowawayPromptNode, id))
	if err != nil {
		return lines, err
	}
	return stowawayStripEcho(lines, line), nil
}

func stowawayCheckResult(lines []string, expect string, failHint string) error {
	if msg := stowawayOutputError(lines); msg != "" {
		return errors.New(msg)
	}
	if expect != "" && !stowawayLinesContain(lines, expect) {
		detail := failHint
		if detail == "" {
			detail = "命令未返回预期结果"
		}
		return fmt.Errorf("%s: %s", detail, stowawayLastNonEmpty(lines))
	}
	return nil
}

func stowawayLastNonEmpty(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" || t == "(admin) >>" {
			continue
		}
		if strings.HasPrefix(t, "(node ") && strings.HasSuffix(t, ") >>") {
			continue
		}
		return t
	}
	return ""
}

// nodeCommand 执行一次普通节点命令，返回输出（trim 后）与错误。
func (s *stowawaySession) nodeCommand(id int, line string, expect string, timeout time.Duration, markDirty bool) (string, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var outLines []string
	_, err := s.withNodeLocked(id, func() (string, error) {
		lines, err := s.runAtNodeLocked(id, line, timeout)
		outLines = lines
		if err != nil {
			return "", err
		}
		return "", stowawayCheckResult(lines, expect, "")
	})
	if markDirty {
		s.MarkTopologyDirty()
	}
	return strings.Join(outLines, "\n"), err
}

func (s *stowawaySession) NodeMemo(id int, memo string) (string, error) {
	memo = strings.TrimSpace(memo)
	if memo == "" {
		return s.nodeCommand(id, "delmemo", "Memo deleted", 10*time.Second, true)
	}
	return s.nodeCommand(id, "addmemo "+memo, "Memo added", 10*time.Second, true)
}

func (s *stowawaySession) NodeConnect(id int, addr string) (string, error) {
	return s.nodeCommand(id, "connect "+addr, "New node online!", 20*time.Second, true)
}

func (s *stowawaySession) NodeSocks(id int, listenAddr, username, password string) (string, error) {
	parts := []string{"socks", listenAddr}
	if username != "" {
		parts = append(parts, username)
		if password != "" {
			parts = append(parts, password)
		}
	}
	return s.nodeCommand(id, strings.Join(parts, " "), "Socks start successfully!", 15*time.Second, false)
}

func (s *stowawaySession) NodeForward(id int, lport int, remoteAddr string) (string, error) {
	return s.nodeCommand(id, fmt.Sprintf("forward %d %s", lport, remoteAddr), "Forward start successfully!", 20*time.Second, false)
}

func (s *stowawaySession) NodeBackward(id int, rport, lport int) (string, error) {
	return s.nodeCommand(id, fmt.Sprintf("backward %d %d", rport, lport), "Backward start successfully!", 20*time.Second, false)
}

func (s *stowawaySession) NodeShutdown(id int) (string, error) {
	return s.nodeCommand(id, "shutdown", "", 10*time.Second, true)
}

func (s *stowawaySession) NodeListen(id int, mode int, addr string) (string, error) {
	if mode == 0 {
		mode = 1
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var allLines []string
	_, err := s.withNodeLocked(id, func() (string, error) {
		start := s.term.HistoryLen()
		lines, err := s.sendCommandExpect("listen", 6*time.Second, func(cur string) bool {
			return strings.Contains(cur, "Please choose the mode")
		})
		_ = lines
		if err != nil {
			return "", err
		}
		nodePrompt := stowawayPromptCond(stowawayPromptNode, id)
		if mode == 1 {
			if err := s.sendInteractive("1", 5*time.Second, func(cur string) bool {
				return strings.Contains(cur, "Please input the [ip:]<port>")
			}); err != nil {
				allLines = s.term.LinesFrom(start)
				return "", err
			}
			if err := s.sendInteractive(addr, 15*time.Second, nodePrompt); err != nil {
				allLines = s.term.LinesFrom(start)
				return "", err
			}
		} else {
			if err := s.sendInteractive(strconv.Itoa(mode), 15*time.Second, nodePrompt); err != nil {
				allLines = s.term.LinesFrom(start)
				return "", err
			}
		}
		allLines = s.term.LinesFrom(start)
		return "", stowawayCheckResult(allLines, "Node is listening on", "开启监听失败")
	})
	return strings.Join(allLines, "\n"), err
}

// stopServiceLocked 处理 stopsocks / stopforward / stopbackward 的 y/n 与索引选择交互。
func (s *stowawaySession) stopServiceLocked(id int, command, confirmPrompt, choosePrompt, successText, notRunningText string) (string, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var allLines []string
	_, err := s.withNodeLocked(id, func() (string, error) {
		start := s.term.HistoryLen()
		nodePrompt := stowawayPromptCond(stowawayPromptNode, id)
		_, err := s.sendCommandExpect(command, 6*time.Second, func(cur string) bool {
			if nodePrompt(cur) {
				return true
			}
			if confirmPrompt != "" && strings.Contains(cur, confirmPrompt) {
				return true
			}
			return false
		})
		if err != nil {
			return "", err
		}
		cur := strings.TrimSpace(s.term.CurrentLine())
		if confirmPrompt != "" && strings.Contains(cur, confirmPrompt) {
			if err := s.sendInteractive("y", 6*time.Second, func(c string) bool {
				if nodePrompt(c) {
					return true
				}
				if choosePrompt != "" && strings.Contains(c, choosePrompt) {
					return true
				}
				return false
			}); err != nil {
				allLines = s.term.LinesFrom(start)
				return "", err
			}
			if choosePrompt != "" && strings.Contains(strings.TrimSpace(s.term.CurrentLine()), choosePrompt) {
				// Stowaway 的停止映射索引存在 0 基偏差，0 = All 是唯一稳定可用的关闭选项。
				if err := s.sendInteractive("0", 10*time.Second, nodePrompt); err != nil {
					allLines = s.term.LinesFrom(start)
					return "", err
				}
			}
		}
		allLines = s.term.LinesFrom(start)
		if notRunningText != "" && stowawayLinesContain(allLines, notRunningText) {
			return "", errors.New(notRunningText)
		}
		return "", stowawayCheckResult(allLines, successText, "停止服务失败")
	})
	return strings.Join(allLines, "\n"), err
}

func (s *stowawaySession) NodeStopSocks(id int) (string, error) {
	return s.stopServiceLocked(id, "stopsocks", "shutdown socks?(y/n):", "", "Socks service has been closed successfully!", "isn't running")
}

func (s *stowawaySession) NodeStopForward(id int) (string, error) {
	return s.stopServiceLocked(id, "stopforward", "shutdown forward?(y/n):", "Please choose one to close:", "Forward service has been closed successfully!", "Forward service isn't running!")
}

func (s *stowawaySession) NodeStopBackward(id int) (string, error) {
	return s.stopServiceLocked(id, "stopbackward", "shutdown backward?(y/n):", "Please choose one to close:", "Backward service has been closed successfully!", "Backward service isn't running!")
}

func (s *stowawaySession) NodeStatus(id int) (stowawayNodeStatus, string, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var outLines []string
	_, err := s.withNodeLocked(id, func() (string, error) {
		lines, err := s.runAtNodeLocked(id, "status", 10*time.Second)
		outLines = lines
		if err != nil {
			return "", err
		}
		return "", stowawayCheckResult(lines, "", "")
	})
	if err != nil {
		return stowawayNodeStatus{Forwards: []stowawayForwardEntry{}, Backwards: []stowawayBackwardEntry{}}, strings.Join(outLines, "\n"), err
	}
	return parseStowawayNodeStatus(outLines), strings.Join(outLines, "\n"), nil
}

// transferCommand 执行 upload/download 并等待传输完成。
// 进度条收尾可能与 go-prompt 提示符重绘竞争，因此除了提示符外也把出现
// 100.00% 视为传输完成，随后由 leaveNodeToAdminLocked 的下一条命令重新同步提示符。
func (s *stowawaySession) transferCommand(id int, line, expect string, timeout time.Duration) (string, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var outLines []string
	_, err := s.withNodeLocked(id, func() (string, error) {
		start := s.term.HistoryLen()
		if err := s.writeRaw(line + "\r"); err != nil {
			return "", err
		}
		nodeCond := stowawayPromptCond(stowawayPromptNode, id)
		deadline := time.Now().Add(timeout)
		done := false
		for time.Now().Before(deadline) {
			if s.Exited() {
				break
			}
			if s.echoSeen(start, line) {
				if s.condMatched(start, nodeCond) {
					done = true
					break
				}
				recent := strings.Join(s.term.ScreenLines(80), "\n")
				if strings.Contains(recent, "100.00%") {
					time.Sleep(120 * time.Millisecond)
					done = true
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		outLines = stowawayStripEcho(s.term.LinesFrom(start), line)
		if !done {
			if s.Exited() {
				return "", fmt.Errorf("Stowaway Admin 进程已退出")
			}
			return "", fmt.Errorf("等待文件传输完成超时: %s", s.tailText(3))
		}
		if msg := stowawayOutputError(outLines); msg != "" {
			return "", errors.New(msg)
		}
		if expect != "" && !stowawayLinesContain(outLines, expect) {
			return "", fmt.Errorf("传输失败: %s", stowawayLastNonEmpty(outLines))
		}
		return "", nil
	})
	return strings.Join(outLines, "\n"), err
}

func (s *stowawaySession) NodeUpload(id int, localPath, remotePath string) (string, error) {
	return s.transferCommand(id, fmt.Sprintf("upload %s %s", localPath, remotePath), "File transmitting", 180*time.Second)
}

func (s *stowawaySession) NodeDownload(id int, remotePath, localPath string) (string, error) {
	out, err := s.transferCommand(id, fmt.Sprintf("download %s %s", remotePath, localPath), "File transmitting", 180*time.Second)
	if err != nil {
		// 有些失败场景不进入传输阶段，只返回错误文本。
		if strings.Contains(err.Error(), "传输失败") && (strings.Contains(err.Error(), "no such file") ||
			strings.Contains(err.Error(), "No such file") || strings.Contains(err.Error(), "系统找不到") ||
			strings.Contains(err.Error(), "failed") || strings.Contains(err.Error(), "Failed")) {
			return out, errors.New("下载失败: " + stowawayLastNonEmpty(strings.Split(out, "\n")))
		}
		return out, err
	}
	return out, nil
}

func shellPromptLikely(cur string) bool {
	if cur == "" || strings.HasPrefix(cur, "[*]") {
		return false
	}
	if k, _ := parseStowawayPromptLine(cur); k != stowawayPromptNone {
		return false
	}
	if strings.HasSuffix(cur, "Waiting for response.....") {
		return false
	}
	last := cur[len(cur)-1]
	return last == '>' || last == '$' || last == '#' || last == '%'
}

// stowawayExecDefaultTimeout 是节点 shell 命令的默认超时时间。
// 需要适配 fscan 扫描 /24 网段等长耗时命令，旧值 35s 会过早中断并打乱控制台状态。
const stowawayExecDefaultTimeout = 30 * time.Minute

// NodeExec 通过 Stowaway 的 shell 子会话执行一条命令并返回输出（默认超时 30 分钟）。
func (s *stowawaySession) NodeExec(id int, command string) (string, error) {
	return s.NodeExecTimeout(id, command, stowawayExecDefaultTimeout)
}

// exitShellLocked 发送 exit 退出 Stowaway shell 子会话，尽量等待节点提示符重绘。
func (s *stowawaySession) exitShellLocked(nodeID int) {
	_ = s.writeRaw("exit\r")
	s.waitUntil(800*time.Millisecond, func() bool {
		k, nid := parseStowawayPromptLine(strings.TrimSpace(s.term.CurrentLine()))
		return k == stowawayPromptNode && nid == nodeID
	})
	// shell 退出后旧 shell 提示符可能残留，清空当前行以免被误判仍在 shell 中。
	s.term.ResetCurrentLine()
	s.shellActive = false
	s.panelKind = stowawayPromptNode
	s.panelNode = nodeID
}

func (s *stowawaySession) pendingShellFinishedLocked() bool {
	if !s.shellPending {
		return false
	}
	for _, l := range s.term.LinesFrom(s.shellPendingHist) {
		if strings.TrimSpace(l) == s.shellPendingMarker {
			return true
		}
	}
	return false
}

// recoverPendingShellLocked 处理上一次超时遗留的 shell 命令：
//   - 命令仍在运行：返回错误，调用方不得再向控制台写入任何内容；
//   - 命令已结束（标记行已出现）：退出 shell 回到节点面板并清除 pending，
//     由后续全局逻辑发送 back 返回 Admin 控制台。
func (s *stowawaySession) recoverPendingShellLocked() error {
	if !s.shellPending {
		return nil
	}
	if !s.pendingShellFinishedLocked() {
		return fmt.Errorf("节点 #%d 的 shell 中仍有上一条命令在运行（可能为耗时命令或交互式等待），请等待其结束后重试", s.shellPendingNode)
	}
	nodeID := s.shellPendingNode
	s.exitShellLocked(nodeID)
	s.shellPending = false
	s.shellPendingMarker = ""
	s.shellPendingHist = 0
	return nil
}

// NodeExecTimeout 通过 Stowaway 的 shell 子会话执行一条命令并返回输出。
// 实现方式：进入 shell 后依次发送命令和带随机标记的 echo 命令，等待标记输出后退出 shell。
func (s *stowawaySession) NodeExecTimeout(id int, command string, timeout time.Duration) (string, error) {
	cmd := strings.TrimSpace(command)
	if timeout <= 0 {
		timeout = stowawayExecDefaultTimeout
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.recoverPendingShellLocked(); err != nil {
		return "", err
	}
	if err := s.enterNodeLocked(id); err != nil {
		return "", err
	}
	out, timedOut, opErr := s.execInShellLocked(id, cmd, timeout)
	if timedOut {
		return out, opErr
	}
	leaveErr := s.leaveNodeToAdminLocked()
	if opErr != nil {
		return out, opErr
	}
	return out, leaveErr
}

// execInShellLocked 在已进入节点面板的前提下打开 shell、执行命令并回收输出。
// timedOut=true 表示命令在超时前未结束：此时控制台仍停留在 shell 中，调用方不得
// 发送 exit/back（会排队进入远程 shell 输入，等命令结束后把控制台状态打乱），
// 需保留 pending 状态等待命令自行结束。
func (s *stowawaySession) execInShellLocked(id int, cmd string, timeout time.Duration) (out string, timedOut bool, err error) {
	start := s.term.HistoryLen()
	if err := s.writeRaw("shell\r"); err != nil {
		return "", false, err
	}
	var shellPrompt string
	ready := false
	failed := false
	deadline := time.Now().Add(15 * time.Second)
	lastText := s.term.AllText()
	lastChange := time.Now()
	for time.Now().Before(deadline) {
		if s.Exited() {
			return "", false, fmt.Errorf("Stowaway Admin 进程已退出")
		}
		if !s.echoSeen(start, "shell") {
			time.Sleep(15 * time.Millisecond)
			continue
		}
		// 已进入 shell 命令处理（go-prompt 已提交命令回显）：标记 shellActive，
		// 后续无论识别是否成功，清理时都会先 exit 而不是向 shell 发送 back。
		s.shellActive = true
		curTrim := strings.TrimSpace(s.term.CurrentLine())
		if k, _ := parseStowawayPromptLine(curTrim); k == stowawayPromptNode {
			failed = true
			s.shellActive = false
			break
		}
		if prompt := s.shellPromptFromOutput(start); prompt != "" {
			shellPrompt = prompt
			ready = true
			break
		}
		// 提示符被换行/特殊字符吞掉时的静默兜底：输出停止变化一小段时间后，
		// 取最近一条非噪声行作为 shell 提示符。
		snap := s.term.AllText()
		if snap != lastText {
			lastText = snap
			lastChange = time.Now()
		} else if time.Since(lastChange) >= 350*time.Millisecond {
			if cand := s.lastShellCandidateLine(start); cand != "" {
				shellPrompt = cand
				ready = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !ready {
		if failed {
			return "", false, fmt.Errorf("启动 Stowaway shell 失败: %s", s.tailText(5))
		}
		return "", false, fmt.Errorf("启动 Stowaway shell 超时: %s", s.tailText(5))
	}
	s.shellActive = true

	marker := "__POJUN_STOW_" + stowawayRandomHex(6) + "__"
	sep := stowawayShellSeparator(shellPrompt)
	fullLine := cmd + sep + "echo " + marker
	preHist := s.term.HistoryLen()
	if err := s.writeRaw(fullLine + "\r"); err != nil {
		return "", false, err
	}
	found := false
	markerIdx := -1
	s.waitUntil(timeout, func() bool {
		lines := s.term.LinesFrom(preHist)
		for i, l := range lines {
			if strings.TrimSpace(l) == marker {
				found = true
				markerIdx = i
				return true
			}
		}
		return false
	})
	lines := s.term.LinesFrom(preHist)
	if found && markerIdx >= 0 && markerIdx < len(lines) {
		lines = lines[:markerIdx]
	}
	out = stowawayExtractShellOutput(lines, cmd, fullLine, marker, shellPrompt)
	if !found {
		if s.Exited() {
			return out, false, fmt.Errorf("Stowaway Admin 进程已退出")
		}
		// Stowaway 的 shell 为非交互 shell（无 job control），Ctrl-C 不会中断前台
		// 命令，exit/back 也会排队成为命令结束后的输入；因此超时后保持控制台在
		// shell 中，仅记录 pending，待命令自行输出标记后再回收 shell。
		s.shellPending = true
		s.shellPendingNode = id
		s.shellPendingMarker = marker
		s.shellPendingHist = preHist
		s.shellActive = true
		s.panelKind = stowawayPromptNode
		s.panelNode = id
		return out, true, fmt.Errorf("命令执行超时（%s 内未结束；命令可能仍在节点 shell 中运行或等待输入）", timeout)
	}
	s.exitShellLocked(id)
	return out, false, nil
}

func stowawayShellSeparator(prompt string) string {
	p := strings.TrimSpace(prompt)
	// Windows cmd 提示符形如 C:\Users\foo>，使用 & 无论前一条命令成败都输出标记；
	// Unix shell / PowerShell 使用分号。
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return " & "
	}
	return " ; "
}

func stowawayExtractShellOutput(lines []string, cmd, fullLine, marker, shellPrompt string) string {
	var kept []string
	cmdTrim := strings.TrimSpace(cmd)
	fullTrim := strings.TrimSpace(fullLine)
	echoMarker := "echo " + marker
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		t := strings.TrimSpace(line)
		if marker != "" && strings.Contains(t, marker) {
			// 过滤标记行以及终端重绘截断的命令回显（可能残留 marker）。
			continue
		}
		if t == echoMarker || t == cmdTrim || t == fullTrim {
			continue
		}
		if strings.HasSuffix(t, fullTrim) {
			continue
		}
		if shellPrompt != "" && t == shellPrompt {
			continue
		}
		if strings.HasSuffix(t, "> "+cmdTrim) || strings.HasSuffix(t, "$ "+cmdTrim) ||
			strings.HasSuffix(t, "# "+cmdTrim) || strings.HasSuffix(t, "% "+cmdTrim) ||
			strings.HasSuffix(t, ">"+cmdTrim) || strings.HasSuffix(t, "$"+cmdTrim) ||
			strings.HasSuffix(t, "#"+cmdTrim) || strings.HasSuffix(t, "%"+cmdTrim) {
			continue
		}
		kept = append(kept, line)
	}
	for len(kept) > 0 && strings.TrimSpace(kept[0]) == "" {
		kept = kept[1:]
	}
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}
	return strings.Join(kept, "\n")
}
