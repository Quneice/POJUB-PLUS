//go:build !windows

package server

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/creack/pty"
)

const (
	stowawayConsoleCols = 500
	stowawayConsoleRows = 60
)

type stowawayProcess interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
	Exited() <-chan struct{}
	PID() int
}

type stowawayUnixProcess struct {
	cmd      *exec.Cmd
	ptmx     *os.File
	exited   chan struct{}
	closeOne sync.Once
}

func startStowawayProcess(argv []string, cwd string) (stowawayProcess, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("缺少可执行文件")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	if strings.TrimSpace(cwd) != "" {
		cmd.Dir = cwd
	}
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: stowawayConsoleCols, Rows: stowawayConsoleRows})
	if err != nil {
		return nil, fmt.Errorf("启动伪终端失败: %w", err)
	}
	p := &stowawayUnixProcess{cmd: cmd, ptmx: ptmx, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.exited)
	}()
	return p, nil
}

func (p *stowawayUnixProcess) Read(buf []byte) (int, error) { return p.ptmx.Read(buf) }
func (p *stowawayUnixProcess) Write(b []byte) (int, error)  { return p.ptmx.Write(b) }
func (p *stowawayUnixProcess) Exited() <-chan struct{}      { return p.exited }
func (p *stowawayUnixProcess) PID() int {
	if p.cmd.Process != nil {
		return p.cmd.Process.Pid
	}
	return 0
}

func (p *stowawayUnixProcess) Close() error {
	p.closeOne.Do(func() {
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		_ = p.ptmx.Close()
	})
	return nil
}

func stowawayCLISafePath(path string) (string, error) {
	if strings.ContainsAny(path, " \t") {
		return "", fmt.Errorf("本地路径包含空白字符，无法传给 Stowaway CLI: %s", path)
	}
	return path, nil
}
