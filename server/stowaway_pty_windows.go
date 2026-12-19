//go:build windows

package server

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	stowawayConsoleCols = 500
	stowawayConsoleRows = 60
)

// stowawayProcess 抽象 Stowaway admin 的伪终端进程；测试中可替换为脚本化假进程。
type stowawayProcess interface {
	io.Reader
	io.Writer
	Close() error
	Exited() <-chan struct{}
	PID() int
}

type stowawayWinProcess struct {
	hpc      windows.Handle
	proc     windows.Handle
	thread   windows.Handle
	inFile   *os.File
	outFile  *os.File
	exited   chan struct{}
	pid      int
	closeOne sync.Once
}

// startStowawayProcess 通过 Windows ConPTY 启动交互式控制台程序。
// 普通管道无法驱动 Stowaway admin 的 go-prompt 控制台（它直接读取控制台输入），
// 因此必须分配伪控制台，再用管道读写 VT 流。
func startStowawayProcess(argv []string, cwd string) (stowawayProcess, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("缺少可执行文件")
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	var inRead, inWrite, outRead, outWrite windows.Handle
	if err := windows.CreatePipe(&inRead, &inWrite, sa, 0); err != nil {
		return nil, fmt.Errorf("创建输入管道失败: %w", err)
	}
	if err := windows.CreatePipe(&outRead, &outWrite, sa, 0); err != nil {
		windows.CloseHandle(inRead)
		windows.CloseHandle(inWrite)
		return nil, fmt.Errorf("创建输出管道失败: %w", err)
	}
	var hpc windows.Handle
	size := windows.Coord{X: stowawayConsoleCols, Y: stowawayConsoleRows}
	if err := windows.CreatePseudoConsole(size, inRead, outWrite, 0, &hpc); err != nil {
		windows.CloseHandle(inRead)
		windows.CloseHandle(inWrite)
		windows.CloseHandle(outRead)
		windows.CloseHandle(outWrite)
		return nil, fmt.Errorf("创建伪控制台失败: %w", err)
	}
	closePtySides := func() {
		windows.CloseHandle(inRead)
		windows.CloseHandle(inWrite)
		windows.CloseHandle(outRead)
		windows.CloseHandle(outWrite)
	}
	attr, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		windows.ClosePseudoConsole(hpc)
		closePtySides()
		return nil, fmt.Errorf("创建进程属性列表失败: %w", err)
	}
	defer attr.Delete()
	if err := attr.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, unsafe.Pointer(hpc), unsafe.Sizeof(hpc)); err != nil {
		windows.ClosePseudoConsole(hpc)
		closePtySides()
		return nil, fmt.Errorf("绑定伪控制台失败: %w", err)
	}

	si := windows.StartupInfoEx{}
	si.StartupInfo.Cb = uint32(unsafe.Sizeof(si))
	si.StartupInfo.Flags = windows.STARTF_USESTDHANDLES
	si.StartupInfo.StdInput = inRead
	si.StartupInfo.StdOutput = outWrite
	si.StartupInfo.StdErr = outWrite
	si.ProcThreadAttributeList = attr.List()

	escaped := make([]string, 0, len(argv))
	for _, a := range argv {
		escaped = append(escaped, syscall.EscapeArg(a))
	}
	appName := windows.StringToUTF16Ptr(argv[0])
	cmdline := windows.StringToUTF16Ptr(strings.Join(escaped, " "))
	var cwdPtr *uint16
	if strings.TrimSpace(cwd) != "" {
		cwdPtr = windows.StringToUTF16Ptr(cwd)
	}
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT)
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(appName, cmdline, nil, nil, true, flags, nil, cwdPtr, &si.StartupInfo, &pi); err != nil {
		windows.ClosePseudoConsole(hpc)
		closePtySides()
		return nil, fmt.Errorf("启动进程失败: %w", err)
	}
	// STARTF_USESTDHANDLES 已把管道端复制给子进程，父进程关闭 PTY 侧句柄。
	windows.CloseHandle(inRead)
	windows.CloseHandle(outWrite)

	p := &stowawayWinProcess{
		hpc:     hpc,
		proc:    pi.Process,
		thread:  pi.Thread,
		pid:     int(pi.ProcessId),
		inFile:  os.NewFile(uintptr(inWrite), "stowaway-conpty-in"),
		outFile: os.NewFile(uintptr(outRead), "stowaway-conpty-out"),
		exited:  make(chan struct{}),
	}
	go func() {
		_, _ = windows.WaitForSingleObject(p.proc, windows.INFINITE)
		close(p.exited)
	}()
	return p, nil
}

func (p *stowawayWinProcess) Read(buf []byte) (int, error) { return p.outFile.Read(buf) }
func (p *stowawayWinProcess) Write(b []byte) (int, error)  { return p.inFile.Write(b) }
func (p *stowawayWinProcess) Exited() <-chan struct{}      { return p.exited }
func (p *stowawayWinProcess) PID() int                     { return p.pid }

func (p *stowawayWinProcess) Close() error {
	p.closeOne.Do(func() {
		_ = windows.TerminateProcess(p.proc, 1)
		_, _ = windows.WaitForSingleObject(p.proc, 3000)
		windows.ClosePseudoConsole(p.hpc)
		if p.inFile != nil {
			_ = p.inFile.Close()
		}
		if p.outFile != nil {
			_ = p.outFile.Close()
		}
		_ = windows.CloseHandle(p.proc)
		_ = windows.CloseHandle(p.thread)
	})
	return nil
}

// stowawayCLISafePath 把本机临时文件路径转换为 Stowaway CLI 可安全接收的路径。
// Stowaway 的 upload/download 参数以空白分隔且不支持引号，若路径含空格，在 Windows
// 上尝试用 8.3 短路径规避。
func stowawayCLISafePath(path string) (string, error) {
	if !strings.ContainsAny(path, " \t") {
		return path, nil
	}
	longPtr := windows.StringToUTF16Ptr(path)
	buf := make([]uint16, 1024)
	n, err := windows.GetShortPathName(longPtr, &buf[0], uint32(len(buf)))
	if err == nil && n > 0 && int(n) < len(buf) {
		short := windows.UTF16ToString(buf[:n])
		if !strings.ContainsAny(short, " \t") {
			return short, nil
		}
	}
	return "", fmt.Errorf("本地路径包含空白字符且无法转换为短路径: %s", path)
}
