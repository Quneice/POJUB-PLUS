package webshell

import (
	"context"
	"fmt"
	"strings"
)

// ReconCommands returns passive, low-noise reconnaissance commands for a
// detected platform ("windows", "linux", "darwin").
func ReconCommands(platform string) []string {
	switch strings.ToLower(platform) {
	case "windows":
		return []string{
			"whoami",
			"whoami /priv",
			"hostname",
			"ver",
			"cd",
			"ipconfig /all",
			"netstat -ano | findstr LISTENING",
			"tasklist /fo csv",
			"set",
		}
	case "darwin":
		return []string{
			"id",
			"hostname",
			"uname -a",
			"sw_vers",
			"pwd",
			"ifconfig",
			"netstat -an | grep LISTEN",
			"ps auxww | head -n 80",
			"env | sort",
		}
	default:
		return []string{
			"id",
			"hostname",
			"uname -a",
			"cat /etc/os-release 2>/dev/null || cat /etc/issue",
			"pwd",
			"ip addr 2>/dev/null || ifconfig 2>/dev/null",
			"ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null",
			"ps auxww | head -n 80",
			"env | sort",
		}
	}
}

// DetectPlatform guesses the remote OS via cheap command echo checks.
func DetectPlatform(ctx context.Context, c Client) string {
	if out, err := c.Exec(ctx, "echo %OS%"); err == nil && strings.Contains(out, "Windows_NT") {
		return "windows"
	}
	if out, err := c.Exec(ctx, "uname -s"); err == nil {
		u := strings.ToLower(out)
		switch {
		case strings.Contains(u, "linux"):
			return "linux"
		case strings.Contains(u, "darwin"):
			return "darwin"
		case strings.Contains(u, "bsd"):
			return "linux"
		}
	}
	return "linux"
}

// Recon runs passive reconnaissance commands against the client and returns a
// combined report. platform may be empty to auto-detect.
func Recon(ctx context.Context, c Client, platform string) (string, error) {
	platform = strings.ToLower(strings.TrimSpace(platform))
	if platform == "" || platform == "auto" {
		platform = DetectPlatform(ctx, c)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "=== 被动信息收集 (%s) ===\n", platform)
	for _, cmd := range ReconCommands(platform) {
		out, err := c.Exec(ctx, cmd)
		fmt.Fprintf(&b, "\n### %s\n", cmd)
		if err != nil {
			fmt.Fprintf(&b, "[执行失败] %v\n", err)
			continue
		}
		text, _ := TruncateOutput(strings.TrimRight(out, "\r\n"))
		b.WriteString(text)
		b.WriteString("\n")
		if b.Len() > 512*1024 {
			b.WriteString("\n...[报告过大，已截断]\n")
			break
		}
	}
	return b.String(), nil
}
