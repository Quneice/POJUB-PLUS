package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/agent"
)

// 命令执行上传文件 AI 工具（cmd_upload）。host 工具，经 hostTools() 注入 +
// tools 表按 agent 绑定过滤。必须携带任务上下文（RunInfo.TaskID）：请求包目标
// 主机与远程下载地址在发送前硬校验任务 scope（fail-closed）；下载地址额外放行
// 平台文件下载服务自身的对外地址。

func (s *Server) cmdUploadHostTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolCmdUpload()}
}

func cmdUploadHostToolNames() []string {
	return []string{"cmd_upload"}
}

type cmdUploadToolArgs struct {
	RawRequest         string `json:"raw_request"`
	RemotePath         string `json:"remote_path"`
	LocalPath          string `json:"local_path"`
	FileBase64         string `json:"file_base64"`
	Filename           string `json:"filename"`
	Marker             string `json:"marker"`
	Encoding           string `json:"encoding"`
	Scheme             string `json:"scheme"`
	DownloadURL        string `json:"download_url"`
	OS                 string `json:"os"`
	Method             string `json:"method"`
	TimeoutMs          int    `json:"timeout_ms"`
	ChunkSize          int    `json:"chunk_size"`
	Verify             *bool  `json:"verify"`
	Cleanup            *bool  `json:"cleanup"`
	InsecureSkipVerify *bool  `json:"insecure_skip_verify"`
	UseProxy           *bool  `json:"use_proxy"`
}

func cmdUploadBoolParam(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func (s *Server) toolCmdUpload() actool.CoreTool {
	return wrTool("cmd_upload",
		"【命令执行上传文件】目标存在命令执行漏洞（命令马 / RCE 参数等）但无法直接上传文件时，用命令执行通道把任意文件（一句话木马、脚本、exe 等二进制均可）自动上传到目标主机。必须携带任务上下文（worker/planner 任务内调用）；平台会在发送前校验请求包目标主机与 download_url 主机在本任务授权 scope 内，越界直接拒绝并记 scope_violations。使用方式：提供原始 HTTP 请求包（首行 METHOD /path HTTP/1.1 + Host 等请求头 + 空行 + 请求体），把要执行命令的位置用标记符号包起来（默认 {{cmd}}，例如 cmd={{cmd}} 或 JSON \"cmd\":\"{{cmd}}\"；也可通过 marker 自定义标记），再提供 remote_path（目标保存路径）与待上传文件（平台本机 local_path 或 file_base64）。工具会解析请求包并反复发送“把标记替换为上传命令”的请求。支持两类方案：1）远程下载（wget/curl/busybox_wget/PowerShell/certutil/bitsadmin/python/php）：必须先提供目标可访问的 download_url（平台「文件下载服务」地址或任务 scope 内主机），执行下载前会先在目标侧探测网络连通性，不可达则跳过该方案；2）内联写入（无需目标出网）：Linux echo/printf + base64 分片或 printf 八进制分片、Windows echo + certutil/PowerShell base64 解码、python/php base64 分片。默认 method=auto：探测命令回显与目标系统，小文件优先内联写入、大文件（如 exe）优先远程下载，失败自动降级到下一方案；命令有回显时用 SHA-256/MD5/文件大小自动校验落盘结果。目标无回显（盲执行）时仍会按“连通性检测 && 下载”或内联分片发送命令，但无法校验结果。仅用于已授权的渗透测试，注意 OPSEC 并在结束后清理。",
		objSchema(map[string]any{
			"raw_request":          strParam("原始 HTTP 请求包（含请求行/请求头/空行/请求体）；用标记（默认 {{cmd}}）框住命令执行位置"),
			"remote_path":          strParam("文件在目标主机上的保存路径（如 /tmp/shell.php、C:\\Temp\\tool.exe）"),
			"local_path":           strParam("待上传文件在平台本机的路径（与 file_base64 二选一；大文件优先用此参数）"),
			"file_base64":          strParam("可选：待上传文件内容的 base64（与 local_path 二选一，适合小文件/生成的 Webshell）"),
			"filename":             strParam("可选：文件名（默认取 local_path 的文件名；file_base64 时可填，如 shell.php / tool.exe）"),
			"marker":               strParam("可选：命令执行点标记，默认 {{cmd}}；请求包中所有该标记都会被替换为命令"),
			"encoding":             strParam("可选：标记替换编码 auto（默认，按位置自动选择 URL/JSON/原始）/ url / raw / json"),
			"scheme":               strParam("可选：请求行是相对路径时使用的协议 http（默认）/ https"),
			"download_url":         strParam("远程下载方案必填：目标可访问的文件下载地址（http/https，如平台「文件下载服务」生成的 URL）；auto 模式下不填则只使用内联写入"),
			"os":                   strParam("可选：目标系统 auto（默认，探测）/ linux / windows"),
			"method":               strParam("可选：上传方案，默认 auto。远程下载：wget / curl / busybox_wget / powershell / certutil / bitsadmin / python_download / php_download（需要 download_url）；内联写入：echo_base64 / printf_hex / certutil_base64 / powershell_base64 / python_base64 / php_base64"),
			"timeout_ms":           intParam("可选：单次命令执行 HTTP 请求超时毫秒数（默认 15000）"),
			"chunk_size":           intParam("可选：内联分片大小（字符，默认 1200，范围 64-4000；Windows cmd echo 建议不超过 2000）"),
			"verify":               cmdUploadBoolParam("可选：是否上传后校验文件（SHA-256/MD5/大小；默认 true，需要目标命令有回显）"),
			"cleanup":              cmdUploadBoolParam("可选：分片写入后是否删除目标上的临时 .b64 文件（默认 true）"),
			"insecure_skip_verify": cmdUploadBoolParam("可选：HTTPS 请求是否忽略 TLS 证书校验（默认 true）"),
			"use_proxy":            cmdUploadBoolParam("可选：是否使用平台出口代理发送请求（默认 true；内网直连可设 false）"),
		}, "raw_request", "remote_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("cmd_upload 需要任务上下文；请在任务 worker/planner 中调用，或使用 GUI「命令上传」页面指定任务 ID"), nil
			}
			var a cmdUploadToolArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			opts := cmdUploadDefaultOptions()
			opts.TaskID = ri.TaskID
			opts.RawRequest = a.RawRequest
			opts.RemotePath = a.RemotePath
			opts.Marker = a.Marker
			opts.Encoding = a.Encoding
			opts.Scheme = a.Scheme
			opts.DownloadURL = a.DownloadURL
			opts.OS = a.OS
			opts.Method = a.Method
			if a.TimeoutMs > 0 {
				opts.TimeoutMs = a.TimeoutMs
			}
			if a.ChunkSize > 0 {
				opts.ChunkSize = a.ChunkSize
			}
			if a.Verify != nil {
				opts.Verify = *a.Verify
			}
			if a.Cleanup != nil {
				opts.Cleanup = *a.Cleanup
			}
			if a.InsecureSkipVerify != nil {
				opts.InsecureSkipVerify = *a.InsecureSkipVerify
			}
			if a.UseProxy != nil {
				opts.UseProxy = *a.UseProxy
			}
			name := strings.TrimSpace(a.Filename)
			if localPath := strings.TrimSpace(a.LocalPath); localPath != "" {
				st, err := os.Stat(localPath)
				if err != nil || st.IsDir() {
					return actool.Errorf("读取本机文件失败: " + localPath + " 不存在或不是文件"), nil
				}
				if st.Size() > cmdUploadMaxFileBytes {
					return actool.Errorf("待上传文件超过大小限制（最大 128 MB）"), nil
				}
				data, err := os.ReadFile(localPath)
				if err != nil {
					return actool.Errorf("读取本机文件失败: " + err.Error()), nil
				}
				opts.Data = data
				if name == "" {
					name = filepath.Base(localPath)
				}
			} else if raw := strings.TrimSpace(a.FileBase64); raw != "" {
				if len(raw) > base64.StdEncoding.EncodedLen(cmdUploadMaxFileBytes) {
					return actool.Errorf("file_base64 超过大小限制（最大 128 MB）"), nil
				}
				data, err := base64.StdEncoding.DecodeString(raw)
				if err != nil {
					return actool.Errorf("file_base64 解码失败: " + err.Error()), nil
				}
				opts.Data = data
			} else {
				return actool.Errorf("需要提供 local_path（平台本机文件路径）或 file_base64（文件内容 base64）"), nil
			}
			opts.FileName = name
			res := s.cmdUploadRun(ctx, opts, nil)
			out := map[string]any{
				"ok":           res.Success,
				"verified":     res.Verified,
				"method":       res.Method,
				"os":           res.OS,
				"echo_capable": res.EchoCapable,
				"remote_path":  res.RemotePath,
				"file_name":    res.FileName,
				"file_size":    res.FileSize,
				"sha256":       res.SHA256,
				"md5":          res.MD5,
				"message":      res.Message,
				"error":        res.Error,
				"warnings":     res.Warnings,
				"steps":        res.Steps,
				"notice":       untrustedTargetNotice,
			}
			if res.DownloadURL != "" {
				out["download_url"] = res.DownloadURL
			}
			return jsonResult(out)
		})
}

var cmdUploadSeedMu sync.Mutex

// seedCmdUploadTools seeds the cmd_upload tool row + default agent bindings once
// (flag cmd_upload_tools_seed_v1). First-insert only; user edits are preserved.
func (s *Server) seedCmdUploadTools() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	cmdUploadSeedMu.Lock()
	defer cmdUploadSeedMu.Unlock()
	const flag = "cmd_upload_tools_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := s.existingAgentKeys([]string{"worker", "planner", "mainagent", "auto", "pentest"})
	if len(keys) == 0 {
		return
	}
	agentsJSON, _ := json.Marshal(keys)
	for _, tool := range s.cmdUploadHostTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, agentsJSON); err != nil {
			continue
		}
		for _, k := range keys {
			_ = s.m.pg.AddAgentToToolBinding(k, []string{tool.Name()})
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
