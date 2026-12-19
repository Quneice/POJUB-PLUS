package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// 统一 VPS 默认值注入。
//
// 手动路径（GUI → 主服务代理 → sidecar）：injectVPSRunBody 在 run 请求转发前把
// 空白的中转参数补齐；AI 路径（MCP）：wrapVPSDefaultMCPTools 按工具 input schema
// 识别含 ssh_host/lhost/server_addr 的工具并补默认值。显式填写的参数永远优先；
// 未配置 VPS 或工具不需要远程服务器时原样透传。

// vpsToolFields 是需要远程服务器的已知手工工具（sidecar tool id → 可注入参数）。
var vpsToolFields = map[string][]string{
	"pentest.tunnel.frp":      {"ssh_host", "ssh_port", "ssh_user", "ssh_pass", "ssh_key", "server_addr", "custom_domain"},
	"pentest.tunnel.listener": {"ssh_host", "ssh_port", "ssh_user", "ssh_pass", "ssh_key"},
	"web.jndi":                {"ssh_host", "ssh_port", "ssh_user", "ssh_pass", "ssh_key", "lhost"},
}

// allVPSToolFields is the fallback field set for future tools that declare any
// relay parameter in their run body (schema-less manual path).
var allVPSToolFields = []string{"ssh_host", "ssh_port", "ssh_user", "ssh_pass", "ssh_key", "server_addr", "lhost", "custom_domain"}

func vpsFieldSet(names []string) map[string]bool {
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = true
	}
	return out
}

func vpsSchemaFields(schema map[string]any) map[string]bool {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := make(map[string]bool, len(props))
	for k := range props {
		out[k] = true
	}
	return out
}

func hasVPSToolField(params map[string]any) bool {
	for _, name := range allVPSToolFields {
		if _, ok := params[name]; ok {
			return true
		}
	}
	return false
}

// applyParams fills blank relay parameters from the unified VPS config.
// Only fields present in the tool's field set are considered.
func (c vpsRuntimeConfig) applyParams(params map[string]any, fields map[string]bool) {
	if !c.usable() || params == nil || len(fields) == 0 {
		return
	}
	setString := func(name, value string) {
		if value == "" || !fields[name] {
			return
		}
		if cur, ok := params[name]; ok {
			if s, ok := cur.(string); ok && strings.TrimSpace(s) != "" {
				return
			}
		}
		params[name] = value
	}
	setString("ssh_host", strings.TrimSpace(c.Host))
	setString("ssh_user", strings.TrimSpace(c.SSHUser))
	setString("ssh_pass", strings.TrimSpace(c.SSHPassword))
	setString("ssh_key", strings.TrimSpace(c.SSHKey))
	setString("server_addr", strings.TrimSpace(c.Host))
	setString("lhost", strings.TrimSpace(c.Host))
	if fields["ssh_port"] && c.SSHPort > 0 {
		cur, ok := params["ssh_port"]
		missing := !ok || cur == nil
		asInt := 0
		switch v := cur.(type) {
		case float64:
			asInt = int(v)
		case int:
			asInt = v
		case int64:
			asInt = int(v)
		case json.Number:
			if n, err := v.Int64(); err == nil {
				asInt = int(n)
			}
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				asInt = n
			}
		}
		// 表单会提交 schema 默认值 22；当 VPS 用了别的 SSH 端口时视 22 为「未填写」。
		if missing || asInt == 0 || (asInt == vpsDefaultSSHPort && c.SSHPort != vpsDefaultSSHPort) {
			params["ssh_port"] = c.SSHPort
		}
	}
	if fields["custom_domain"] && strings.TrimSpace(c.Domain) != "" {
		proxyType := strings.ToLower(strings.TrimSpace(fmt.Sprint(params["proxy_type"])))
		if proxyType == "http" || proxyType == "https" {
			setString("custom_domain", strings.TrimSpace(c.Domain))
		}
	}
}

// injectVPSRunBody rewrites a manual tool-run JSON body ({"params":{...}}),
// returning the original slice when nothing changed. toolID is the sidecar tool
// id, e.g. "web.jndi" / "pentest.tunnel.listener" / "pentest.tunnel.frp".
func injectVPSRunBody(cfg vpsRuntimeConfig, toolID string, body []byte) []byte {
	if !cfg.usable() {
		return body
	}
	var payload map[string]any
	if json.Unmarshal(body, &payload) != nil || payload == nil {
		return body
	}
	params, _ := payload["params"].(map[string]any)
	knownNames, known := vpsToolFields[toolID]
	var fields map[string]bool
	switch {
	case known:
		fields = vpsFieldSet(knownNames)
		if params == nil {
			params = map[string]any{}
			payload["params"] = params
		}
	case params != nil && hasVPSToolField(params):
		fields = vpsFieldSet(allVPSToolFields)
	default:
		return body
	}
	before, _ := json.Marshal(params)
	cfg.applyParams(params, fields)
	after, _ := json.Marshal(params)
	if string(before) == string(after) {
		return body
	}
	next, err := json.Marshal(payload)
	if err != nil {
		return body
	}
	return next
}

// vpsDefaultMCPTool wraps an MCP tool so missing/blank relay parameters are
// filled from the unified VPS settings; everything else is transparent.
type vpsDefaultMCPTool struct {
	actool.CoreTool
	cfg    vpsRuntimeConfig
	fields map[string]bool
}

func (t *vpsDefaultMCPTool) AcceptsRawInput() bool {
	if r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (t *vpsDefaultMCPTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.cfg.usable() {
		var params map[string]any
		if json.Unmarshal(input, &params) == nil && params != nil {
			before, _ := json.Marshal(params)
			t.cfg.applyParams(params, t.fields)
			after, _ := json.Marshal(params)
			if string(before) != string(after) {
				if b, err := json.Marshal(params); err == nil {
					input = b
				}
			}
		}
	}
	return t.CoreTool.Call(ctx, input, tc)
}

// wrapVPSDefaultMCPTools wraps every tool whose input schema declares a relay
// parameter (ssh_host / lhost / server_addr), so future relay tools work
// without editing a hard-coded list.
func wrapVPSDefaultMCPTools(tools []actool.CoreTool, cfg vpsRuntimeConfig) []actool.CoreTool {
	if !cfg.usable() {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		fields := vpsSchemaFields(t.InputSchema())
		if fields["ssh_host"] || fields["lhost"] || fields["server_addr"] {
			out = append(out, &vpsDefaultMCPTool{CoreTool: t, cfg: cfg, fields: fields})
			continue
		}
		out = append(out, t)
	}
	return out
}
