package server

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/agent"
)

// mcpRawToolName strips the mcp__<server>__ prefix the MCP client uses for the
// agent-facing tool name. The UI, mcp_tools_cache and tool_filter all speak the
// server's raw tool names, so a filter stays readable and stable across servers.
func mcpRawToolName(server, full string) string {
	prefix := "mcp__" + server + "__"
	if strings.HasPrefix(full, prefix) {
		return strings.TrimPrefix(full, prefix)
	}
	return full
}

// parseMCPToolFilter decodes mcp_servers.tool_filter (JSON array of raw tool
// names). Invalid/empty values mean "no filter" (all tools).
func parseMCPToolFilter(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, name := range list {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// filterMCPTools keeps only the tools listed in allow. Empty allow = all tools
// (legacy behavior). Both raw and full names are accepted so filters created
// against older prefixed caches keep working.
func filterMCPTools(server string, tools []actool.CoreTool, allow []string) []actool.CoreTool {
	if len(allow) == 0 {
		return tools
	}
	allowed := make(map[string]bool, len(allow))
	for _, name := range allow {
		name = strings.TrimSpace(name)
		if name != "" {
			allowed[name] = true
		}
	}
	if len(allowed) == 0 {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		raw := mcpRawToolName(server, t.Name())
		if allowed[raw] || allowed[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

// mcpDescribedTool is a CoreTool decorator overriding only Description(); all
// behavior (Name/Call/InputSchema/permissions) delegates to the live MCP tool.
type mcpDescribedTool struct {
	actool.CoreTool
	desc string
}

func (t *mcpDescribedTool) Description() string { return t.desc }

func (t *mcpDescribedTool) AcceptsRawInput() bool {
	if r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

// applyMCPToolDescriptions replaces tool descriptions with user-edited overrides
// from mcp_tools_cache (keyed by the server's raw tool name) before exposing the
// tools to an agent. Tools without an override pass through untouched.
func applyMCPToolDescriptions(server string, tools []actool.CoreTool, overrides map[string]string) []actool.CoreTool {
	if len(overrides) == 0 {
		return tools
	}
	out := make([]actool.CoreTool, len(tools))
	copy(out, tools)
	for i, t := range out {
		raw := mcpRawToolName(server, t.Name())
		desc := strings.TrimSpace(overrides[raw])
		if desc == "" {
			desc = strings.TrimSpace(overrides[t.Name()])
		}
		if desc != "" {
			out[i] = &mcpDescribedTool{CoreTool: t, desc: desc}
		}
	}
	return out
}

// isPentestMCPToolServer reports whether an MCP server row points at the local
// pentest-tools sidecar (main row "Pentest Tools" or a phase-grouped subset).
func isPentestMCPToolServer(name string) bool {
	return strings.HasPrefix(strings.TrimSpace(name), pentestToolsMCPName)
}

// pentestScopedMCPTool injects the caller's task id as __pojun_task_id into
// pentest sidecar tool arguments. The sidecar strips the field before parameter
// validation and records it as the job run scope ("task:<id>:") so cancelling
// the task can cancel its long-running sidecar jobs. Target authorization itself
// is enforced separately by agent.EnforceToolScope + the sidecar allowlist.
type pentestScopedMCPTool struct {
	actool.CoreTool
}

func (p *pentestScopedMCPTool) AcceptsRawInput() bool {
	if r, ok := p.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (p *pentestScopedMCPTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID > 0 {
		var m map[string]any
		if json.Unmarshal(in, &m) == nil && m != nil {
			if _, exists := m["__pojun_task_id"]; !exists {
				m["__pojun_task_id"] = ri.TaskID
				if b, err := json.Marshal(m); err == nil {
					in = b
				}
			}
		}
	}
	return p.CoreTool.Call(ctx, in, tc)
}

func wrapPentestMCPTools(serverName string, tools []actool.CoreTool) []actool.CoreTool {
	if !isPentestMCPToolServer(serverName) {
		return tools
	}
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		out[i] = &pentestScopedMCPTool{CoreTool: t}
	}
	return out
}
