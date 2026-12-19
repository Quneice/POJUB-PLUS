package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// needNetwork guards network tools so a ToolSet without an AssetStore (catalog
// seed shell, server-level domain registry) returns a clear error instead of
// dereferencing nil.
func (t *ToolSet) needNetwork(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.as == nil {
			return actool.Errorf(name + " 未启用: AssetStore 未初始化"), nil
		}
		return run(ctx, in)
	}
}

func boolp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

// networkScopeGuard applies Pojun's authorization invariants to network/asset-ops
// write tools: every referenced asset id must be owned by this task (scopeGuardError,
// fail-closed) and inside the task's approved scope (requireAssetInApprovedScope).
func (t *ToolSet) networkScopeGuard(ids ...int64) string {
	clean := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			clean = append(clean, id)
		}
	}
	if len(clean) == 0 {
		return ""
	}
	if msg := t.scopeGuardError(clean); msg != "" {
		return msg
	}
	if msg := t.requireAssetInApprovedScope(clean); msg != "" {
		return msg
	}
	return ""
}

func (t *ToolSet) ownerIntentPtr() *int64 {
	if t.ownerNode > 0 {
		v := t.ownerNode
		return &v
	}
	return nil
}

// missingSegmentEntryWarning 是登记网段时没有给入口主机的提示。孤立网段在资产树和
// 覆盖图里是顶层节点，看不出它经哪台主机可达。
const missingSegmentEntryWarning = "未提供 entry_asset_id：该网段将孤立显示。若它是经某台已控主机（如双网卡主机）发现，请带 entry_asset_id 重新登记。"

// taskCompanyID 返回任务唯一绑定的企业；没有绑定或绑定了多个时返回 nil。
func (t *ToolSet) taskCompanyID() *int64 {
	if t.as == nil || t.taskID <= 0 {
		return nil
	}
	ids, err := t.as.DB().TaskCompanyIDs(t.taskID)
	if err != nil || len(ids) != 1 {
		return nil
	}
	return &ids[0]
}

func (t *ToolSet) registerNetworkSegment() actool.CoreTool {
	return writeTool(
		"register_network_segment",
		"登记/更新一个网络分段（安全域）：CIDR + 名称 + 三层归属（internet/boundary/internal）+ 入口主机。入口主机 entry_asset_id 是“经它才发现本网段的已控主机”，资产树和覆盖图按“入口主机、网段、主机、网段”多级挂接。同一 company+cidr 幂等更新。",
		obj(map[string]any{
			"cidr":           str("网段 CIDR，如 10.10.20.0/24（必填）"),
			"label":          str("安全域名称，如 DMZ / 办公网 / 生产区 / 域控区"),
			"layer":          map[string]any{"type": "string", "enum": []string{"internet", "boundary", "internal"}, "description": "三层归属，默认 internal"},
			"entry_asset_id": idp("经哪台主机资产发现/可达本网段（通常是拿下的双网卡主机）：填它在上游网段的 IP 资产或入口服务资产的 id，不要填它在本网段内的地址。资产树和覆盖图会把本网段挂在该主机下；不填则孤立显示"),
			"parent_id":      idp("安全域的包含关系提示（例如 10.0.0.0/8 包含 10.0.5.0/24），不参与层级展示；层级只认 entry_asset_id"),
			"confidence":     map[string]any{"type": "string", "enum": []string{"observed", "inferred"}, "description": "证据强度，默认 inferred"},
			"evidence":       str("证据：扫描结果、路由表、跳板探测等"),
		}, "cidr"),
		t.needNetwork("register_network_segment", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CIDR         string `json:"cidr"`
				Label        string `json:"label"`
				Layer        string `json:"layer"`
				ParentID     *int64 `json:"parent_id"`
				EntryAssetID *int64 `json:"entry_asset_id"`
				Confidence   string `json:"confidence"`
				Evidence     string `json:"evidence"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			n := t.as.Network()
			cidr := strings.TrimSpace(a.CIDR)
			id, err := n.UpsertSegment(db.SegmentReq{
				CIDR: cidr, Label: a.Label, Layer: a.Layer, ParentID: a.ParentID, CompanyID: t.taskCompanyID(),
				SourceTaskID: t.taskID, Source: "agent", Confidence: a.Confidence, Evidence: a.Evidence,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{"id": id, "cidr": cidr}
			var warnings []string

			if a.EntryAssetID != nil && *a.EntryAssetID > 0 {
				// 网段行已经写进去了：入口没通过校验时报清楚“网段在，入口没写”，
				// 并保留运营者手工设置的入口。
				res, err := n.SetSegmentEntry(db.SegmentEntryInput{
					SegmentID: id, EntryAssetID: a.EntryAssetID, Source: db.SegmentEntrySourceAgent,
				})
				switch {
				case errors.Is(err, db.ErrSegmentEntryManual):
					// 网段已更新，只是入口不动：这是告警不是失败，回报当前生效的入口。
					warnings = append(warnings, fmt.Sprintf(
						"入口未改：%v（当前入口资产 #%d）。如需改挂，请让运营者在资产页操作。", err, res.EntryAssetID))
				case err != nil:
					return actool.Errorf(fmt.Sprintf("网段已登记（id=%d），但入口主机未写入：%v", id, err)), nil
				}
				out["entry_asset_id"], out["entry_host_label"] = res.EntryAssetID, res.EntryLabel
				if t.taskID > 0 {
					if _, err := n.AddPath(db.PathReq{
						TaskID: t.taskID, SrcKind: "asset", SrcID: res.EntryAssetID, DstKind: "segment", DstID: id,
						Rel: "reaches", Confidence: a.Confidence, Evidence: a.Evidence, CreatedByPhase: t.worker,
					}); err != nil {
						warnings = append(warnings, "登记主机→网段路径失败: "+err.Error())
					}
				}
			} else if seg, err := n.GetSegment(id); err == nil && seg != nil {
				if pivots, perr := n.ListAllPivots("active"); perr == nil {
					if entry, _ := n.EffectiveSegmentEntry(*seg, pivots); entry == 0 {
						warnings = append(warnings, missingSegmentEntryWarning)
					}
				}
			}
			if len(warnings) > 0 {
				out["warnings"] = warnings
			}
			return jsonResult(out)
		}),
	)
}

func (t *ToolSet) registerPivot() actool.CoreTool {
	return writeTool(
		"register_pivot",
		"登记一条已建立的隧道/跳板/反向代理：入口主机、类型（socks5/http/port_forward/reverse_http/tunnel）、proxy_url、目标网段/分段、证据。后续阶段用 list_network_map 发现并复用。若只给 target_cidr，会自动登记一个 internal 分段。入口资产必须属于本任务自有授权范围。",
		obj(map[string]any{
			"entry_asset_id":    idp("被攻陷的入口主机资产 id（强烈建议填写：攻击路径图会把目标内网挂在该入口资产下）"),
			"kind":              map[string]any{"type": "string", "enum": []string{"socks5", "http", "port_forward", "reverse_http", "tunnel"}, "description": "跳板类型（必填）"},
			"listen_host":       str("操作侧监听地址"),
			"listen_port":       intp("操作侧监听端口"),
			"proxy_url":         str("可直接使用的代理 URL，如 socks5://127.0.0.1:1080 或反代 base URL"),
			"remote_host":       str("目标侧转发目标主机"),
			"remote_port":       intp("目标侧转发目标端口"),
			"target_cidr":       str("该跳板可达的网段，如 10.10.20.0/24"),
			"target_segment_id": idp("目标网段对应的 network_segments id（可选；不给则用 target_cidr 自动建）"),
			"owner_phase":       str("建立它的阶段，如 exploit / lateral"),
			"evidence":          str("证据：连接测试结果、命令输出"),
		}, "kind"),
		t.needNetwork("register_pivot", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("register_pivot 需要任务上下文"), nil
			}
			var a struct {
				EntryAssetID    *int64 `json:"entry_asset_id"`
				Kind            string `json:"kind"`
				ListenHost      string `json:"listen_host"`
				ListenPort      *int   `json:"listen_port"`
				ProxyURL        string `json:"proxy_url"`
				RemoteHost      string `json:"remote_host"`
				RemotePort      *int   `json:"remote_port"`
				TargetCIDR      string `json:"target_cidr"`
				TargetSegmentID *int64 `json:"target_segment_id"`
				OwnerPhase      string `json:"owner_phase"`
				Evidence        string `json:"evidence"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.EntryAssetID != nil && *a.EntryAssetID > 0 {
				if msg := t.networkScopeGuard(*a.EntryAssetID); msg != "" {
					return actool.Errorf(msg), nil
				}
			}
			n := t.as.Network()
			warnings := []string{}
			targetSegmentID := a.TargetSegmentID
			if targetSegmentID == nil && strings.TrimSpace(a.TargetCIDR) != "" {
				segID, err := n.UpsertSegment(db.SegmentReq{
					CIDR: a.TargetCIDR, Label: "pivot target", Layer: "internal",
					SourceTaskID: t.taskID, Source: "pivot", Confidence: "inferred", Evidence: a.Evidence,
				})
				if err != nil {
					warnings = append(warnings, "自动登记目标分段失败: "+err.Error())
				} else {
					targetSegmentID = &segID
				}
			}
			id, err := n.CreatePivot(db.PivotReq{
				TaskID: t.taskID, EntryAssetID: a.EntryAssetID, Kind: a.Kind,
				ListenHost: a.ListenHost, ListenPort: a.ListenPort, ProxyURL: a.ProxyURL,
				RemoteHost: a.RemoteHost, RemotePort: a.RemotePort, TargetCIDR: a.TargetCIDR,
				TargetSegmentID: targetSegmentID, OwnerIntentID: t.ownerIntentPtr(),
				OwnerPhase: a.OwnerPhase, Evidence: a.Evidence,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// 目标网段还没有入口主机时，把跳板的入口写成网段的入口：资产树和覆盖图
			// 据此把网段挂在入口主机下。运营者手工设置的入口不动，也不算错误。
			if a.EntryAssetID != nil && *a.EntryAssetID > 0 && targetSegmentID != nil && *targetSegmentID > 0 {
				if _, err := n.SetSegmentEntry(db.SegmentEntryInput{
					SegmentID: *targetSegmentID, EntryAssetID: a.EntryAssetID, Source: db.SegmentEntrySourceAgent,
				}); err != nil && !errors.Is(err, db.ErrSegmentEntryManual) {
					warnings = append(warnings, "网段入口未写入: "+err.Error())
				}
			}
			// Topology edges: entry asset → pivot, pivot → target segment. A failed
			// edge must not undo a successfully created pivot.
			if a.EntryAssetID != nil && *a.EntryAssetID > 0 {
				if _, err := n.AddPath(db.PathReq{
					TaskID: t.taskID, SrcKind: "asset", SrcID: *a.EntryAssetID,
					DstKind: "pivot", DstID: id, Rel: "via",
					Confidence: "observed", Evidence: a.Evidence, CreatedByPhase: a.OwnerPhase,
				}); err != nil {
					warnings = append(warnings, "登记入口→跳板路径失败: "+err.Error())
				}
			}
			if targetSegmentID != nil && *targetSegmentID > 0 {
				if _, err := n.AddPath(db.PathReq{
					TaskID: t.taskID, SrcKind: "pivot", SrcID: id,
					DstKind: "segment", DstID: *targetSegmentID, Rel: "reaches",
					Confidence: "inferred", Evidence: a.Evidence, CreatedByPhase: a.OwnerPhase,
				}); err != nil {
					warnings = append(warnings, "登记跳板→目标段路径失败: "+err.Error())
				}
			}
			// Normalized access path (dual-write): failure is a warning, never a rollback.
			entryAssetID := int64(0)
			if a.EntryAssetID != nil {
				entryAssetID = *a.EntryAssetID
			}
			notes := ""
			if a.TargetCIDR != "" {
				notes = "pivot target cidr=" + a.TargetCIDR
			}
			if targetSegmentID != nil && *targetSegmentID > 0 {
				if notes != "" {
					notes += "; "
				}
				notes += fmt.Sprintf("target_segment_id=%d", *targetSegmentID)
			}
			if _, err := t.as.UpsertAssetAccessPath(db.AssetAccessPathInput{
				TaskID: t.taskID, Name: fmt.Sprintf("pivot-%d", id),
				PathType: pivotPathType(a.Kind), Direction: "external_to_internal",
				EntryAssetID: entryAssetID, Status: "available", Availability: "available",
				PivotID: id, Evidence: a.Evidence, Notes: notes,
			}); err != nil {
				warnings = append(warnings, "双写访问路径失败: "+err.Error())
			}
			if t.notify != nil {
				t.notify()
			}
			out := map[string]any{"id": id, "status": "active"}
			if targetSegmentID != nil {
				out["target_segment_id"] = *targetSegmentID
			}
			if len(warnings) > 0 {
				out["warnings"] = warnings
			}
			return jsonResult(out)
		}),
	)
}

// pivotPathType maps the pivot kind onto the access-path enum.
func pivotPathType(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "socks5", "http":
		return "proxy"
	case "port_forward", "reverse_http", "tunnel":
		return "tunnel"
	default:
		return "other"
	}
}

func (t *ToolSet) closePivot() actool.CoreTool {
	return writeTool(
		"close_pivot",
		"关闭一条跳板/隧道并记录原因。清理阶段用它回收本任务建立的隧道；关闭后拓扑仍保留该节点但状态变为 closed。",
		obj(map[string]any{
			"pivot_id": idp("要关闭的 pivot id（必填）"),
			"reason":   str("关闭原因/清理证据"),
		}, "pivot_id"),
		t.needNetwork("close_pivot", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("close_pivot 需要任务上下文"), nil
			}
			var a struct {
				PivotID int64  `json:"pivot_id"`
				Reason  string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if err := t.as.Network().ClosePivot(t.taskID, a.PivotID, a.Reason); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.notify != nil {
				t.notify()
			}
			return jsonResult(map[string]any{"id": a.PivotID, "status": "closed"})
		}),
	)
}

func (t *ToolSet) upsertHostAccess() actool.CoreTool {
	return writeTool(
		"upsert_host_access",
		"登记/更新一台主机上的访问状态：方式（shell/ssh/rdp/smb/token/web/other）、权限级别、用户名、凭据引用、经哪个跳板、状态和证据。提权成功、丢失访问、清理关闭都用它更新。主机资产必须属于本任务自有授权范围。",
		obj(map[string]any{
			"asset_id":       idp("主机资产 id（必填）"),
			"kind":           map[string]any{"type": "string", "enum": []string{"shell", "ssh", "rdp", "smb", "token", "web", "other"}, "description": "访问方式（必填）"},
			"privilege":      map[string]any{"type": "string", "enum": []string{"", "user", "admin", "system", "domain_admin"}, "description": "权限级别"},
			"username":       str("登录用户名"),
			"credential_ref": str("凭据引用（不要把明文密码放这里）"),
			"pivot_id":       idp("经哪个跳板获得（可选）"),
			"status":         map[string]any{"type": "string", "enum": []string{"active", "lost", "closed"}, "description": "访问状态，默认 active"},
			"evidence":       str("证据：id/whoami/sudo -l 等命令输出"),
		}, "asset_id", "kind"),
		t.needNetwork("upsert_host_access", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("upsert_host_access 需要任务上下文"), nil
			}
			var a struct {
				AssetID       int64  `json:"asset_id"`
				Kind          string `json:"kind"`
				Privilege     string `json:"privilege"`
				Username      string `json:"username"`
				CredentialRef string `json:"credential_ref"`
				PivotID       *int64 `json:"pivot_id"`
				Status        string `json:"status"`
				Evidence      string `json:"evidence"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if msg := t.networkScopeGuard(a.AssetID); msg != "" {
				return actool.Errorf(msg), nil
			}
			id, err := t.as.Network().UpsertHostAccess(db.HostAccessReq{
				TaskID: t.taskID, AssetID: a.AssetID, Kind: a.Kind, Privilege: a.Privilege,
				Username: a.Username, CredentialRef: a.CredentialRef, PivotID: a.PivotID,
				Status: a.Status, Evidence: a.Evidence, OwnerIntentID: t.ownerIntentPtr(),
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Normalized privilege (dual-write). A failure only adds a warning.
			warnings := []string{}
			status := "active"
			switch a.Status {
			case "lost":
				status = "expired"
			case "closed":
				status = "revoked"
			}
			level := a.Privilege
			if level == "" {
				level = "user"
			}
			evidence, _ := json.Marshal(map[string]any{"text": a.Evidence, "host_access_id": id})
			notes := fmt.Sprintf("host_access #%d", id)
			if a.CredentialRef != "" {
				notes += "; credential_ref=" + a.CredentialRef
			}
			if _, err := t.as.UpsertAssetPrivilege(db.AssetPrivilegeInput{
				TaskID: t.taskID, AssetID: a.AssetID, Account: a.Username,
				PrivilegeLevel: level, AccessMethod: a.Kind, Status: status,
				Evidence: string(evidence), Notes: notes,
			}); err != nil {
				warnings = append(warnings, "双写权限失败: "+err.Error())
			}
			if t.notify != nil {
				t.notify()
			}
			out := map[string]any{"id": id}
			if len(warnings) > 0 {
				out["warnings"] = warnings
			}
			return jsonResult(out)
		}),
	)
}

func (t *ToolSet) listNetworkMap() actool.CoreTool {
	return readTool(
		"list_network_map",
		"读取本任务的网络地图：已登记的安全域（segments，含入口主机 entry_asset_id）、跳板/隧道（pivots）、主机访问状态（accesses）、可达路径（paths）、入口主机对照（entry_hosts）和还没挂接的孤立网段（orphans）。规划/利用/横向/清理前先读它，复用已有资源；orphans 非空且知道经哪台主机可达时，带 entry_asset_id 重新登记把网段挂上去。",
		obj(map[string]any{
			"include_closed": boolp("是否包含已关闭/失效的 pivot 和 access，默认 false"),
			"segment_id":     idp("只看某个分段的成员（可选）"),
		}),
		t.needNetwork("list_network_map", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("list_network_map 需要任务上下文"), nil
			}
			var a struct {
				IncludeClosed bool  `json:"include_closed"`
				SegmentID     int64 `json:"segment_id"`
			}
			_ = json.Unmarshal(in, &a)
			status := "active"
			if a.IncludeClosed {
				status = ""
			}
			n := t.as.Network()
			segments, err := n.ListSegments(nil, t.taskID)
			if err != nil {
				return actool.Errorf("读取 segments 失败: " + err.Error()), nil
			}
			if a.SegmentID > 0 {
				filtered := segments[:0]
				for _, s := range segments {
					if s.ID == a.SegmentID {
						filtered = append(filtered, s)
					}
				}
				segments = filtered
			}
			pivots, err := n.ListPivots(t.taskID, status)
			if err != nil {
				return actool.Errorf("读取 pivots 失败: " + err.Error()), nil
			}
			accesses, err := n.ListHostAccess(t.taskID, 0, status)
			if err != nil {
				return actool.Errorf("读取 host_access 失败: " + err.Error()), nil
			}
			paths, err := n.ListPaths(t.taskID)
			if err != nil {
				return actool.Errorf("读取 paths 失败: " + err.Error()), nil
			}
			// 入口主机对照表，以及还没挂到任何主机上的孤立网段。
			allPivots, err := n.ListAllPivots("active")
			if err != nil {
				return actool.Errorf("读取 pivots 失败: " + err.Error()), nil
			}
			var entryIDs, orphans []int64
			seen := map[int64]bool{}
			for _, seg := range segments {
				entry, _ := n.EffectiveSegmentEntry(seg, allPivots)
				if entry == 0 {
					orphans = append(orphans, seg.ID)
					continue
				}
				if !seen[entry] {
					seen[entry] = true
					entryIDs = append(entryIDs, entry)
				}
			}
			entryHosts := []map[string]any{}
			if len(entryIDs) > 0 {
				assets, err := t.as.GetByIDs(entryIDs)
				if err == nil {
					for _, a := range assets {
						if a == nil {
							continue
						}
						label := a.IP
						if label == "" {
							label = a.Domain
						}
						if label == "" {
							label = a.URL
						}
						entryHosts = append(entryHosts, map[string]any{"asset_id": a.ID, "label": label})
					}
				}
			}
			if orphans == nil {
				orphans = []int64{}
			}
			return jsonResult(map[string]any{
				"segments": segments, "pivots": pivots, "accesses": accesses, "paths": paths,
				"entry_hosts": entryHosts, "orphans": orphans,
			})
		}),
	)
}

func (t *ToolSet) linkNetworkPath() actool.CoreTool {
	return writeTool(
		"link_network_path",
		"登记一条非包含可达关系：src/dst（asset/segment/pivot）之间 reaches/via/trusts，带证据与阶段。用于横向阶段把“经哪个跳板可达哪台主机/哪个段”写成结构化事实。引用资产时资产必须属于本任务自有授权范围。",
		obj(map[string]any{
			"src_kind":         map[string]any{"type": "string", "enum": []string{"asset", "segment", "pivot"}, "description": "源类型（必填）"},
			"src_id":           idp("源 id（必填）"),
			"dst_kind":         map[string]any{"type": "string", "enum": []string{"asset", "segment", "pivot"}, "description": "目标类型（必填）"},
			"dst_id":           idp("目标 id（必填）"),
			"rel":              map[string]any{"type": "string", "enum": []string{"reaches", "via", "trusts"}, "description": "关系（必填）"},
			"pivot_id":         idp("经哪个跳板（可选）"),
			"confidence":       map[string]any{"type": "string", "enum": []string{"observed", "inferred"}, "description": "证据强度，默认 inferred"},
			"evidence":         str("证据：探测命令/响应/路由表"),
			"created_by_phase": str("登记它的阶段，如 lateral"),
		}, "src_kind", "src_id", "dst_kind", "dst_id", "rel"),
		t.needNetwork("link_network_path", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("link_network_path 需要任务上下文"), nil
			}
			var a struct {
				SrcKind        string `json:"src_kind"`
				SrcID          int64  `json:"src_id"`
				DstKind        string `json:"dst_kind"`
				DstID          int64  `json:"dst_id"`
				Rel            string `json:"rel"`
				PivotID        *int64 `json:"pivot_id"`
				Confidence     string `json:"confidence"`
				Evidence       string `json:"evidence"`
				CreatedByPhase string `json:"created_by_phase"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			var ids []int64
			if a.SrcKind == "asset" {
				ids = append(ids, a.SrcID)
			}
			if a.DstKind == "asset" {
				ids = append(ids, a.DstID)
			}
			if msg := t.networkScopeGuard(ids...); msg != "" {
				return actool.Errorf(msg), nil
			}
			id, err := t.as.Network().AddPath(db.PathReq{
				TaskID: t.taskID, SrcKind: a.SrcKind, SrcID: a.SrcID, DstKind: a.DstKind, DstID: a.DstID,
				Rel: a.Rel, PivotID: a.PivotID, Confidence: a.Confidence, Evidence: a.Evidence,
				CreatedByPhase: a.CreatedByPhase,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{"id": id}
			// “主机可达该网段”就是挂接关系：网段还没有入口主机时写上去。
			if a.SrcKind == "asset" && a.DstKind == "segment" && a.Rel == "reaches" {
				src := a.SrcID
				if _, err := t.as.Network().SetSegmentEntry(db.SegmentEntryInput{
					SegmentID: a.DstID, EntryAssetID: &src, Source: db.SegmentEntrySourceAgent,
				}); err != nil && !errors.Is(err, db.ErrSegmentEntryManual) {
					out["warnings"] = []string{"网段入口未写入: " + err.Error()}
				}
			}
			if t.notify != nil {
				t.notify()
			}
			return jsonResult(out)
		}),
	)
}
