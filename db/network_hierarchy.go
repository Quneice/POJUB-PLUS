package db

import (
	"net"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// 层级解析器：资产树、覆盖图、攻击路径图共用的「网段挂在哪台主机下」。
// ---------------------------------------------------------------------------

// SegmentLink 是一条已解析的主机到网段的挂接。
type SegmentLink struct {
	SegmentID    int64
	EntryAssetID int64  // 记录的入口资产；无入口为 0
	HostAssetID  int64  // 用作父节点的资产（归一后）；无入口为 0
	Source       string // manual | agent | pivot | ""
	Depth        int    // 无入口为 0；入口主机不在任何网段时为 1
}

// SegmentLinkDropped 是一条被丢弃的挂接及原因。
type SegmentLinkDropped struct {
	SegmentID    int64
	EntryAssetID int64
	Reason       string
}

// ResolveSegmentLinks 解析每个网段的父节点，纯函数。
//
//   - hostOf：入口资产 id → 用作父节点的资产 id；ok=false 表示资产不存在。
//   - segmentOf：父节点资产 id → 它所属的网段 id，0 表示不属于任何网段。
//
// 入口按 effectiveSegmentEntry 取（存量优先，active pivot 兜底）。以下挂接被
// 丢弃并记入返回的第二个值：入口资产不存在；入口主机属于本网段；会成环。
// 成环时固定丢弃环里 id 最大的那个网段的挂接，结果与输入顺序无关。
func ResolveSegmentLinks(segs []NetworkSegment, pivots []Pivot,
	hostOf func(entryAssetID int64) (hostAssetID int64, ok bool),
	segmentOf func(hostAssetID int64) int64) (map[int64]SegmentLink, []SegmentLinkDropped) {
	ordered := append([]NetworkSegment(nil), segs...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })

	links := make(map[int64]SegmentLink, len(ordered))
	var dropped []SegmentLinkDropped
	for _, seg := range ordered {
		link := SegmentLink{SegmentID: seg.ID}
		if entry, source := effectiveSegmentEntry(seg, pivots); entry > 0 {
			host, ok := hostOf(entry)
			switch {
			case !ok || host <= 0:
				dropped = append(dropped, SegmentLinkDropped{SegmentID: seg.ID, EntryAssetID: entry, Reason: "入口资产不存在"})
			case segmentOf(host) == seg.ID:
				dropped = append(dropped, SegmentLinkDropped{SegmentID: seg.ID, EntryAssetID: entry, Reason: "入口主机属于本网段"})
			default:
				link.EntryAssetID, link.HostAssetID, link.Source = entry, host, source
			}
		}
		links[seg.ID] = link
	}
	resolveSegmentDepth(links, segmentOf, &dropped)
	return links, dropped
}

// resolveSegmentDepth 给每条挂接算深度：沿「本网段的入口主机 → 它所在的网段 →
// 那个网段的入口主机 → …」往上数跳数。自动归段可能发生在挂接之后，写入时的
// 校验挡不住全部成环情况，所以读取时再防一次：发现环就断开环里 id 最大的那个
// 网段的挂接，然后从头重算。每断一次少一条挂接，所以一定会结束。
func resolveSegmentDepth(links map[int64]SegmentLink, segmentOf func(hostAssetID int64) int64, dropped *[]SegmentLinkDropped) {
	ids := make([]int64, 0, len(links))
	for id := range links {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	depth := make(map[int64]int, len(links))
	for {
		restart := false
		for k := range depth {
			delete(depth, k)
		}
		for _, start := range ids {
			d := 0
			cur := start
			var chain []int64
			for {
				link := links[cur]
				if link.HostAssetID == 0 {
					break
				}
				parent := segmentOf(link.HostAssetID)
				if parent == 0 {
					d++
					break
				}
				cycleFrom := -1
				for i, m := range chain {
					if m == parent {
						cycleFrom = i
						break
					}
				}
				if cycleFrom >= 0 {
					largest := cur
					for _, m := range chain[cycleFrom:] {
						if m > largest {
							largest = m
						}
					}
					*dropped = append(*dropped, SegmentLinkDropped{
						SegmentID: largest, EntryAssetID: links[largest].EntryAssetID, Reason: "入口主机会形成环",
					})
					links[largest] = SegmentLink{SegmentID: largest}
					restart = true
					break
				}
				chain = append(chain, cur)
				d++
				cur = parent
			}
			if restart {
				break
			}
			depth[start] = d
		}
		if !restart {
			break
		}
	}
	for id, link := range links {
		link.Depth = depth[id]
		links[id] = link
	}
}

// ---------------------------------------------------------------------------
// 分区：互联网 / 边界 / 内网。网段的 layer 直接就是它的分区。
// ---------------------------------------------------------------------------

const (
	ZoneInternet = "internet"
	ZoneBoundary = "boundary"
	ZoneInternal = "internal"
)

// ZoneLabel 是分区的中文名称。
func ZoneLabel(zone string) string {
	switch zone {
	case ZoneInternet:
		return "互联网区"
	case ZoneBoundary:
		return "边界区"
	case ZoneInternal:
		return "内网区"
	}
	return zone
}

// ZoneWord 是分区在节点标签里的简写，例如「内网 · 办公 172.28.20.0/24」。
func ZoneWord(zone string) string {
	switch zone {
	case ZoneInternet:
		return "互联网"
	case ZoneBoundary:
		return "边界"
	case ZoneInternal:
		return "内网"
	}
	return zone
}

func validZone(zone string) bool {
	return zone == ZoneInternet || zone == ZoneBoundary || zone == ZoneInternal
}

// ZoneInput 是分区推导的输入。IP 是资产的地址列；Domain 是域名列——按 URL 登记、
// 没填 ip 的 service/endpoint 会把 IP 字面量放在这里。
type ZoneInput struct {
	Kind         string
	IP           string
	Domain       string
	SegmentLayer string
	ViaPivot     bool
}

// AssetZone 按证据强度推出资产所在分区，并给出理由。优先级从高到低：
//
//  1. 所属网段的 layer；
//  2. 经跳板可达，得内网——即使地址是公网的；
//  3. 私有、回环或链路本地地址，得内网；
//  4. 按类型：company、root_domain、subdomain、ip 得互联网；带主机的
//     service、app、endpoint 得边界；其余得内网。
//
// assetZoneSQLFor 是同一规则的 SQL 版，两者必须逐例一致。
func AssetZone(in ZoneInput) (zone, reason string) {
	if validZone(in.SegmentLayer) {
		return in.SegmentLayer, "所属网段 · " + ZoneLabel(in.SegmentLayer)
	}
	if in.ViaPivot {
		return ZoneInternal, "经跳板可达的内网资产"
	}
	host := in.IP
	if host == "" {
		host = in.Domain
	}
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return ZoneInternal, "私有、回环或链路本地地址"
		}
	}
	switch in.Kind {
	case "company", "root_domain", "subdomain", "ip":
		return ZoneInternet, "公网域名或公网 IP（互联网区）"
	}
	if strings.TrimSpace(host) != "" {
		return ZoneBoundary, "对外暴露的服务或应用（边界区）"
	}
	return ZoneInternal, "未发现主机证据，按内网处理"
}

// privateNets 列出 Go 侧 IsPrivate、IsLoopback、IsLinkLocalUnicast 覆盖的网段，
// 与 assetZoneSQLFor 里的私网判断一一对应（IPv6 的 ::1 单独用等号判断）。
var privateNets = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"127.0.0.0/8", "169.254.0.0/16",
	"fc00::/7", "fe80::/10",
}

// assetZoneSQLFor 生成与 AssetZone 等价的 SQL 标量表达式。alias 是 assets 表的
// 别名，空串表示不加前缀。try_inet 是 schema.sql 里的安全转换：主机名等非法
// 地址得到 NULL，不会让查询报错。
func assetZoneSQLFor(alias string) string {
	a := ""
	if alias != "" {
		a = alias + "."
	}
	host := "try_inet(COALESCE(NULLIF(" + a + "ip,''), NULLIF(" + a + "domain,'')))"
	private := make([]string, 0, len(privateNets)+1)
	for _, n := range privateNets {
		private = append(private, host+" << '"+n+"'")
	}
	private = append(private, host+" = '::1'")
	layerOK := "zs.layer IN ('internet','boundary','internal')"
	return "CASE" +
		" WHEN EXISTS (SELECT 1 FROM network_segments zs WHERE zs.id = " + a + "segment_id AND " + layerOK + ")" +
		" THEN (SELECT zs.layer FROM network_segments zs WHERE zs.id = " + a + "segment_id AND " + layerOK + ")" +
		" WHEN " + a + "via_pivot_id IS NOT NULL THEN 'internal'" +
		" WHEN " + host + " IS NOT NULL AND (" + strings.Join(private, " OR ") + ") THEN 'internal'" +
		" WHEN " + a + "type IN ('company','root_domain','subdomain','ip') THEN 'internet'" +
		" WHEN COALESCE(NULLIF(" + a + "ip,''), NULLIF(" + a + "domain,''), '') <> '' THEN 'boundary'" +
		" ELSE 'internal' END"
}

// effectiveSegmentEntry 是 EffectiveSegmentEntry 的纯函数实现，供解析器复用。
func effectiveSegmentEntry(seg NetworkSegment, pivots []Pivot) (int64, string) {
	if seg.EntryAssetID != nil && *seg.EntryAssetID > 0 {
		source := seg.EntrySource
		if source == "" {
			source = SegmentEntrySourceAgent
		}
		return *seg.EntryAssetID, source
	}
	var best *Pivot
	for i := range pivots {
		p := &pivots[i]
		if p.Status != "active" || p.EntryAssetID == nil || *p.EntryAssetID <= 0 {
			continue
		}
		match := (p.TargetSegmentID != nil && *p.TargetSegmentID == seg.ID) ||
			(p.TargetCIDR != "" && p.TargetCIDR == seg.CIDR)
		if match && (best == nil || p.ID < best.ID) {
			best = p
		}
	}
	if best == nil {
		return 0, ""
	}
	return *best.EntryAssetID, "pivot"
}

// networkNodeLabel 是网段在层级里的节点标签：「分区词 · 名称或 CIDR」。
func networkNodeLabel(label, cidr, layer string) string {
	name := strings.TrimSpace(label)
	if name == "" {
		name = cidr
	}
	return ZoneWord(layer) + " · " + name
}
