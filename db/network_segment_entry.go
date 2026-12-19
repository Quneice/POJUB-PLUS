package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
)

// 网段的入口主机：经它才发现或可达本网段的那台主机。资产树、覆盖图和攻击路径图
// 据此把网段挂在主机下，形成「入口主机 → 网段 → 主机 → 网段」的层级。
//
// 挂接只是拓扑元数据，不代表授权（设计文档 §9 决策 A）：写入口不改 task_scope、
// 不把资产挂到任务、不解除隔离。校验只管拓扑本身——入口存在、不属于本网段、
// 与网段同企业（或一方无企业）、不成环。
const (
	SegmentEntrySourceAgent  = "agent"
	SegmentEntrySourceManual = "manual"
)

// ErrSegmentEntryManual 表示入口由运营者手工设置，agent 的写入不覆盖。文案会
// 原样回到 agent 面前，所以写成它看得懂的一句话。
var ErrSegmentEntryManual = errors.New("该网段的入口由运营者手工设置，agent 不能覆盖")

// SegmentEntryInput 是写入口的请求。EntryAssetID 为 nil 时：manual 清除入口，
// agent 不动现有入口。
type SegmentEntryInput struct {
	SegmentID    int64
	EntryAssetID *int64
	Source       string // agent | manual
}

// SegmentEntryResult 回报写入后的入口。清除入口后 EntryAssetID 为 0。
type SegmentEntryResult struct {
	SegmentID    int64
	EntryAssetID int64
	EntryLabel   string
	Source       string
}

// SetSegmentEntry 写入（或清除）网段的入口主机。manual 总是覆盖；agent 不覆盖
// manual（返回 ErrSegmentEntryManual），但会覆盖此前由 agent 写入的入口。
func (n *NetworkStore) SetSegmentEntry(in SegmentEntryInput) (SegmentEntryResult, error) {
	source := strings.TrimSpace(in.Source)
	switch source {
	case SegmentEntrySourceAgent, SegmentEntrySourceManual:
	default:
		return SegmentEntryResult{}, fmt.Errorf("非法 entry_source %q（只接受 agent/manual）", in.Source)
	}
	seg, err := n.GetSegment(in.SegmentID)
	if err != nil {
		return SegmentEntryResult{}, err
	}
	if seg == nil {
		return SegmentEntryResult{}, fmt.Errorf("网段 %d 不存在", in.SegmentID)
	}

	if in.EntryAssetID == nil || *in.EntryAssetID <= 0 {
		if source == SegmentEntrySourceAgent {
			return n.currentEntry(seg), nil
		}
		if _, err := n.db.Exec(`UPDATE network_segments SET entry_asset_id = NULL, entry_source = '' WHERE id = $1`, seg.ID); err != nil {
			return SegmentEntryResult{}, err
		}
		return SegmentEntryResult{SegmentID: seg.ID}, nil
	}

	entry := *in.EntryAssetID
	if seg.EntrySource == SegmentEntrySourceManual && source == SegmentEntrySourceAgent {
		return n.currentEntry(seg), ErrSegmentEntryManual
	}
	if err := n.validateSegmentEntry(seg, entry); err != nil {
		return SegmentEntryResult{}, err
	}
	if _, err := n.db.Exec(`UPDATE network_segments SET entry_asset_id = $2, entry_source = $3 WHERE id = $1`,
		seg.ID, entry, source); err != nil {
		return SegmentEntryResult{}, err
	}
	label, _ := n.assetNodeLabel(entry)
	return SegmentEntryResult{SegmentID: seg.ID, EntryAssetID: entry, EntryLabel: label, Source: source}, nil
}

func (n *NetworkStore) currentEntry(seg *NetworkSegment) SegmentEntryResult {
	res := SegmentEntryResult{SegmentID: seg.ID, Source: seg.EntrySource}
	if seg.EntryAssetID != nil && *seg.EntryAssetID > 0 {
		res.EntryAssetID = *seg.EntryAssetID
		res.EntryLabel, _ = n.assetNodeLabel(*seg.EntryAssetID)
	}
	if res.Source == "" && res.EntryAssetID > 0 {
		res.Source = SegmentEntrySourceAgent
	}
	return res
}

// EffectiveSegmentEntry 返回网段的有效入口：存量入口优先，否则取最早的
// （id 最小）active、带入口、目标为本网段的 pivot。source 为 manual、agent、
// pivot，无入口时入口为 0、source 为空。非 active 的 pivot 即使传进来也不参与。
func (n *NetworkStore) EffectiveSegmentEntry(seg NetworkSegment, pivots []Pivot) (int64, string) {
	return effectiveSegmentEntry(seg, pivots)
}

// entryAsset 是校验入口时需要的资产字段。IP 是资产的地址：ip 列优先；按 URL
// 登记、没填 ip 的 service/endpoint 把地址放在 domain 列（IP 字面量）。
type entryAsset struct {
	ID        int64
	Type      string
	IP        string
	Domain    string
	CompanyID *int64
	SegmentID *int64
}

// address 返回资产承载的 IP：ip 列，否则 domain 列里的 IP 字面量；都没有为空。
func (a *entryAsset) address() string {
	if a.IP != "" {
		return a.IP
	}
	if net.ParseIP(a.Domain) != nil {
		return a.Domain
	}
	return ""
}

func (n *NetworkStore) loadEntryAsset(assetID int64) (*entryAsset, error) {
	a := &entryAsset{ID: assetID}
	var companyID, segmentID sql.NullInt64
	err := n.db.QueryRow(`SELECT type, COALESCE(ip,''), COALESCE(domain,''), company_id, segment_id FROM assets WHERE id=$1`, assetID).
		Scan(&a.Type, &a.IP, &a.Domain, &companyID, &segmentID)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if companyID.Valid {
		v := companyID.Int64
		a.CompanyID = &v
	}
	if segmentID.Valid {
		v := segmentID.Int64
		a.SegmentID = &v
	}
	return a, nil
}

func (n *NetworkStore) validateSegmentEntry(seg *NetworkSegment, entry int64) error {
	a, err := n.loadEntryAsset(entry)
	if err != nil {
		return err
	}
	if a == nil {
		return fmt.Errorf("入口资产 %d 不存在", entry)
	}
	inside := fmt.Errorf("入口主机不能是本网段（%s）内的地址：请填该主机在上游网段的 IP 资产或入口服务资产", seg.CIDR)

	// 入口本身不能属于本网段：先看 segment_id，再看 IP 是否落在网段内。
	if a.SegmentID != nil && *a.SegmentID == seg.ID {
		return inside
	}
	if addr := a.address(); addr != "" {
		if ip := net.ParseIP(addr); ip != nil {
			if _, ipnet, perr := net.ParseCIDR(seg.CIDR); perr == nil && ipnet.Contains(ip) {
				return inside
			}
		}
	}
	// 入口是 service/endpoint 时，层级里作父节点的是同 IP 的 ip 资产，它同样不能
	// 属于本网段。
	if hostID, herr := n.HostAssetID(entry); herr != nil {
		return herr
	} else if hostID != entry {
		if member, merr := n.AssetSegmentID(hostID); merr != nil {
			return merr
		} else if member == seg.ID {
			return inside
		}
	}

	if seg.CompanyID != nil && a.CompanyID != nil && *seg.CompanyID != *a.CompanyID {
		return errors.New("入口资产与网段不属于同一企业")
	}
	return n.checkSegmentEntryCycle(seg.ID, entry)
}

// checkSegmentEntryCycle 从本网段沿「入口主机 → 它所在的网段 → 那个网段的入口 → …」
// 往上走，回到本网段即成环。A 挂 B 的主机、B 挂 A 的主机这种环，单看每一条都合法。
func (n *NetworkStore) checkSegmentEntryCycle(startSeg, entry int64) error {
	pivots, err := n.ListAllPivots("active")
	if err != nil {
		return err
	}
	segs, err := n.ListSegments(nil, 0)
	if err != nil {
		return err
	}
	byID := make(map[int64]NetworkSegment, len(segs))
	for _, s := range segs {
		byID[s.ID] = s
	}
	cycle := func(from NetworkSegment, via string) error {
		return fmt.Errorf("入口主机会形成环：网段 %s 经 %s 又回到本网段", from.CIDR, via)
	}

	nextEntry := entry
	cur := startSeg
	// 迭代上限：网段数加一。历史数据里的环不该让这次校验死循环。
	for i := 0; i <= len(segs); i++ {
		hostID, err := n.HostAssetID(nextEntry)
		if err != nil {
			return err
		}
		if hostID == 0 {
			return nil
		}
		parentSeg, err := n.AssetSegmentID(hostID)
		if err != nil {
			return err
		}
		if parentSeg == 0 {
			return nil
		}
		label, _ := n.assetNodeLabel(hostID)
		if parentSeg == startSeg {
			return cycle(byID[cur], label)
		}
		parent, ok := byID[parentSeg]
		if !ok {
			return nil
		}
		up, _ := n.EffectiveSegmentEntry(parent, pivots)
		if up == 0 {
			return nil
		}
		nextEntry = up
		cur = parentSeg
	}
	return cycle(byID[cur], "#"+fmt.Sprint(nextEntry))
}

// HostAssetID 返回在层级里代表这台主机的资产：service/endpoint 带地址（ip 列，
// 或 domain 列里的 IP 字面量）且库里有同地址的 ip 资产时返回该 ip 资产，否则返回
// 自身。资产不存在时返回 0。
func (n *NetworkStore) HostAssetID(assetID int64) (int64, error) {
	if assetID <= 0 {
		return 0, nil
	}
	var typ, ip, domain string
	err := n.db.QueryRow(`SELECT type, COALESCE(ip,''), COALESCE(domain,'') FROM assets WHERE id=$1`, assetID).
		Scan(&typ, &ip, &domain)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if ip == "" && net.ParseIP(domain) != nil {
		ip = domain
	}
	if (typ == "service" || typ == "endpoint") && net.ParseIP(ip) != nil {
		var hostID int64
		err := n.db.QueryRow(`SELECT id FROM assets WHERE type='ip' AND ip=$1`, ip).Scan(&hostID)
		if err == nil {
			return hostID, nil
		}
		if err != sql.ErrNoRows {
			return 0, err
		}
	}
	return assetID, nil
}

// AssetSegmentID 返回资产所属网段的 id；不属于任何网段或资产不存在时为 0。
func (n *NetworkStore) AssetSegmentID(assetID int64) (int64, error) {
	var segID sql.NullInt64
	err := n.db.QueryRow(`SELECT segment_id FROM assets WHERE id=$1`, assetID).Scan(&segID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if segID.Valid {
		return segID.Int64, nil
	}
	return 0, nil
}

// ListAllPivots 返回全部任务的 pivot，可按状态过滤（空串表示全部），按 id 升序。
func (n *NetworkStore) ListAllPivots(status string) ([]Pivot, error) {
	q := `SELECT ` + pivotCols + ` FROM pivots`
	var args []any
	if status = strings.TrimSpace(status); status != "" {
		args = append(args, status)
		q += ` WHERE status=$1`
	}
	q += ` ORDER BY id`
	rows, err := n.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Pivot{}
	for rows.Next() {
		p, err := scanPivot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// assetNodeLabel 是资产在层级里的简短标识：IP，其次域名，再次 URL。
func (n *NetworkStore) assetNodeLabel(assetID int64) (string, error) {
	var ip, domain, url string
	err := n.db.QueryRow(`SELECT COALESCE(ip,''), COALESCE(domain,''), COALESCE(url,'') FROM assets WHERE id=$1`, assetID).
		Scan(&ip, &domain, &url)
	if err == sql.ErrNoRows {
		return fmt.Sprintf("#%d", assetID), nil
	}
	if err != nil {
		return "", err
	}
	for _, v := range []string{ip, domain, url} {
		if v != "" {
			return v, nil
		}
	}
	return fmt.Sprintf("#%d", assetID), nil
}

// SegmentByCIDR 按 CIDR 找网段。同一 CIDR 可能在多个企业下各有一行，这里取
// 无企业的优先、其余按 id 最小的。
func (n *NetworkStore) SegmentByCIDR(cidr string) (*NetworkSegment, error) {
	cidr = strings.TrimSpace(cidr)
	if _, network, err := net.ParseCIDR(cidr); err == nil {
		cidr = network.String()
	}
	row := n.db.QueryRow(`SELECT `+networkSegmentCols+` FROM network_segments
WHERE cidr = $1
ORDER BY CASE WHEN company_id IS NULL THEN 0 ELSE 1 END, id
LIMIT 1`, cidr)
	seg, err := scanNetworkSegment(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return seg, err
}
