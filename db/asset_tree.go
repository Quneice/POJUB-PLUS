package db

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Asset library tree (15a): company → root_domain/ip/app → subdomain →
// service → endpoint over the whole library, with liveness / source metadata
// attached to each node. Filters use the existing DSL; a type-only filter is
// structural, so expanding an IP still shows all its services/endpoints.

type AssetTreeNode struct {
	Key    string `json:"key"`
	Parent string `json:"parent,omitempty"`
	Kind   string `json:"kind"`
	Label  string `json:"label"`

	AssetID    int64  `json:"asset_id,omitempty"`
	CompanyID  int64  `json:"company_id,omitempty"`
	Status     string `json:"asset_status,omitempty"`
	LastSeen   string `json:"last_seen,omitempty"`
	SourceType string `json:"source_type,omitempty"`
	// Summary is a compact, type-specific secondary row (ICP/record/ports/tech…).
	Summary string `json:"summary,omitempty"`
	// Matched marks assets that satisfy the active filter (context ancestors and
	// structural descendants stay false so "select filtered" never picks them).
	Matched bool `json:"matched,omitempty"`

	// Subtree counts (descendants only) for expandable rows.
	Services  int `json:"services,omitempty"`
	Endpoints int `json:"endpoints,omitempty"`

	// Finding aggregate over the node's subtree (excluding terminal statuses).
	Findings int `json:"findings,omitempty"`
	Critical int `json:"critical,omitempty"`
	High     int `json:"high,omitempty"`
	Medium   int `json:"medium,omitempty"`
	Low      int `json:"low,omitempty"`

	// 内外网资产层级（设计文档 §5、§7）。网段节点：Key 为 "s:<网段 id>"、Kind 为
	// segment、没有 AssetID，挂在它的入口主机（归一后的 ip 资产）之下；成员资产
	// 改挂到网段节点下。Depth 是附属层级：无入口为 0，入口主机不在任何网段时为 1。
	SegmentID         int64    `json:"segment_id,omitempty"`
	SegmentCIDR       string   `json:"segment_cidr,omitempty"`
	SegmentLabel      string   `json:"segment_label,omitempty"`
	SegmentLayer      string   `json:"segment_layer,omitempty"`
	Zone              string   `json:"zone,omitempty"`
	NetworkPosition   string   `json:"network_position,omitempty"`
	ViaPivotID        int64    `json:"via_pivot_id,omitempty"`
	EntryAssetID      int64    `json:"entry_asset_id,omitempty"`
	EntrySource       string   `json:"entry_source,omitempty"`
	PivotKinds        []string `json:"pivot_kinds,omitempty"`
	Depth             int      `json:"depth,omitempty"`
	EntrySegmentCount int      `json:"entry_segment_count,omitempty"`
}

type AssetTree struct {
	Nodes   []AssetTreeNode `json:"nodes"`
	Matched int             `json:"matched"`
	Total   int             `json:"total"`
}

type assetTreeMeta struct {
	status       string
	lastSeen     string
	sourceType   string
	icp          string
	cSegment     string
	recordType   string
	recordValue  string
	statusCode   int
	pageTitle    string
	technologies string
	bundleID     string
	appICP       string
	openPorts    string
	boundDomains string
	params       string
	// 内外网资产层级
	segmentID       int64
	networkPosition string
	viaPivotID      int64
	segLabel        string
	segLayer        string
	segCIDR         string
}

// address 返回资产承载的地址：ip 列，没有则取 domain 列里的 IP 字面量。
func (a *assetRow) address() string {
	if a.ip != "" {
		return a.ip
	}
	if net.ParseIP(a.domain) != nil {
		return a.domain
	}
	return ""
}

// BuildAssetTree loads the library once, then prunes to the filtered subtrees.
// dsl/type empty means the whole library.
func (d *DB) BuildAssetTree(dsl, typ string) (*AssetTree, error) {
	rows, err := d.Query(`SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''),
       COALESCE(a.asset_status,''), a.last_seen::text, COALESCE(a.source_type,''),
       COALESCE(a.icp,''), COALESCE(a.c_segment::text,''), COALESCE(a.record_type,''),
       COALESCE(array_to_json(a.record_value)::text,'[]'), COALESCE(a.status_code,0), COALESCE(a.page_title,''),
       COALESCE(array_to_json(a.technologies)::text,'[]'), COALESCE(a.bundle_id,''), COALESCE(a.app_icp,''),
       COALESCE(array_to_json(a.open_ports)::text,'[]'), COALESCE(array_to_json(a.bound_domains)::text,'[]'),
       COALESCE(array_to_json(a.params)::text,'[]'),
       COALESCE(a.segment_id,0), COALESCE(a.network_position,'unknown'), COALESCE(a.via_pivot_id,0),
       COALESCE(seg.label,''), COALESCE(seg.layer,''), COALESCE(seg.cidr,'')
FROM assets a
LEFT JOIN network_segments seg ON seg.id = a.segment_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byID := map[int64]*assetRow{}
	metaByID := map[int64]assetTreeMeta{}
	for rows.Next() {
		a := &assetRow{}
		var meta assetTreeMeta
		if err := rows.Scan(&a.id, &a.kind, &a.companyID, &a.domain, &a.rootDomain, &a.ip,
			&a.url, &a.port, &a.serviceType, &a.appName,
			&meta.status, &meta.lastSeen, &meta.sourceType,
			&meta.icp, &meta.cSegment, &meta.recordType,
			&meta.recordValue, &meta.statusCode, &meta.pageTitle,
			&meta.technologies, &meta.bundleID, &meta.appICP,
			&meta.openPorts, &meta.boundDomains, &meta.params,
			&meta.segmentID, &meta.networkPosition, &meta.viaPivotID,
			&meta.segLabel, &meta.segLayer, &meta.segCIDR); err != nil {
			return nil, err
		}
		byID[a.id] = a
		metaByID[a.id] = meta
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	nodes, parentOf := assembleAssetLibraryNodes(byID)
	// 网段层：网段挂在入口主机下，成员资产改挂到网段下。必须在企业节点之前，
	// 这样有入口的网段跟入口主机走，没有入口的才落到企业节点上。
	segNodes, entryCount, err := d.attachSegmentNodes(nodes, parentOf, byID, metaByID)
	if err != nil {
		return nil, err
	}
	if err := d.attachCompanyNodes(nodes, parentOf); err != nil {
		return nil, err
	}
	findingStats, err := d.loadAssetFindingStats(nodes, parentOf)
	if err != nil {
		return nil, err
	}
	children := map[string][]string{}
	for key, parent := range parentOf {
		children[parent] = append(children[parent], key)
	}

	visible := map[string]bool{}
	matched := 0
	var matchedIDs map[int64]bool
	if dsl == "" && typ == "" {
		for key := range nodes {
			visible[key] = true
		}
		matched = len(byID)
	} else {
		ids, err := d.assetIDsMatching(dsl, typ)
		if err != nil {
			return nil, err
		}
		matchedIDs = ids
		matched = len(ids)
		for id := range ids {
			key := assetKey(id)
			if _, ok := nodes[key]; !ok {
				continue
			}
			for k := key; k != ""; k = parentOf[k] {
				visible[k] = true
			}
			// A pure type filter is a subtree selector: expanding an IP must
			// reveal services/endpoints even though their type differs.
			if dsl == "" && typ != "" {
				queue := []string{key}
				for len(queue) > 0 {
					cur := queue[0]
					queue = queue[1:]
					for _, child := range children[cur] {
						if !visible[child] {
							visible[child] = true
							queue = append(queue, child)
						}
					}
				}
			}
		}
	}
	for key := range nodes {
		if visible[key] {
			for p := parentOf[key]; p != ""; p = parentOf[p] {
				visible[p] = true
			}
		}
	}

	descServices := map[string]int{}
	descEndpoints := map[string]int{}
	var walk func(string) (int, int)
	walk = func(key string) (int, int) {
		if svc, ok := descServices[key]; ok {
			return svc, descEndpoints[key]
		}
		svc, ep := 0, 0
		for _, child := range children[key] {
			if !visible[child] {
				continue
			}
			csvc, cep := walk(child)
			if n := nodes[child]; n != nil {
				if n.Kind == "service" {
					csvc++
				}
				if n.Kind == "endpoint" {
					cep++
				}
			}
			svc += csvc
			ep += cep
		}
		descServices[key], descEndpoints[key] = svc, ep
		return svc, ep
	}

	out := make([]AssetTreeNode, 0, len(visible))
	for key := range visible {
		n := nodes[key]
		if n == nil {
			continue
		}
		svc, ep := walk(key)
		if sn := segNodes[key]; sn != nil {
			// 合成的网段节点：没有 asset_id，只作为入口主机的下挂分组。
			// Parent 取最终的 parentOf：没有入口的网段是在 attachCompanyNodes
			// 里才挂到企业节点上的，节点里缓存的父节点可能还是空的。
			if p, ok := parentOf[key]; ok {
				sn.Parent = p
			}
			sn.Services, sn.Endpoints = svc, ep
			applyAssetFindingStats(sn, findingStats[key])
			out = append(out, *sn)
			continue
		}
		node := AssetTreeNode{
			Key: key, Parent: parentOf[key], Kind: n.Kind, Label: n.Label,
			AssetID: n.AssetID, CompanyID: n.CompanyID,
			Services: svc, Endpoints: ep,
			Matched: n.AssetID > 0 && (matchedIDs == nil || matchedIDs[n.AssetID]),
		}
		applyAssetFindingStats(&node, findingStats[key])
		if meta, ok := metaByID[n.AssetID]; ok {
			node.Status = meta.status
			node.LastSeen = meta.lastSeen
			node.SourceType = meta.sourceType
			node.Summary = assetTreeSummary(&node, byID[n.AssetID], meta)
			node.SegmentID = meta.segmentID
			node.SegmentLabel = meta.segLabel
			node.SegmentLayer = meta.segLayer
			node.NetworkPosition = meta.networkPosition
			node.ViaPivotID = meta.viaPivotID
			node.Zone, _ = AssetZone(ZoneInput{
				Kind: n.Kind, IP: byID[n.AssetID].address(), SegmentLayer: meta.segLayer, ViaPivot: meta.viaPivotID > 0,
			})
			node.EntrySegmentCount = entryCount[n.AssetID]
		}
		out = append(out, node)
	}
	sortAssetTreeNodes(out)
	return &AssetTree{Nodes: out, Matched: matched, Total: len(byID)}, nil
}

// attachSegmentNodes 是资产树的网段层。每个网段一个节点（key "s:<id>"、kind
// segment），父节点按 ResolveSegmentLinks 解析出的入口主机（归一后的 ip 资产）；
// 入口主机资产不在树里时没有父节点，随后由 attachCompanyNodes 挂到企业节点上。
// 然后把网段的成员里当前是顶层的资产（ip、root_domain、app）改挂到网段节点下，
// service 和 endpoint 的「IP、服务、接口」层级不动。
//
// 返回网段节点，以及每台主机作为入口下挂的网段数。层级用全库的网段和全库的
// 活跃 pivot，不按任务过滤：同一靶场重复测试时，内网里的入口主机往往是上一次
// 任务登记的资产。
func (d *DB) attachSegmentNodes(
	nodes map[string]*FindingAssetNode,
	parentOf map[string]string,
	byID map[int64]*assetRow,
	metaByID map[int64]assetTreeMeta,
) (map[string]*AssetTreeNode, map[int64]int, error) {
	n := d.Assets().Network()
	segs, err := n.ListSegments(nil, 0)
	if err != nil {
		return nil, nil, err
	}
	pivots, err := n.ListAllPivots("active")
	if err != nil {
		return nil, nil, err
	}

	ipByAddr := map[string]int64{}
	for id, a := range byID {
		if a.kind == "ip" && a.ip != "" {
			ipByAddr[a.ip] = id
		}
	}
	hostOf := func(entry int64) (int64, bool) {
		a, ok := byID[entry]
		if !ok {
			return 0, false
		}
		host := entry
		if (a.kind == "service" || a.kind == "endpoint") && a.address() != "" {
			if ipID, ok := ipByAddr[a.address()]; ok {
				host = ipID
			}
		}
		return host, true
	}
	segmentOf := func(host int64) int64 { return metaByID[host].segmentID }
	links, _ := ResolveSegmentLinks(segs, pivots, hostOf, segmentOf)

	pivotKinds := map[int64][]string{}
	pivotDesc := map[int64]string{}
	for _, p := range pivots {
		if p.EntryAssetID == nil || *p.EntryAssetID <= 0 {
			continue
		}
		for _, seg := range segs {
			match := (p.TargetSegmentID != nil && *p.TargetSegmentID == seg.ID) ||
				(p.TargetSegmentID == nil && p.TargetCIDR != "" && p.TargetCIDR == seg.CIDR)
			if !match {
				continue
			}
			if !containsString(pivotKinds[seg.ID], p.Kind) {
				pivotKinds[seg.ID] = append(pivotKinds[seg.ID], p.Kind)
			}
			if pivotDesc[seg.ID] == "" {
				pivotDesc[seg.ID] = p.Kind + " 隧道"
				if p.ProxyURL != "" {
					pivotDesc[seg.ID] += " " + p.ProxyURL
				} else if p.RemoteHost != "" {
					pivotDesc[seg.ID] += " " + p.RemoteHost
				}
			}
		}
	}

	out := map[string]*AssetTreeNode{}
	entryCount := map[int64]int{}
	for _, seg := range segs {
		key := segmentKey(seg.ID)
		link := links[seg.ID]
		fn := &FindingAssetNode{
			Key: key, Kind: "segment", Label: networkNodeLabel(seg.Label, seg.CIDR, seg.Layer),
			CompanyID: segCompanyID(seg),
		}
		if link.HostAssetID > 0 {
			entryCount[link.HostAssetID]++
			if _, ok := nodes[assetKey(link.HostAssetID)]; ok {
				fn.Parent = assetKey(link.HostAssetID)
			}
		}
		nodes[key] = fn
		if fn.Parent != "" {
			parentOf[key] = fn.Parent
		}

		node := &AssetTreeNode{
			Key: key, Parent: fn.Parent, Kind: "segment", Label: fn.Label, CompanyID: fn.CompanyID,
			SegmentID: seg.ID, SegmentCIDR: seg.CIDR, SegmentLabel: seg.Label, SegmentLayer: seg.Layer,
			Zone: seg.Layer, EntryAssetID: link.EntryAssetID, EntrySource: link.Source,
			PivotKinds: pivotKinds[seg.ID], Depth: link.Depth,
		}
		if link.HostAssetID > 0 {
			if host, ok := byID[link.HostAssetID]; ok {
				node.Summary = "经 " + host.label()
			}
		}
		if desc := pivotDesc[seg.ID]; desc != "" {
			node.Summary = strings.Join(nonEmpty(node.Summary, desc), " · ")
		}
		node.Summary = truncateTreeSummary(node.Summary, 240)
		out[key] = node
	}

	// 成员归位。按资产 id 升序，成环时跳过哪一条是确定的。
	ids := make([]int64, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		key := assetKey(id)
		if parentOf[key] != "" || metaByID[id].segmentID <= 0 {
			continue
		}
		segKey := segmentKey(metaByID[id].segmentID)
		if _, ok := nodes[segKey]; !ok {
			continue
		}
		// 入口主机不能挂进自己带出的网段。
		if treeParentChainContains(segKey, key, parentOf) {
			continue
		}
		parentOf[key] = segKey
		nodes[key].Parent = segKey
	}
	return out, entryCount, nil
}

// segCompanyID 把网段的企业指针转成数值，0 表示没有企业。
func segCompanyID(seg NetworkSegment) int64 {
	if seg.CompanyID != nil {
		return *seg.CompanyID
	}
	return 0
}

// treeParentChainContains 报告 want 是否是 target 或 target 的祖先，用来拒绝
// 会成环的改挂。
func treeParentChainContains(target, want string, parentOf map[string]string) bool {
	seen := map[string]bool{}
	for p := target; p != "" && !seen[p]; p = parentOf[p] {
		if p == want {
			return true
		}
		seen[p] = true
	}
	return false
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func nonEmpty(parts ...string) []string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func segmentKey(id int64) string { return "s:" + strconv.FormatInt(id, 10) }

type assetFindingStats struct {
	total, critical, high, medium, low int
}

func applyAssetFindingStats(node *AssetTreeNode, st *assetFindingStats) {
	if node == nil || st == nil {
		return
	}
	node.Findings = st.total
	node.Critical = st.critical
	node.High = st.high
	node.Medium = st.medium
	node.Low = st.low
}

// loadAssetFindingStats aggregates still-relevant findings onto every asset-tree
// node and its ancestors. A finding anchored to several assets in one subtree is
// counted once per node; terminal statuses are excluded.
func (d *DB) loadAssetFindingStats(nodes map[string]*FindingAssetNode, parentOf map[string]string) (map[string]*assetFindingStats, error) {
	rows, err := d.Query(`
SELECT COALESCE(f.severity,''), COALESCE(f.asset_ids::text,'[]')
FROM findings f
WHERE f.asset_ids IS NOT NULL
  AND COALESCE(f.status,'') NOT IN ('false_positive','ignored','duplicate','resolved','fixed')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := map[string]*assetFindingStats{}
	for rows.Next() {
		var severity, aidsJSON string
		if err := rows.Scan(&severity, &aidsJSON); err != nil {
			return nil, err
		}
		var ids []int64
		if err := json.Unmarshal([]byte(aidsJSON), &ids); err != nil {
			continue
		}
		touched := map[string]bool{}
		for _, id := range ids {
			if id <= 0 {
				continue
			}
			key := assetKey(id)
			if nodes[key] == nil {
				continue
			}
			for k := key; k != "" && !touched[k]; k = parentOf[k] {
				touched[k] = true
			}
		}
		for key := range touched {
			st := stats[key]
			if st == nil {
				st = &assetFindingStats{}
				stats[key] = st
			}
			st.total++
			switch severity {
			case "critical":
				st.critical++
			case "high":
				st.high++
			case "medium":
				st.medium++
			case "low":
				st.low++
			}
		}
	}
	return stats, rows.Err()
}

// assembleAssetLibraryNodes follows the findings tree shape but makes IP the
// preferred parent for services/endpoints that carry an IP, so "expand an IP →
// all its services → all endpoints" works even when the service also has a
// domain name.
func assembleAssetLibraryNodes(byID map[int64]*assetRow) (map[string]*FindingAssetNode, map[string]string) {
	nodes := map[string]*FindingAssetNode{}
	parentOf := map[string]string{}
	rootByDomain := map[string]string{}
	subByDomain := map[string]string{}
	ipByAddr := map[string]string{}
	svcByHost := map[string]string{}
	svcByHostPort := map[string]string{}

	for _, a := range byID {
		key := assetKey(a.id)
		nodes[key] = &FindingAssetNode{Key: key, Kind: a.kind, Label: a.label(), AssetID: a.id, CompanyID: a.companyID}
		switch a.kind {
		case "root_domain":
			if a.domain != "" {
				rootByDomain[a.domain] = key
			}
		case "subdomain":
			if a.domain != "" {
				subByDomain[a.domain] = key
			}
		case "ip":
			if a.ip != "" {
				ipByAddr[a.ip] = key
			}
		case "service":
			if host, port := a.hostPort(); host != "" {
				svcByHost[host] = key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = key
			}
		}
	}
	for _, a := range byID {
		if a.kind != "subdomain" || a.rootDomain == "" {
			continue
		}
		if _, ok := rootByDomain[a.rootDomain]; ok {
			continue
		}
		key := "r:" + a.rootDomain
		nodes[key] = &FindingAssetNode{Key: key, Kind: "root_domain", Label: a.rootDomain}
		rootByDomain[a.rootDomain] = key
	}
	firstOf := func(keys ...string) string {
		for _, k := range keys {
			if k != "" {
				if _, ok := nodes[k]; ok {
					return k
				}
			}
		}
		return ""
	}
	for _, a := range byID {
		key := assetKey(a.id)
		host, port := a.hostPort()
		var parent string
		switch a.kind {
		case "subdomain":
			parent = firstOf(rootByDomain[a.rootDomain])
		case "service":
			parent = firstOf(ipByAddr[a.ip], ipByAddr[host], subByDomain[a.domain], subByDomain[host], rootByDomain[a.rootDomain], rootByDomain[host])
		case "endpoint":
			parent = firstOf(svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host],
				ipByAddr[a.ip], ipByAddr[host], subByDomain[host], subByDomain[a.domain],
				rootByDomain[a.rootDomain], rootByDomain[host])
		}
		if parent != "" && parent != key {
			parentOf[key] = parent
			nodes[key].Parent = parent
		}
	}
	return nodes, parentOf
}

func (d *DB) assetIDsMatching(dsl, typ string) (map[int64]bool, error) {
	node, err := ParseDSL(dsl)
	if err != nil {
		return nil, err
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		return nil, err
	}
	q := `SELECT id FROM assets WHERE (` + where + `)`
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func sortAssetTreeNodes(nodes []AssetTreeNode) {
	rank := map[string]int{
		"company": 0, "root_domain": 1, "ip": 1, "app": 1,
		// 网段与它所挂的入口主机同级：网段是主机的下挂分组，不是主机的兄弟资产。
		"segment":   1,
		"subdomain": 2, "service": 3, "endpoint": 4,
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if a.Parent != b.Parent {
			return a.Parent < b.Parent
		}
		if rank[a.Kind] != rank[b.Kind] {
			return rank[a.Kind] < rank[b.Kind]
		}
		if a.Findings != b.Findings {
			return a.Findings > b.Findings
		}
		return a.Label < b.Label
	})
}

// assetTreeSummary builds the compact secondary line shown beside a tree row.
func assetTreeSummary(node *AssetTreeNode, a *assetRow, meta assetTreeMeta) string {
	if node == nil {
		return ""
	}
	parts := make([]string, 0, 6)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" {
			parts = append(parts, v)
		}
	}
	switch node.Kind {
	case "root_domain":
		add(meta.icp)
	case "subdomain":
		if a != nil && a.rootDomain != "" && a.rootDomain != a.domain {
			add("根域 " + a.rootDomain)
		}
		if meta.recordType != "" {
			values := treeJSONStrings(meta.recordValue)
			if len(values) > 3 {
				values = values[:3]
			}
			rec := meta.recordType
			if len(values) > 0 {
				rec += " " + strings.Join(values, ", ")
			}
			add(rec)
		}
	case "ip":
		add(meta.cSegment)
		if ports := treeJSONPorts(meta.openPorts); len(ports) > 0 {
			if len(ports) > 8 {
				ports = ports[:8]
			}
			add("端口 " + strings.Join(ports, ", "))
		}
		if n := len(treeJSONStrings(meta.boundDomains)); n > 0 {
			add(fmt.Sprintf("绑定域名 %d", n))
		}
	case "app":
		add(meta.bundleID)
		add(meta.appICP)
	case "service":
		if a != nil {
			if a.url != "" && a.url != node.Label {
				add(a.url)
			}
			host := a.domain
			if host == "" {
				host = a.ip
			}
			if host != "" && !strings.Contains(node.Label, host) {
				add(host)
			}
			if a.port > 0 {
				add("端口 " + strconv.Itoa(a.port))
			}
		}
		if meta.statusCode > 0 {
			add("HTTP " + strconv.Itoa(meta.statusCode))
		}
		add(meta.pageTitle)
		if tech := treeJSONStrings(meta.technologies); len(tech) > 0 {
			if len(tech) > 4 {
				tech = tech[:4]
			}
			add(strings.Join(tech, "/"))
		}
	case "endpoint":
		if a != nil && a.url != "" && a.url != node.Label {
			add(a.url)
		}
		if n := treeJSONLen(meta.params); n > 0 {
			add(fmt.Sprintf("参数 %d", n))
		}
	}
	return truncateTreeSummary(strings.Join(parts, " · "), 240)
}

func treeJSONStrings(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	if json.Unmarshal([]byte(raw), &out) != nil {
		return nil
	}
	return out
}

func treeJSONPorts(raw string) []string {
	if raw == "" {
		return nil
	}
	var items []PortService
	if json.Unmarshal([]byte(raw), &items) != nil {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item.Port <= 0 {
			continue
		}
		if item.Service != "" {
			out = append(out, fmt.Sprintf("%d/%s", item.Port, item.Service))
		} else {
			out = append(out, strconv.Itoa(item.Port))
		}
	}
	return out
}

func treeJSONLen(raw string) int {
	if raw == "" {
		return 0
	}
	var items []any
	if json.Unmarshal([]byte(raw), &items) != nil {
		return 0
	}
	return len(items)
}

func truncateTreeSummary(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	return string([]rune(s)[:maxRunes]) + "…"
}
