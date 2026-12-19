package db

import (
	"encoding/json"
	"fmt"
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
}

// BuildAssetTree loads the library once, then prunes to the filtered subtrees.
// dsl/type empty means the whole library.
func (d *DB) BuildAssetTree(dsl, typ string) (*AssetTree, error) {
	rows, err := d.Query(`SELECT id, type, COALESCE(company_id,0),
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(url,''), COALESCE(port,0), COALESCE(service_type,''),
       COALESCE(app_name,''),
       COALESCE(asset_status,''), last_seen::text, COALESCE(source_type,''),
       COALESCE(icp,''), COALESCE(c_segment::text,''), COALESCE(record_type,''),
       COALESCE(array_to_json(record_value)::text,'[]'), COALESCE(status_code,0), COALESCE(page_title,''),
       COALESCE(array_to_json(technologies)::text,'[]'), COALESCE(bundle_id,''), COALESCE(app_icp,''),
       COALESCE(array_to_json(open_ports)::text,'[]'), COALESCE(array_to_json(bound_domains)::text,'[]'),
       COALESCE(array_to_json(params)::text,'[]')
FROM assets`)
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
			&meta.openPorts, &meta.boundDomains, &meta.params); err != nil {
			return nil, err
		}
		byID[a.id] = a
		metaByID[a.id] = meta
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	nodes, parentOf := assembleAssetLibraryNodes(byID)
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
		}
		out = append(out, node)
	}
	sortAssetTreeNodes(out)
	return &AssetTree{Nodes: out, Matched: matched, Total: len(byID)}, nil
}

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
