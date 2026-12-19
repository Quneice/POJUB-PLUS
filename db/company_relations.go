package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode/utf8"
)

// =====================================================================
// 企业档案与组织关系（company_relations，15d）
// =====================================================================

const (
	CompanyRelationSubsidiary = "subsidiary" // 控股子公司
	CompanyRelationBranch     = "branch"     // 分公司
	CompanyRelationGroup      = "group"      // 集团隶属
	CompanyRelationEquity     = "equity"     // 参股
	CompanyRelationAffiliate  = "affiliate"  // 关联/同一控制人
	CompanyRelationOther      = "other"
)

var companyRelationTypeSet = map[string]bool{
	CompanyRelationSubsidiary: true,
	CompanyRelationBranch:     true,
	CompanyRelationGroup:      true,
	CompanyRelationEquity:     true,
	CompanyRelationAffiliate:  true,
	CompanyRelationOther:      true,
}

const hierarchyRelationTypesSQL = `('subsidiary','branch','group')`

// ValidCompanyRelationType reports whether t is one of the fixed relation types.
func ValidCompanyRelationType(t string) bool { return companyRelationTypeSet[t] }

// IsHierarchyRelationType reports whether t participates in parent/child tree
// building, cycle checks and companies.parent_id maintenance.
func IsHierarchyRelationType(t string) bool {
	switch t {
	case CompanyRelationSubsidiary, CompanyRelationBranch, CompanyRelationGroup:
		return true
	}
	return false
}

var (
	ErrCompanyRelationNotFound = errors.New("company relation not found")
	ErrCompanyRelationCycle    = errors.New("company relation would create a cycle")
)

// CompanyProfileValidationError marks a client-correctable company profile error.
type CompanyProfileValidationError struct{ Message string }

func (e *CompanyProfileValidationError) Error() string { return e.Message }

// CompanyProfileInput is a partial patch of the organization profile fields.
// Nil fields are left untouched.
type CompanyProfileInput struct {
	OrgType     *string   `json:"org_type,omitempty"`
	Industry    *string   `json:"industry,omitempty"`
	Website     *string   `json:"website,omitempty"`
	Address     *string   `json:"address,omitempty"`
	Importance  *int      `json:"importance,omitempty"`
	Aliases     *[]string `json:"aliases,omitempty"`
	Description *string   `json:"description,omitempty"`
}

// Empty reports whether the patch contains no fields.
func (in CompanyProfileInput) Empty() bool {
	return in.OrgType == nil && in.Industry == nil && in.Website == nil &&
		in.Address == nil && in.Importance == nil && in.Aliases == nil && in.Description == nil
}

func normalizeCompanyAliases(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		alias := strings.TrimSpace(raw)
		if alias == "" {
			continue
		}
		if utf8.RuneCountInString(alias) > 256 {
			return nil, &CompanyProfileValidationError{Message: "企业别名过长: 单条最多 256 个字符"}
		}
		key := strings.ToLower(alias)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, alias)
		if len(out) > 50 {
			return nil, &CompanyProfileValidationError{Message: "企业别名最多 50 个"}
		}
	}
	return out, nil
}

// UpdateCompanyProfile patches the organization profile fields of one company.
// Name, scope and parent_id are intentionally not mutable here (parent_id is
// maintained by company_relations writes).
func (s *CompanyStore) UpdateCompanyProfile(id int64, in CompanyProfileInput) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("company store unavailable")
	}
	if id <= 0 {
		return ErrCompanyNotFound
	}
	if in.Empty() {
		return &CompanyProfileValidationError{Message: "至少提供一个可更新字段"}
	}
	sets := []string{}
	args := []any{}
	addArg := func(col string, val any) {
		args = append(args, val)
		sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	addStr := func(col string, v *string, maxRunes int, label string) error {
		if v == nil {
			return nil
		}
		val := strings.TrimSpace(*v)
		if utf8.RuneCountInString(val) > maxRunes {
			return &CompanyProfileValidationError{Message: fmt.Sprintf("%s 过长: 最多 %d 个字符", label, maxRunes)}
		}
		addArg(col, val)
		return nil
	}
	if err := addStr("org_type", in.OrgType, 128, "org_type"); err != nil {
		return err
	}
	if err := addStr("industry", in.Industry, 128, "industry"); err != nil {
		return err
	}
	if err := addStr("website", in.Website, 512, "website"); err != nil {
		return err
	}
	if err := addStr("address", in.Address, 512, "address"); err != nil {
		return err
	}
	if err := addStr("description", in.Description, 4096, "description"); err != nil {
		return err
	}
	if in.Importance != nil {
		if *in.Importance < 1 || *in.Importance > 5 {
			return &CompanyProfileValidationError{Message: "importance 取值范围 1-5"}
		}
		addArg("importance", *in.Importance)
	}
	if in.Aliases != nil {
		aliases, err := normalizeCompanyAliases(*in.Aliases)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(aliases)
		if err != nil {
			return err
		}
		addArg("aliases", string(raw))
	}
	args = append(args, id)
	res, err := s.db.Exec(`UPDATE companies SET `+strings.Join(sets, ", ")+fmt.Sprintf(" WHERE id = $%d", len(args)), args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrCompanyNotFound
	}
	return nil
}

// CompanyRelationValidationError marks a client-correctable relation error.
type CompanyRelationValidationError struct{ Message string }

func (e *CompanyRelationValidationError) Error() string { return e.Message }

// CompanyRelation is one edge in company_relations. Src is the parent /
// investor / group entity, Dst is the child / investee / member company.
type CompanyRelation struct {
	ID           int64    `json:"id"`
	SrcCompanyID int64    `json:"src_company_id"`
	DstCompanyID int64    `json:"dst_company_id"`
	SrcName      string   `json:"src_name,omitempty"`
	DstName      string   `json:"dst_name,omitempty"`
	RelationType string   `json:"relation_type"`
	OwnershipPct *float64 `json:"ownership_pct,omitempty"`
	Source       string   `json:"source"`
	Confidence   float64  `json:"confidence"`
	EvidenceURL  string   `json:"evidence_url"`
	Notes        string   `json:"notes"`
	CreatedAt    string   `json:"created_at"`
	UpdatedAt    string   `json:"updated_at"`
}

// CompanyRelationInput is the upsert payload for one company relation.
type CompanyRelationInput struct {
	SrcCompanyID int64    `json:"src_company_id"`
	DstCompanyID int64    `json:"dst_company_id"`
	RelationType string   `json:"relation_type"`
	OwnershipPct *float64 `json:"ownership_pct"`
	Source       string   `json:"source"`
	Confidence   *float64 `json:"confidence"`
	EvidenceURL  string   `json:"evidence_url"`
	Notes        string   `json:"notes"`
}

// CompanyTreeNode is one node of the organization tree derived from company
// relations (plus legacy companies.parent_id rows without hierarchy relations).
type CompanyTreeNode struct {
	Company
	Children []*CompanyTreeNode `json:"children"`
}

// UpsertCompanyRelation creates or updates a current relation edge. Hierarchy
// relations are cycle-checked and keep companies.parent_id in sync.
func (s *CompanyStore) UpsertCompanyRelation(in CompanyRelationInput) (int64, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("company store unavailable")
	}
	relType := strings.ToLower(strings.TrimSpace(in.RelationType))
	if relType == "" {
		relType = CompanyRelationSubsidiary
	}
	if !companyRelationTypeSet[relType] {
		return 0, &CompanyRelationValidationError{Message: fmt.Sprintf("非法关系类型: %q", in.RelationType)}
	}
	if in.SrcCompanyID <= 0 || in.DstCompanyID <= 0 {
		return 0, &CompanyRelationValidationError{Message: "src_company_id 与 dst_company_id 必填"}
	}
	if in.SrcCompanyID == in.DstCompanyID {
		return 0, &CompanyRelationValidationError{Message: "公司不能与自身建立关系"}
	}
	if in.OwnershipPct != nil {
		p := *in.OwnershipPct
		if math.IsNaN(p) || math.IsInf(p, 0) || p < 0 || p > 100 {
			return 0, &CompanyRelationValidationError{Message: "ownership_pct 取值范围 0-100"}
		}
	}
	conf := 1.0
	if in.Confidence != nil {
		conf = *in.Confidence
	}
	if math.IsNaN(conf) || math.IsInf(conf, 0) || conf < 0 || conf > 1 {
		return 0, &CompanyRelationValidationError{Message: "confidence 取值范围 0-1"}
	}
	source := strings.TrimSpace(in.Source)
	evidence := strings.TrimSpace(in.EvidenceURL)
	notes := strings.TrimSpace(in.Notes)
	if utf8.RuneCountInString(source) > 256 {
		return 0, &CompanyRelationValidationError{Message: "source 最长 256 个字符"}
	}
	if utf8.RuneCountInString(evidence) > 1024 {
		return 0, &CompanyRelationValidationError{Message: "evidence_url 最长 1024 个字符"}
	}
	if utf8.RuneCountInString(notes) > 4096 {
		return 0, &CompanyRelationValidationError{Message: "notes 最长 4096 个字符"}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return 0, err
	}
	for _, pair := range []struct {
		id   int64
		name string
	}{
		{in.SrcCompanyID, "src_company_id"},
		{in.DstCompanyID, "dst_company_id"},
	} {
		var ok bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id=$1)`, pair.id).Scan(&ok); err != nil {
			return 0, err
		}
		if !ok {
			return 0, fmt.Errorf("%w: %s #%d", ErrCompanyNotFound, pair.name, pair.id)
		}
	}
	if IsHierarchyRelationType(relType) {
		cycle, err := companyRelationWouldCycleTx(tx, in.SrcCompanyID, in.DstCompanyID)
		if err != nil {
			return 0, err
		}
		if cycle {
			return 0, ErrCompanyRelationCycle
		}
	}
	var pctArg any
	if in.OwnershipPct != nil {
		pctArg = *in.OwnershipPct
	}
	var id int64
	if err := tx.QueryRow(`
INSERT INTO company_relations(src_company_id, dst_company_id, relation_type, ownership_pct, source, confidence, evidence_url, notes)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (src_company_id, dst_company_id, relation_type) DO UPDATE SET
    ownership_pct = EXCLUDED.ownership_pct,
    source = EXCLUDED.source,
    confidence = EXCLUDED.confidence,
    evidence_url = EXCLUDED.evidence_url,
    notes = EXCLUDED.notes,
    updated_at = now()
RETURNING id`,
		in.SrcCompanyID, in.DstCompanyID, relType, pctArg, source, conf, evidence, notes).Scan(&id); err != nil {
		return 0, err
	}
	if IsHierarchyRelationType(relType) {
		if _, err := tx.Exec(`UPDATE companies SET parent_id=$1 WHERE id=$2 AND parent_id IS NULL`,
			in.SrcCompanyID, in.DstCompanyID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// companyRelationWouldCycleTx reports whether adding src -> dst (hierarchy type)
// would reach src again by walking existing hierarchy edges from dst.
func companyRelationWouldCycleTx(tx *sql.Tx, src, dst int64) (bool, error) {
	rows, err := tx.Query(`SELECT src_company_id, dst_company_id FROM company_relations WHERE relation_type IN ` + hierarchyRelationTypesSQL)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	adj := map[int64][]int64{}
	for rows.Next() {
		var a, b int64
		if err := rows.Scan(&a, &b); err != nil {
			return false, err
		}
		adj[a] = append(adj[a], b)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	// Walk from dst; if src is reachable, src -> dst would close a cycle.
	queue := []int64{dst}
	seen := map[int64]bool{dst: true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range adj[cur] {
			if next == src {
				return true, nil
			}
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	return false, nil
}

// DeleteCompanyRelation removes one relation edge and recomputes the affected
// company's primary parent_id when needed.
func (s *CompanyStore) DeleteCompanyRelation(id int64) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("company store unavailable")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	var srcID, dstID int64
	var relType string
	err = tx.QueryRow(`SELECT src_company_id, dst_company_id, relation_type FROM company_relations WHERE id=$1`, id).
		Scan(&srcID, &dstID, &relType)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCompanyRelationNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM company_relations WHERE id=$1`, id); err != nil {
		return err
	}
	if IsHierarchyRelationType(relType) {
		if err := recomputeCompanyParentTx(tx, dstID, srcID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// recomputeCompanyParentTx clears or replaces dst.parent_id when the removed
// relation was its primary parent.
func recomputeCompanyParentTx(tx *sql.Tx, dstID, removedSrc int64) error {
	var cur sql.NullInt64
	err := tx.QueryRow(`SELECT parent_id FROM companies WHERE id=$1`, dstID).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !cur.Valid || cur.Int64 != removedSrc {
		return nil
	}
	var next sql.NullInt64
	err = tx.QueryRow(`SELECT src_company_id FROM company_relations
WHERE dst_company_id=$1 AND relation_type IN `+hierarchyRelationTypesSQL+`
ORDER BY id LIMIT 1`, dstID).Scan(&next)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var arg any
	if next.Valid {
		arg = next.Int64
	}
	_, err = tx.Exec(`UPDATE companies SET parent_id=$1 WHERE id=$2`, arg, dstID)
	return err
}

// ListCompanyRelations lists current relations; companyID=0 lists all, otherwise
// relations where the company is src or dst.
func (s *CompanyStore) ListCompanyRelations(companyID int64) ([]CompanyRelation, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("company store unavailable")
	}
	rows, err := s.db.Query(`
SELECT r.id, r.src_company_id, r.dst_company_id,
       COALESCE(sc.name,''), COALESCE(dc.name,''),
       r.relation_type, r.ownership_pct, r.source, r.confidence,
       r.evidence_url, r.notes, r.created_at::text, r.updated_at::text
FROM company_relations r
JOIN companies sc ON sc.id = r.src_company_id
JOIN companies dc ON dc.id = r.dst_company_id
WHERE $1 = 0 OR r.src_company_id = $1 OR r.dst_company_id = $1
ORDER BY r.id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CompanyRelation{}
	for rows.Next() {
		var rel CompanyRelation
		var pct sql.NullFloat64
		if err := rows.Scan(
			&rel.ID, &rel.SrcCompanyID, &rel.DstCompanyID, &rel.SrcName, &rel.DstName,
			&rel.RelationType, &pct, &rel.Source, &rel.Confidence,
			&rel.EvidenceURL, &rel.Notes, &rel.CreatedAt, &rel.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if pct.Valid {
			v := pct.Float64
			rel.OwnershipPct = &v
		}
		out = append(out, rel)
	}
	return out, rows.Err()
}

// CompanyTree builds the organization tree from hierarchy relations, with
// legacy companies.parent_id rows (no hierarchy relation incoming edge) folded
// in as child edges. rootID>0 returns that company's subtree.
func (s *CompanyStore) CompanyTree(rootID int64) ([]*CompanyTreeNode, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("company store unavailable")
	}
	rows, err := s.db.Query(`SELECT ` + companyCols + ` FROM companies ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	companies := map[int64]*Company{}
	order := []int64{}
	for rows.Next() {
		c, err := scanCompanyFields(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		companies[c.ID] = c
		order = append(order, c.ID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	children := map[int64][]int64{}
	incoming := map[int64]bool{}
	seenEdge := map[[2]int64]bool{}
	addEdge := func(src, dst int64) {
		if src <= 0 || dst <= 0 || src == dst {
			return
		}
		if _, ok := companies[src]; !ok {
			return
		}
		if _, ok := companies[dst]; !ok {
			return
		}
		key := [2]int64{src, dst}
		if seenEdge[key] {
			return
		}
		seenEdge[key] = true
		children[src] = append(children[src], dst)
		incoming[dst] = true
	}
	rrows, err := s.db.Query(`SELECT src_company_id, dst_company_id FROM company_relations WHERE relation_type IN ` + hierarchyRelationTypesSQL + ` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for rrows.Next() {
		var src, dst int64
		if err := rrows.Scan(&src, &dst); err != nil {
			rrows.Close()
			return nil, err
		}
		addEdge(src, dst)
	}
	if err := rrows.Err(); err != nil {
		rrows.Close()
		return nil, err
	}
	rrows.Close()
	for _, id := range order {
		c := companies[id]
		if c.ParentID != nil && !incoming[id] {
			addEdge(*c.ParentID, id)
		}
	}
	for parent := range children {
		kids := children[parent]
		sort.Slice(kids, func(i, j int) bool {
			a, b := companies[kids[i]], companies[kids[j]]
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.ID < b.ID
		})
	}
	less := func(a, b int64) bool {
		ca, cb := companies[a], companies[b]
		if ca.Name != cb.Name {
			return ca.Name < cb.Name
		}
		return ca.ID < cb.ID
	}
	if rootID > 0 {
		if _, ok := companies[rootID]; !ok {
			return nil, ErrCompanyNotFound
		}
		root := buildCompanyTreeNode(rootID, companies, children, map[int64]bool{})
		if root == nil {
			return []*CompanyTreeNode{}, nil
		}
		return []*CompanyTreeNode{root}, nil
	}
	rootSet := []int64{}
	for _, id := range order {
		if !incoming[id] {
			rootSet = append(rootSet, id)
		}
	}
	sort.Slice(rootSet, func(i, j int) bool { return less(rootSet[i], rootSet[j]) })
	out := make([]*CompanyTreeNode, 0, len(rootSet))
	inTree := map[int64]bool{}
	for _, id := range rootSet {
		root := buildCompanyTreeNode(id, companies, children, map[int64]bool{})
		if root != nil {
			out = append(out, root)
			markCompanyTree(inTree, root)
		}
	}
	// Defensive: legacy parent_id cycles could leave nodes without a root.
	for _, id := range order {
		if !inTree[id] {
			root := buildCompanyTreeNode(id, companies, children, map[int64]bool{})
			if root != nil {
				out = append(out, root)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return less(out[i].ID, out[j].ID) })
	return out, nil
}

func buildCompanyTreeNode(id int64, companies map[int64]*Company, children map[int64][]int64, path map[int64]bool) *CompanyTreeNode {
	c, ok := companies[id]
	if !ok || path[id] {
		return nil
	}
	path[id] = true
	node := &CompanyTreeNode{Company: *c, Children: []*CompanyTreeNode{}}
	for _, kid := range children[id] {
		if child := buildCompanyTreeNode(kid, companies, children, path); child != nil {
			node.Children = append(node.Children, child)
		}
	}
	delete(path, id)
	return node
}

func markCompanyTree(seen map[int64]bool, n *CompanyTreeNode) {
	if n == nil {
		return
	}
	seen[n.ID] = true
	for _, c := range n.Children {
		markCompanyTree(seen, c)
	}
}

// ListCompanyDescendants returns all descendant company ids reachable from
// companyID through hierarchy relations (legacy parent_id folded in as well).
func (s *CompanyStore) ListCompanyDescendants(companyID int64) ([]int64, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("company store unavailable")
	}
	if companyID <= 0 {
		return []int64{}, nil
	}
	var exists bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id=$1)`, companyID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrCompanyNotFound
	}
	children := map[int64][]int64{}
	incoming := map[int64]bool{}
	rrows, err := s.db.Query(`SELECT src_company_id, dst_company_id FROM company_relations WHERE relation_type IN ` + hierarchyRelationTypesSQL + ` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for rrows.Next() {
		var src, dst int64
		if err := rrows.Scan(&src, &dst); err != nil {
			rrows.Close()
			return nil, err
		}
		if src != dst {
			children[src] = append(children[src], dst)
			incoming[dst] = true
		}
	}
	if err := rrows.Err(); err != nil {
		rrows.Close()
		return nil, err
	}
	rrows.Close()
	prows, err := s.db.Query(`SELECT id, parent_id FROM companies`)
	if err != nil {
		return nil, err
	}
	for prows.Next() {
		var id int64
		var parent sql.NullInt64
		if err := prows.Scan(&id, &parent); err != nil {
			prows.Close()
			return nil, err
		}
		if parent.Valid && !incoming[id] && parent.Int64 != id {
			children[parent.Int64] = append(children[parent.Int64], id)
		}
	}
	if err := prows.Err(); err != nil {
		prows.Close()
		return nil, err
	}
	prows.Close()

	queue := []int64{companyID}
	seen := map[int64]bool{companyID: true}
	out := []int64{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range children[cur] {
			if seen[next] {
				continue
			}
			seen[next] = true
			out = append(out, next)
			queue = append(queue, next)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}
