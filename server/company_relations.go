package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
)

// =====================================================================
// 企业档案与组织关系 REST API（15d）
// =====================================================================

// PATCH /api/companies/{id} — 更新公司档案字段
// (org_type/industry/website/address/importance/aliases/description)。
func (s *Server) updateCompanyProfile(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	var in db.CompanyProfileInput
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if in.Empty() {
		writeErr(w, http.StatusBadRequest, "至少提供一个字段")
		return
	}
	if err := cs.UpdateCompanyProfile(id, in); err != nil {
		var verr *db.CompanyProfileValidationError
		switch {
		case errors.As(err, &verr):
			writeErr(w, http.StatusBadRequest, verr.Error())
		case errors.Is(err, db.ErrCompanyNotFound):
			writeErr(w, http.StatusNotFound, "company not found")
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/company-relations — 新建/更新公司关系。
func (s *Server) createOrUpdateCompanyRelation(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var in db.CompanyRelationInput
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	id, err := cs.UpsertCompanyRelation(in)
	if err != nil {
		var verr *db.CompanyRelationValidationError
		switch {
		case errors.As(err, &verr):
			writeErr(w, http.StatusBadRequest, verr.Error())
		case errors.Is(err, db.ErrCompanyNotFound):
			writeErr(w, http.StatusNotFound, "company not found")
		case errors.Is(err, db.ErrCompanyRelationCycle):
			writeErr(w, http.StatusConflict, "企业关系会形成环")
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

// GET /api/company-relations?company_id= — 列出公司关系。
func (s *Server) listCompanyRelations(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var companyID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("company_id")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "invalid company_id")
			return
		}
		companyID = n
	}
	rels, err := cs.ListCompanyRelations(companyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"relations": rels})
}

// DELETE /api/company-relations/{id} — 删除公司关系。
func (s *Server) deleteCompanyRelation(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := cs.DeleteCompanyRelation(id); err != nil {
		if errors.Is(err, db.ErrCompanyRelationNotFound) {
			writeErr(w, http.StatusNotFound, "company relation not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /api/companies/tree?root_id= — 公司组织架构树。
func (s *Server) getCompanyTree(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var rootID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("root_id")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "invalid root_id")
			return
		}
		rootID = n
	}
	tree, err := cs.CompanyTree(rootID)
	if err != nil {
		if errors.Is(err, db.ErrCompanyNotFound) {
			writeErr(w, http.StatusNotFound, "company not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tree": tree})
}
