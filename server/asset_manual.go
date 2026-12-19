package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/chu0119/pojun/db"
)

// 资产库手动新增/编辑与人工标注（15a/15c）。
// POST /api/assets/manual   PUT /api/assets/{id}   PATCH /api/assets/{id}

const maxManualAssetBodyBytes = 1 << 20

type manualAssetRequest struct {
	Type          string   `json:"type"`
	CompanyID     *int64   `json:"company_id"`
	OS            string   `json:"os"`
	Country       string   `json:"country"`
	City          string   `json:"city"`
	ASN           string   `json:"asn"`
	Org           string   `json:"org"`
	Banner        string   `json:"banner"`
	Domain        string   `json:"domain"`
	ICP           string   `json:"icp"`
	RecordType    string   `json:"record_type"`
	RecordValue   []string `json:"record_value"`
	IP            string   `json:"ip"`
	AppName       string   `json:"app_name"`
	BundleID      string   `json:"bundle_id"`
	Category      string   `json:"category"`
	Description   string   `json:"description"`
	AppICP        string   `json:"app_icp"`
	URL           string   `json:"url"`
	ServiceType   string   `json:"service_type"`
	ServiceName   string   `json:"service_name"`
	Port          int      `json:"port"`
	PageTitle     string   `json:"page_title"`
	StatusCode    *int     `json:"status_code"`
	ContentLength *int64   `json:"content_length"`
	Technologies  []string `json:"technologies"`
	FaviconMMH3   string   `json:"favicon_mmh3"`
	Method        string   `json:"method"`
}

func (r manualAssetRequest) input() db.ManualAssetInput {
	return db.ManualAssetInput{
		Type: r.Type, CompanyID: r.CompanyID,
		OS: r.OS, Country: r.Country, City: r.City, ASN: r.ASN, Org: r.Org, Banner: r.Banner,
		Domain: r.Domain, ICP: r.ICP, RecordType: r.RecordType, RecordValue: r.RecordValue,
		IP: r.IP, AppName: r.AppName, BundleID: r.BundleID, Category: r.Category,
		Description: r.Description, AppICP: r.AppICP,
		URL: r.URL, ServiceType: r.ServiceType, ServiceName: r.ServiceName, Port: r.Port,
		PageTitle: r.PageTitle, StatusCode: r.StatusCode, ContentLength: r.ContentLength,
		Technologies: r.Technologies, FaviconMMH3: r.FaviconMMH3, Method: r.Method,
	}
}

func decodeManualAssetRequest(w http.ResponseWriter, r *http.Request) (manualAssetRequest, bool) {
	var req manualAssetRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxManualAssetBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		}
		return req, false
	}
	return req, true
}

func writeManualAssetError(w http.ResponseWriter, err error) {
	var conflict *db.AssetConflictError
	var invalid *db.ErrAssetInvalid
	switch {
	case errors.Is(err, db.ErrAssetNotFound):
		writeErr(w, http.StatusNotFound, "资产不存在")
	case errors.As(err, &conflict):
		writeErr(w, http.StatusConflict, conflict.Error())
	case errors.As(err, &invalid):
		writeErr(w, http.StatusBadRequest, invalid.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) writeManualAssetJSON(w http.ResponseWriter, as *db.AssetStore, id int64, status int) {
	got, err := as.GetByIDs([]int64{id})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(got) == 0 {
		writeErr(w, http.StatusNotFound, "资产不存在")
		return
	}
	writeJSON(w, status, got[0])
}

// GET /api/assets/{id} — single asset for edit-prefill / tree detail.
func (s *Server) getAsset(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法资产 id")
		return
	}
	assets, err := as.GetByIDs([]int64{id})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(assets) == 0 {
		writeErr(w, http.StatusNotFound, "资产不存在")
		return
	}
	writeJSON(w, http.StatusOK, assets[0])
}

// POST /api/assets/manual — create one asset from the asset-library form.
func (s *Server) createManualAsset(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	req, ok := decodeManualAssetRequest(w, r)
	if !ok {
		return
	}
	id, err := as.CreateManualAsset(req.input())
	if err != nil {
		writeManualAssetError(w, err)
		return
	}
	s.writeManualAssetJSON(w, as, id, http.StatusCreated)
}

// PUT /api/assets/{id} — edit identity/structured fields of an existing asset.
func (s *Server) updateManualAsset(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法资产 id")
		return
	}
	req, ok := decodeManualAssetRequest(w, r)
	if !ok {
		return
	}
	if err := as.UpdateManualAsset(id, req.input()); err != nil {
		writeManualAssetError(w, err)
		return
	}
	s.writeManualAssetJSON(w, as, id, http.StatusOK)
}

// PATCH /api/assets/{id} — only manual annotation fields (note/tags/importance/asset_status).
func (s *Server) patchAssetAnnotation(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法资产 id")
		return
	}
	var body struct {
		Note        *string   `json:"note"`
		Tags        *[]string `json:"tags"`
		Importance  *string   `json:"importance"`
		AssetStatus *string   `json:"asset_status"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		}
		return
	}
	ann := db.AssetAnnotation{Note: body.Note, Importance: body.Importance, AssetStatus: body.AssetStatus}
	if body.Tags != nil {
		ann.Tags = body.Tags
	}
	if err := as.UpdateAssetAnnotation(id, ann); err != nil {
		switch {
		case errors.Is(err, db.ErrAssetNotFound):
			writeErr(w, http.StatusNotFound, "资产不存在")
		default:
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
