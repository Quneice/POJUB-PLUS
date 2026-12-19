package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
)

// 内外网资产层级对外的两个接口：
//   - GET  /api/network/options            全库网段与跳板，资产页的筛选用；
//   - PATCH /api/network/segments/{id}     运营者改挂网段（入口主机）、改名称与层。
//
// 改挂走 db.SegmentEntrySourceManual：人工设置优先，agent 之后不能覆盖。

type networkOptionsSegment struct {
	ID              int64  `json:"id"`
	CIDR            string `json:"cidr"`
	Label           string `json:"label"`
	Layer           string `json:"layer"`
	EntryAssetID    *int64 `json:"entry_asset_id"`
	EntryAssetLabel string `json:"entry_asset_label,omitempty"`
	EntrySource     string `json:"entry_source,omitempty"`
}

type networkOptionsPivot struct {
	ID         int64  `json:"id"`
	TaskID     int64  `json:"task_id"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
	TargetCIDR string `json:"target_cidr,omitempty"`
}

type networkOptions struct {
	Segments []networkOptionsSegment `json:"segments"`
	Pivots   []networkOptionsPivot   `json:"pivots"`
}

// assetNodeLabels 给一组资产 id 取层级里的简短标识：IP，其次域名，再次 URL。
func (s *Server) assetNodeLabels(ids []int64) map[int64]string {
	out := make(map[int64]string, len(ids))
	if len(ids) == 0 {
		return out
	}
	as := s.assetStore()
	if as == nil {
		return out
	}
	assets, err := as.GetByIDs(ids)
	if err != nil {
		return out
	}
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
		if label == "" {
			label = "#" + strconv.FormatInt(a.ID, 10)
		}
		out[a.ID] = label
	}
	return out
}

// networkOptions serves GET /api/network/options.
func (s *Server) networkOptions(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	ns := as.Network()
	segs, err := ns.ListSegments(nil, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	pivots, err := ns.ListAllPivots("")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var entryIDs []int64
	for _, seg := range segs {
		if seg.EntryAssetID != nil && *seg.EntryAssetID > 0 {
			entryIDs = append(entryIDs, *seg.EntryAssetID)
		}
	}
	labels := s.assetNodeLabels(entryIDs)

	out := networkOptions{Segments: []networkOptionsSegment{}, Pivots: []networkOptionsPivot{}}
	for _, seg := range segs {
		item := networkOptionsSegment{
			ID: seg.ID, CIDR: seg.CIDR, Label: seg.Label, Layer: seg.Layer,
			EntryAssetID: seg.EntryAssetID, EntrySource: seg.EntrySource,
		}
		if seg.EntryAssetID != nil {
			item.EntryAssetLabel = labels[*seg.EntryAssetID]
		}
		out.Segments = append(out.Segments, item)
	}
	for _, p := range pivots {
		out.Pivots = append(out.Pivots, networkOptionsPivot{
			ID: p.ID, TaskID: p.TaskID, Kind: p.Kind, Status: p.Status, TargetCIDR: p.TargetCIDR,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// updateNetworkSegment serves PATCH /api/network/segments/{id}.
//
// 请求体：{"entry_asset_id": <资产 id | null>, "label": "...", "layer": "..."}，字段都可省略；
// entry_asset_id 传 null 表示取消挂接。
func (s *Server) updateNetworkSegment(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法网段 id")
		return
	}
	ns := as.Network()
	seg, err := ns.GetSegment(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if seg == nil {
		writeErr(w, http.StatusNotFound, "网段不存在")
		return
	}

	var body struct {
		EntryAssetID json.RawMessage `json:"entry_asset_id"`
		Label        *string         `json:"label"`
		Layer        *string         `json:"layer"`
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

	if body.Label != nil || body.Layer != nil {
		req := db.SegmentReq{
			CompanyID: seg.CompanyID, ParentID: seg.ParentID, SourceTaskID: 0, Source: seg.Source,
			Confidence: seg.Confidence, Evidence: seg.Evidence,
			CIDR: seg.CIDR, Label: seg.Label, Layer: seg.Layer,
		}
		if seg.SourceTaskID != nil {
			req.SourceTaskID = *seg.SourceTaskID
		}
		if body.Label != nil {
			req.Label = strings.TrimSpace(*body.Label)
		}
		if body.Layer != nil {
			req.Layer = strings.TrimSpace(*body.Layer)
		}
		if _, err := ns.UpsertSegment(req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if len(body.EntryAssetID) > 0 {
		raw := strings.TrimSpace(string(body.EntryAssetID))
		in := db.SegmentEntryInput{SegmentID: id, Source: db.SegmentEntrySourceManual}
		if raw != "null" {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || v <= 0 {
				writeErr(w, http.StatusBadRequest, "entry_asset_id 必须是正整数或 null")
				return
			}
			in.EntryAssetID = &v
		}
		if _, err := ns.SetSegmentEntry(in); err != nil {
			if strings.Contains(err.Error(), "不存在") {
				writeErr(w, http.StatusNotFound, err.Error())
			} else {
				writeErr(w, http.StatusBadRequest, err.Error())
			}
			return
		}
	}

	seg, err = ns.GetSegment(id)
	if err != nil || seg == nil {
		writeErr(w, http.StatusInternalServerError, "重新读取网段失败")
		return
	}
	out := map[string]any{
		"id": seg.ID, "cidr": seg.CIDR, "label": seg.Label, "layer": seg.Layer,
		"entry_source": seg.EntrySource,
	}
	if seg.CompanyID != nil {
		out["company_id"] = *seg.CompanyID
	}
	if seg.EntryAssetID != nil && *seg.EntryAssetID > 0 {
		out["entry_asset_id"] = *seg.EntryAssetID
		out["entry_asset_label"] = s.assetNodeLabels([]int64{*seg.EntryAssetID})[*seg.EntryAssetID]
	} else {
		out["entry_asset_id"] = nil
	}
	writeJSON(w, http.StatusOK, out)
}
