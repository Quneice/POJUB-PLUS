package db

import (
	"encoding/json"
)

// AssetProbeInfo is one liveness probe result persisted under extra.probe and
// mirrored into assets.asset_status (15b).
type AssetProbeInfo struct {
	Status     string `json:"status"` // alive|offline
	Method     string `json:"method,omitempty"`
	Target     string `json:"target,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	LatencyMS  int64  `json:"latency_ms,omitempty"`
	Error      string `json:"error,omitempty"`
	At         string `json:"at,omitempty"`
}

// AssetProbeResult pairs one asset id with its probe result for batch writes.
type AssetProbeResult struct {
	ID   int64          `json:"id"`
	Info AssetProbeInfo `json:"info"`
}

const recordAssetProbeSQL = `UPDATE assets SET
       asset_status = $2,
       extra = jsonb_set(COALESCE(extra, '{}'::jsonb), '{probe}', $3::jsonb, true),
       last_seen = CASE WHEN $2 = 'alive' THEN now() ELSE last_seen END
WHERE id = $1`

// RecordAssetProbe writes one automatic liveness result: alive refreshes
// last_seen; both outcomes overwrite extra.probe + the hot asset_status column.
func (s *AssetStore) RecordAssetProbe(id int64, p AssetProbeInfo) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(recordAssetProbeSQL, id, p.Status, string(raw))
	return err
}

// RecordAssetProbes writes a batch in one transaction (probe jobs flush in
// chunks of a few hundred rows to keep the transaction short).
func (s *AssetStore) RecordAssetProbes(items []AssetProbeResult) error {
	if len(items) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.Prepare(recordAssetProbeSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, it := range items {
		raw, merr := json.Marshal(it.Info)
		if merr != nil {
			return merr
		}
		if _, err := stmt.Exec(it.ID, it.Info.Status, string(raw)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
