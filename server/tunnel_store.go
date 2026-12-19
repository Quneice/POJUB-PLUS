package server

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// 10：tunnels 台账的 SQL 访问（server 层直接 SQL，与 webshells 台账风格一致）。

type tunnelRow struct {
	ID           int64  `json:"id"`
	TaskID       int64  `json:"task_id"`
	SessionID    int64  `json:"session_id"`
	Adapter      string `json:"adapter"`
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	EntryPort    int    `json:"entry_port"`
	Target       string `json:"target"`
	SocksAddr    string `json:"socks_addr"`
	HTTPAddr     string `json:"http_addr"`
	PidLocal     int    `json:"pid_local"`
	PidRemote    int    `json:"pid_remote"`
	LastProbeAt  string `json:"last_probe_at,omitempty"`
	Error        string `json:"error,omitempty"`
	MetadataJSON string `json:"metadata_json,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
	StoppedAt    string `json:"stopped_at,omitempty"`
}

// TunnelRow is the exported alias so tunnelFullDTO can embed it anonymously
// with a proper JSON-visible field name.
type TunnelRow = tunnelRow

type tunnelInput struct {
	TaskID       int64
	SessionID    int64
	Adapter      string
	Kind         string
	Name         string
	Status       string
	EntryPort    int
	Target       string
	SocksAddr    string
	HTTPAddr     string
	PidLocal     int
	PidRemote    int
	MetadataJSON string
}

const tunnelCols = `id,task_id,session_id,adapter,kind,name,status,entry_port,target,socks_addr,http_addr,
pid_local,pid_remote,last_probe_at,COALESCE(error,''),COALESCE(metadata_json,'{}'),created_at,stopped_at`

func scanTunnelRow(sc interface{ Scan(...any) error }) (*tunnelRow, error) {
	var x tunnelRow
	var created time.Time
	var probe, stopped *time.Time
	if err := sc.Scan(&x.ID, &x.TaskID, &x.SessionID, &x.Adapter, &x.Kind, &x.Name, &x.Status,
		&x.EntryPort, &x.Target, &x.SocksAddr, &x.HTTPAddr, &x.PidLocal, &x.PidRemote,
		&probe, &x.Error, &x.MetadataJSON, &created, &stopped); err != nil {
		return nil, err
	}
	x.CreatedAt = created.Format(time.RFC3339)
	if probe != nil {
		x.LastProbeAt = probe.Format(time.RFC3339)
	}
	if stopped != nil {
		x.StoppedAt = stopped.Format(time.RFC3339)
	}
	return &x, nil
}

func (s *Server) createTunnel(in tunnelInput) (*tunnelRow, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	status := strings.TrimSpace(in.Status)
	if status == "" {
		status = "running"
	}
	meta := strings.TrimSpace(in.MetadataJSON)
	if meta == "" {
		meta = "{}"
	}
	var id int64
	err := s.m.pg.QueryRow(`
INSERT INTO tunnels(task_id,session_id,adapter,kind,name,status,entry_port,target,socks_addr,http_addr,pid_local,pid_remote,metadata_json)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
		in.TaskID, in.SessionID, strings.TrimSpace(in.Adapter), strings.TrimSpace(in.Kind), strings.TrimSpace(in.Name),
		status, in.EntryPort, in.Target, in.SocksAddr, in.HTTPAddr, in.PidLocal, in.PidRemote, meta).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.getTunnel(id)
}

func (s *Server) getTunnel(id int64) (*tunnelRow, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	row, err := scanTunnelRow(s.m.pg.QueryRow(`SELECT `+tunnelCols+` FROM tunnels WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return row, err
}

func (s *Server) listTunnelsFiltered(taskID int64, includeGlobal bool, sessionID int64) ([]*tunnelRow, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	q := `SELECT ` + tunnelCols + ` FROM tunnels`
	var conds []string
	var args []any
	if taskID > 0 {
		if includeGlobal {
			args = append(args, taskID)
			conds = append(conds, fmt.Sprintf("(task_id=$%d OR task_id=0)", len(args)))
		} else {
			args = append(args, taskID)
			conds = append(conds, fmt.Sprintf("task_id=$%d", len(args)))
		}
	}
	if sessionID > 0 {
		args = append(args, sessionID)
		conds = append(conds, fmt.Sprintf("session_id=$%d", len(args)))
	}
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY id DESC LIMIT 200"
	rows, err := s.m.pg.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*tunnelRow{}
	for rows.Next() {
		x, err := scanTunnelRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Server) stopTunnelRow(id int64, reason string) (*tunnelRow, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	_, err := s.m.pg.Exec(`UPDATE tunnels SET status='stopped', stopped_at=now(), error=CASE WHEN $2 <> '' THEN $2 ELSE error END WHERE id=$1`, id, strings.TrimSpace(reason))
	if err != nil {
		return nil, err
	}
	return s.getTunnel(id)
}

// markRunningTunnelsStoppedExceptKind closes stale running ledger rows on
// startup (process-local listeners don't survive restarts) or shutdown while
// leaving remote frpc processes (reverse_proxy) untouched.
func (s *Server) markRunningTunnelsStoppedExceptKind(exceptKind, reason string) (int64, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, fmt.Errorf("数据库不可用")
	}
	res, err := s.m.pg.Exec(`UPDATE tunnels SET status='stopped', stopped_at=now(), error=CASE WHEN $2 <> '' THEN $2 ELSE error END
WHERE status='running' AND kind<>$1`, exceptKind, reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
