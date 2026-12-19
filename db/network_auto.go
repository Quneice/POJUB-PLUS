package db

import (
	"database/sql"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// 自动归段：资产的地址落在某个已登记网段内，就自动归属该网段（网络位置一并推导），
// 不依赖 agent 逐条传 segment_id。
//
// 规则（设计文档 §5.4）：
//   - 适用范围按企业边界收口——私网地址段在各企业会重复，网段又按（企业，CIDR）
//     唯一。企业网段只收本企业资产；无主网段只收无主资产，外加本任务登记的
//     企业资产（source_task_id 在资产的 task_ids 里）。
//   - 多个适用时取最长前缀，前缀长度相同取 id 小的。
//   - 只填 segment_id 为空的行并记 segment_source='auto'；auto 行在出现更长前缀的
//     网段时可以被改走。显式行（agent，或历史遗留的空来源）永不被自动改。

// autoAssignSegmentSQL 是归段语句。
//
// $1：限定处理的资产 id 数组，NULL 表示全部。
// $2：限定候选网段，0 表示全部。给定单个网段时，只有它比资产当前的 auto 网段
// 更具体才改过去。
//
// 这条语句在每条带地址的资产写入的事务里执行，一旦报错整个事务都会作废，所以
// 只用 try_inet / try_cidr 这类安全转换：脏数据得到 NULL，不抛异常。地址取 ip
// 列，没有则取 domain 列里的 IP 字面量（按 URL 登记的 service/endpoint 把地址
// 放在那里）。segs 和 target 用 MATERIALIZED，让转换函数每个网段、每条资产只
// 跑一次，而不是在连接时反复求值。
const autoAssignSegmentSQL = `
WITH segs AS MATERIALIZED (
  SELECT s.id, s.layer, s.company_id, s.source_task_id, try_cidr(s.cidr) AS net
  FROM network_segments s
  WHERE $2::bigint = 0 OR s.id = $2::bigint
),
target AS MATERIALIZED (
  SELECT t.id, t.company_id, t.task_ids,
         try_inet(COALESCE(NULLIF(t.ip,''), NULLIF(t.domain,''))) AS addr
  FROM assets t
  WHERE ($1::bigint[] IS NULL OR t.id = ANY($1::bigint[]))
    AND (t.segment_id IS NULL OR t.segment_source = 'auto')
    AND COALESCE(NULLIF(t.ip,''), NULLIF(t.domain,''), '') <> ''
),
best AS MATERIALIZED (
  SELECT DISTINCT ON (g.id)
         g.id AS asset_id, s.id AS segment_id, s.layer, masklen(s.net) AS plen
  FROM target g
  JOIN segs s
    ON s.net IS NOT NULL AND g.addr IS NOT NULL AND g.addr << s.net
   AND ( (s.company_id IS NOT NULL AND s.company_id IS NOT DISTINCT FROM g.company_id)
      OR (s.company_id IS NULL AND g.company_id IS NULL)
      OR (s.company_id IS NULL AND s.source_task_id IS NOT NULL AND s.source_task_id = ANY(g.task_ids)) )
  ORDER BY g.id, masklen(s.net) DESC, s.id
)
UPDATE assets a
SET segment_id = b.segment_id,
    segment_source = 'auto',
    network_position = CASE WHEN COALESCE(NULLIF(a.network_position,''),'unknown') = 'unknown'
                            THEN (CASE WHEN b.layer = 'internal' THEN 'internal' ELSE 'external' END)
                            ELSE a.network_position END
FROM best b
WHERE b.asset_id = a.id
  AND ( a.segment_id IS NULL
     OR ( a.segment_source = 'auto' AND a.segment_id <> b.segment_id
       AND ( $2::bigint = 0
          OR b.plen > COALESCE((SELECT masklen(try_cidr(o.cidr)) FROM network_segments o WHERE o.id = a.segment_id), -1) ) ) )`

// segmentsSeen 缓存「库里是否有过网段」。没有网段时自动归段零开销——每条资产写入
// 不多发任何语句。UpsertSegment 置真；置真之后不再回落（网段被删光也只是每条
// 写入多一条空更新的语句）。查到「没有网段」的结果只认 30 秒。
var segmentsSeen struct {
	atomic.Bool
	mu      sync.Mutex
	checked time.Time
}

func (d *DB) hasSegments() bool {
	if segmentsSeen.Bool.Load() {
		return true
	}
	segmentsSeen.mu.Lock()
	defer segmentsSeen.mu.Unlock()
	if segmentsSeen.Bool.Load() {
		return true
	}
	if time.Since(segmentsSeen.checked) < 30*time.Second {
		return false
	}
	var exists bool
	if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM network_segments)`).Scan(&exists); err != nil {
		return false
	}
	segmentsSeen.checked = time.Now()
	if exists {
		segmentsSeen.Bool.Store(true)
	}
	return exists
}

// AutoAssignSegmentMembership 跑一遍归段：onlySegmentID 为 0 时处理全部资产，
// 否则只处理该网段。返回改动行数。启动时的全量回填和 UpsertSegment 之后对单个
// 网段的回填都走这里。
func (d *DB) AutoAssignSegmentMembership(onlySegmentID int64) (int64, error) {
	if d == nil {
		return 0, nil
	}
	if onlySegmentID > 0 {
		segmentsSeen.Bool.Store(true)
	} else if !d.hasSegments() {
		return 0, nil
	}
	res, err := d.Exec(autoAssignSegmentSQL, []int64(nil), onlySegmentID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// touchSegment 在一条带地址的资产行写入后调用。受管事务里只记下 id，提交前由
// autoAssignTouched 统一归段；不在受管事务里就立即归段。
func (s *AssetStore) touchSegment(assetID int64) {
	if assetID <= 0 {
		return
	}
	if s.touched != nil {
		*s.touched = append(*s.touched, assetID)
		return
	}
	s.autoAssign([]int64{assetID})
}

// autoAssignTouched 给本次事务写过的资产行归段——一条语句，在提交之前执行。
// 放在收尾是因为同一事务里后续语句可能还会改企业归属或 task_ids，而归段按企业
// 边界收口，必须看到最终的值（手工新增资产就是先写行、再打企业）。
func (s *AssetStore) autoAssignTouched() {
	if s.touched == nil || len(*s.touched) == 0 {
		return
	}
	ids := *s.touched
	*s.touched = nil
	s.autoAssign(ids)
}

// autoAssign 在当前事务里执行归段语句。语句只用安全转换，脏数据不会让它报错；
// 万一报错（连接故障等），事务照常失败，与同事务里的其它语句一致。日志只是
// 为了让这类失败在排查时看得见。
func (s *AssetStore) autoAssign(ids []int64) {
	if len(ids) == 0 || s.db == nil || !s.db.hasSegments() {
		return
	}
	var exec interface {
		Exec(query string, args ...any) (sql.Result, error)
	}
	if s.tx != nil {
		exec = s.tx
	} else {
		exec = s.db.DB
	}
	if _, err := exec.Exec(autoAssignSegmentSQL, ids, int64(0)); err != nil {
		log.Printf("[network] 自动归段失败（资产 %v）: %v", ids, err)
	}
}

// AttachEntryOfSegments 给一页资产补上“以它为入口的网段”。列表接口调用；没有
// 任何资产是入口时不发查询。
func (s *AssetStore) AttachEntryOfSegments(assets []*Asset) error {
	ids := make([]int64, 0, len(assets))
	for _, a := range assets {
		if a != nil && a.ID > 0 {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := s.db.Query(`
SELECT s.entry_asset_id, s.id, s.cidr, COALESCE(s.label,''), s.layer, COALESCE(s.entry_source,'')
FROM network_segments s
WHERE s.entry_asset_id = ANY($1::bigint[])
ORDER BY s.id`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	byAsset := map[int64][]EntrySegment{}
	for rows.Next() {
		var assetID int64
		var es EntrySegment
		if err := rows.Scan(&assetID, &es.ID, &es.CIDR, &es.Label, &es.Layer, &es.EntrySource); err != nil {
			return err
		}
		byAsset[assetID] = append(byAsset[assetID], es)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range assets {
		if a != nil {
			a.EntryOfSegments = byAsset[a.ID]
		}
	}
	return nil
}
